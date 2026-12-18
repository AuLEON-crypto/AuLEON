"""P2P network over TCP (asyncio). No central server: each node talks to whoever it knows.

Format: 4 bytes (big-endian) with the size + UTF-8 JSON `{"t": type, "d": data}`.
Messages: version, verack, ping, pong, getaddr, addr, inv, getdata, block, tx,
getblocks, blocks, getmempool.

Defenses: maximum message size (smaller before the handshake and per type), per-peer rate limit
(messages/s overall, per type and bytes/s), misbehavior scoring with temporary bans,
connection limits (total, per IP, per network group and for not-yet-handshaken sockets), a per-IP rate limit on NEW
inbound connections, strikes for peers that never complete the handshake, exponential backoff on reconnect, handshake and
inactivity timeouts, detection of self-connection and duplicate connection, chain_id/genesis verification.

Eclipse resistance (see network/addrbook.py and docs/security-assumptions.md): outbound connections go to different
network groups (/16 IPv4, /32 IPv6), the address table caps entries per group and per source group, peers on public
addresses cannot make us dial private ones, a new inbound connection may evict a peer from the most represented group,
and the last good outbound peers ("anchors") are reconnected first after a restart.

Discovery: seeds (`--seed`, `--seeds-file`; host names may resolve to several addresses), `peers.json`, `getaddr`/`addr`
(served at most once per cooldown, never more than 2 addresses per group in a reply) and a periodic address refresh.

Optional capability `txbin1` (advertised in `version`): the peer understands `txb`, a transaction in the compact binary form
(base64 in the JSON envelope), about half the size of `tx`. Peers without it keep receiving `tx`.

Excess policy: hints (inv/addr/ping/pong) are dropped; everything else is processed WITH delay and earns
misbehavior points (dropping requests would stall the honest peer's sync, which does not resend).
`blocks` that WE requested (sync in progress) do not count toward the byte limit.
"""
import asyncio
import base64
import json
import os
import random
import re
import socket
import time

from ..errors import ValidationError
from ..logs import exc_label, noop_log
from .addrbook import AddrBook, format_hostport, group_of, is_routable, parse_hostport
from .limits import KeyedLimiter, TokenBucket

PROTOCOL_VERSION = 3
MAX_MESSAGE = 4 * 1024 * 1024
MAX_INV = 1000
MAX_GETDATA = 200
MAX_ADDR = 100
BATCH_BYTES = 2 * 1024 * 1024
BAN_SCORE = 100
HANDSHAKE_TIMEOUT = 10
HANDSHAKE_TOTAL = 20                     # absolute deadline (s) for a new connection to finish the handshake (slow-drip defense)
MAX_BANS = 10_000                        # bound on the ban table (memory flood from many source addresses)
MAX_STRIKE_HOSTS = 5_000                 # bound on the handshake-strike table
IDLE_TIMEOUT = 120
PING_EVERY = 30
MAX_PREHANDSHAKE_MESSAGE = 16 * 1024     # before the handshake only a `version` fits
MAX_BY_TYPE = {                          # cap per type (JSON bytes); missing types: MAX_MESSAGE
    "version": 4 * 1024, "verack": 256, "ping": 256, "pong": 256, "getaddr": 256, "getmempool": 256,
    "addr": 64 * 1024, "inv": 256 * 1024, "getdata": 64 * 1024, "getblocks": 64 * 1024, "tx": 512 * 1024,
    "txb": 400 * 1024,
}
PER_TYPE = {                             # (sustained messages/s, burst) per type
    "getblocks": (4, 20), "getdata": (20, 100), "getmempool": (0.5, 3), "getaddr": (0.2, 3), "addr": (1, 5),
    "inv": (30, 150), "block": (20, 200), "tx": (60, 300), "txb": (60, 300), "ping": (2, 10), "pong": (2, 10),
}
HINTS = frozenset({"inv", "addr", "ping", "pong"})
MSGS_PER_SEC, MSGS_BURST = 100, 300
BYTES_PER_SEC, BYTES_BURST = 4 * 1024 * 1024, 16 * 1024 * 1024
MAX_PER_IP = 8                           # inbound connections per IP (loopback exempt by default)
RECONNECT_BASE, RECONNECT_MAX, MAX_FAILS = 5, 300, 12
MAX_INBOUND_PER_GROUP = 4                # inbound connections from one network group (local addresses exempt)
MAX_PENDING_INBOUND = 16                 # inbound sockets that have not completed the handshake
INBOUND_RATE_PER_MIN, INBOUND_BURST = 20, 10     # NEW inbound connections per IP (token bucket)
HANDSHAKE_STRIKES, STRIKE_WINDOW, STRIKE_BAN = 5, 600, 600   # handshake failures per IP before a temporary ban
GETADDR_COOLDOWN = 300                   # s between `getaddr` answers to the same peer
ADDR_REFRESH = 600                       # s between address refresh requests
SEED_RESOLVE_EVERY = 600                 # s between DNS re-resolutions of seed host names
MAX_ANCHORS = 2
CAP_TXBIN = "txbin1"
OUR_CAPS = (CAP_TXBIN,)
def norm_host(host: str) -> str:
    """IPv4-mapped IPv6 (::ffff:a.b.c.d) is the same peer as a.b.c.d: one key for bans, rate limits and per-IP counts."""
    h = host.lower()
    return h[7:] if h.startswith("::ffff:") and "." in h else h


_TYPE_RX = re.compile(rb'^\{"t":"([a-z]{1,16})"')


def _peek_type(raw: bytes):
    m = _TYPE_RX.match(raw[:32])
    return m.group(1).decode() if m else None


class Peer:
    def __init__(self, p2p, reader, writer, outbound: bool, addr):
        self.p2p, self.reader, self.writer = p2p, reader, writer
        self.outbound = outbound
        self.addr = addr                    # (host, port) as seen by us
        self.listen_port = 0                # port announced by the peer
        self.node_id = None
        self.ready = False
        self.score = 0.0
        self._score_at = time.time()
        self.height = 0
        self.work = 0
        self.last_recv = time.time()
        self._msgs = TokenBucket(MSGS_PER_SEC, MSGS_BURST)
        self._bytes = TokenBucket(BYTES_PER_SEC, BYTES_BURST)
        self._typed: dict = {}
        self.known: set = set()             # hashes/txids the peer already knows
        self.requested: set = set()
        self.closed = False
        self.sync_inflight = False
        self.caps: frozenset = frozenset()
        self.agent = ""
        self.connected_at = time.time()
        self.close_reason = ""
        self.getaddr_at = 0.0
        self.msgs_in = 0
        self.bytes_in = 0

    def __repr__(self):
        return f"<Peer {self.addr[0]}:{self.addr[1]} {'out' if self.outbound else 'in'}>"

    async def send(self, t: str, d=None):
        if self.closed:
            return
        raw = json.dumps({"t": t, "d": d}, separators=(",", ":")).encode()
        if len(raw) > MAX_MESSAGE:
            return
        try:
            self.writer.write(len(raw).to_bytes(4, "big") + raw)
            await asyncio.wait_for(self.writer.drain(), 10)
        except Exception as e:
            self.p2p.log(f"{self}: failed to send '{t}': {type(e).__name__}", "debug")
            self.close()

    def misbehave(self, points: int, why: str):
        now = time.time()                                   # the score decays: 1 point every 5 s
        self.score = max(0.0, self.score - (now - self._score_at) / 5) + points
        self._score_at = now
        self.p2p.log(f"{self}: misbehavior +{points} ({why}) => {self.score:.0f}", "debug")
        if self.score >= BAN_SCORE:
            self.p2p.ban(self.addr[0], why=why)
            self.close(f"banned: {why}")

    def allow(self) -> bool:
        return self._msgs.allow()

    def rate_check(self, t: str, n: int, solicited: bool = False) -> str:
        """"ok" | "drop" (excess hint: dropped) | "slow" (processed with delay and scored)."""
        ok = self._msgs.allow()
        spec = PER_TYPE.get(t)
        if spec:
            b = self._typed.get(t)
            if b is None:
                b = self._typed[t] = TokenBucket(*spec)
            ok = b.allow() and ok
        if not solicited:
            ok = self._bytes.allow(n) and ok
        if ok:
            return "ok"
        return "drop" if t in HINTS else "slow"

    def close(self, reason: str = ""):
        if not self.closed:
            self.closed = True
            self.close_reason = reason or self.close_reason
            try:
                self.writer.close()
            except Exception:
                pass


class P2P:
    def __init__(self, node, host="127.0.0.1", port=0, seeds=(), max_outbound=8, max_inbound=32,
                 peers_file=None, log=noop_log, max_per_ip=MAX_PER_IP, exempt_loopback=True,
                 max_inbound_per_group=MAX_INBOUND_PER_GROUP, max_pending_inbound=MAX_PENDING_INBOUND,
                 clock=time.time):
        self.node = node
        self.host, self.port = host, port
        self.max_outbound, self.max_inbound = max_outbound, max_inbound
        self.max_per_ip, self.exempt_loopback = max_per_ip, exempt_loopback
        self.max_inbound_per_group, self.max_pending_inbound = max_inbound_per_group, max_pending_inbound
        self._clock = clock
        self._fails: dict[tuple, int] = {}                # consecutive connection failures per address (backoff)
        self.peers: list[Peer] = []
        self.node_id = os.urandom(8).hex()
        self.known_addrs: dict[tuple, float] = {}      # (host, port) -> last attempt
        self.seeds = [self._parse(s) for s in seeds]
        self.bans: dict[str, float] = {}
        self.peers_file = peers_file
        self.anchors_file = (os.path.join(os.path.dirname(peers_file) or ".", "anchors.json") if peers_file else None)
        self.anchors: list[tuple] = []
        self.log = log
        self._server = None
        self._tasks: list = []
        self._inbound_rate = KeyedLimiter(INBOUND_RATE_PER_MIN / 60, INBOUND_BURST, clock=time.monotonic)
        self._strikes: dict[str, list] = {}               # ip -> timestamps of handshake failures
        self._last_refresh = 0.0
        self._last_seed_resolve = 0.0
        self._warned: dict = {}                           # rate-limits repeated warnings
        self.stats = {"inbound_refused": 0, "evicted": 0, "bans": 0, "connected_total": 0}
        self.book = AddrBook(self.known_addrs, protected=set(self.seeds))
        for s in self.seeds:
            self.known_addrs.setdefault(s, 0)
        self._load_peers()

    # ---------- util ----------
    @staticmethod
    def _parse(s):
        try:
            return parse_hostport(s)
        except ValidationError as e:
            raise ValueError(f"invalid peer address {s!r}: {e}") from None

    def _warn_once(self, key, msg: str, every: float = 60.0, level: str = "warning") -> None:
        now = time.monotonic()
        if now - self._warned.get(key, -1e9) >= every:
            self._warned[key] = now
            self.log(msg, level)

    def _load_peers(self):
        if self.peers_file and os.path.exists(self.peers_file):
            try:
                for a in json.load(open(self.peers_file)):
                    pa = self._parse(a)
                    self.book.add(pa, "local", self._clock(), force=True)
            except Exception as e:
                self.log(f"peers.json unreadable, ignored ({type(e).__name__})", "warning")
        if self.anchors_file and os.path.exists(self.anchors_file):
            try:
                self.anchors = [self._parse(a) for a in json.load(open(self.anchors_file))][:MAX_ANCHORS]
                for a in self.anchors:
                    self.known_addrs.setdefault(a, 0)
            except Exception as e:
                self.log(f"anchors.json unreadable, ignored ({type(e).__name__})", "warning")

    def _atomic_dump(self, path: str, obj) -> None:
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(obj, f)
        os.replace(tmp, path)

    def _save_peers(self):
        if self.peers_file:
            try:
                self._atomic_dump(self.peers_file, [format_hostport(a) for a in list(self.known_addrs)[:1000]])
            except Exception as e:
                self.log(f"could not write peers.json ({type(e).__name__})", "warning")

    def _save_anchors(self, peers=None):
        """The outbound peers that were doing fine: reconnected first after a restart (an eclipse attacker who forces a
        restart still has to displace them)."""
        if not self.anchors_file:
            return
        good = [p for p in (peers if peers is not None else self.peers) if p.outbound and p.ready and not p.closed]
        good.sort(key=lambda p: p.connected_at)                    # longest-lived first
        anchors = [p.addr for p in good][:MAX_ANCHORS]
        if anchors:
            try:
                self._atomic_dump(self.anchors_file, [format_hostport(a) for a in anchors])
            except Exception as e:
                self.log(f"could not write anchors.json ({type(e).__name__})", "warning")

    def ban(self, host: str, seconds: int = 3600, why: str = ""):
        host = norm_host(host)
        now = time.time()
        if len(self.bans) >= MAX_BANS and host not in self.bans:
            self.bans = {h: t for h, t in self.bans.items() if t > now}          # drop expired bans first
            if len(self.bans) >= MAX_BANS:                                       # still full: forget the ones expiring soonest
                for h, _ in sorted(self.bans.items(), key=lambda kv: kv[1])[: MAX_BANS // 10]:
                    del self.bans[h]
        self.bans[host] = max(self.bans.get(host, 0), now + seconds)
        self.stats["bans"] += 1
        self.log(f"banned {host} for {seconds}s" + (f" ({why})" if why else ""), "warning")

    def is_banned(self, host: str) -> bool:
        host = norm_host(host)
        t = self.bans.get(host)
        if t is None:
            return False
        if t < time.time():
            del self.bans[host]
            return False
        return True

    def ready_peers(self):
        return [p for p in self.peers if p.ready and not p.closed]

    def counts(self) -> dict:
        outs = [p for p in self.peers if p.outbound]
        ins = [p for p in self.peers if not p.outbound]
        return {"outbound": sum(1 for p in outs if p.ready), "inbound": sum(1 for p in ins if p.ready),
                "pending": sum(1 for p in self.peers if not p.ready), "known_addrs": len(self.known_addrs),
                "banned": sum(1 for h in list(self.bans) if self.is_banned(h)),
                "seeds": len(self.seeds), **self.stats}

    def _summary(self) -> str:
        c = self.counts()
        return f"out {c['outbound']}/{self.max_outbound}, in {c['inbound']}/{self.max_inbound}, known {c['known_addrs']}"

    # ---------- lifecycle ----------
    async def start(self):
        self._server = await asyncio.start_server(self._on_inbound, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]
        self._tasks.append(asyncio.create_task(self._connect_loop()))
        self._tasks.append(asyncio.create_task(self._ping_loop()))
        self.log(f"P2P listening on {self.host}:{self.port}; {len(self.seeds)} seed(s), {len(self.known_addrs)} known "
                 f"address(es), {len(self.anchors)} anchor(s)")
        if not self.seeds and not self.known_addrs:
            self.log("no seeds and no known peers: this node only accepts inbound connections "
                     "(use --seed / --seeds-file to join a network)", "warning")

    async def stop(self):
        self._save_anchors()                                  # before the peers are closed
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for p in list(self.peers):
            p.close("node stopping")
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        self._save_peers()

    def _retry_delay(self, addr) -> float:
        """Exponential backoff: 5 s, 10 s, 20 s... up to 5 min, per address that keeps failing."""
        f = self._fails.get(addr, 0)
        return RECONNECT_BASE * 2 ** max(0, f - 1) if f else RECONNECT_BASE
    _retry_delay_max = RECONNECT_MAX

    async def _resolve_seeds(self):
        """Host-name seeds ("DNS seeds") may resolve to several addresses: all of them (up to a cap) become candidates."""
        loop = asyncio.get_running_loop()
        for host, port in list(self.seeds):
            if not group_of(host).startswith("name:"):
                continue                                          # an IP literal: nothing to resolve
            try:
                infos = await asyncio.wait_for(loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), 5)
            except Exception as e:
                self._warn_once(("dns", host), f"cannot resolve seed {host}: {type(e).__name__}", 300)
                continue
            ips = []
            for fam, _, _, _, sa in infos:
                if sa[0] not in ips:
                    ips.append(sa[0])
            random.shuffle(ips)
            for ip in ips[:16]:
                self.book.add((ip, port), host, self._clock())
            self.log(f"seed {host} resolved to {len(ips)} address(es)", "debug")

    def _outbound_groups(self) -> set:
        return {group_of(p.addr[0]) for p in self.peers if p.outbound and group_of(p.addr[0]) != "local"}

    def _pick_candidates(self, need: int) -> list:
        now = time.time()
        connected = {p.addr for p in self.peers} | {(self.host, self.port)}
        used = self._outbound_groups()
        out = []
        for a in self.anchors:                                    # anchors first (once the retry delay allows it)
            if a in self.known_addrs and a not in connected and now - self.known_addrs[a] > self._retry_delay(a):
                out.append(a)
        cands = [a for a, t in self.known_addrs.items()
                 if a not in connected and a not in out and now - t > min(self._retry_delay(a), RECONNECT_MAX)
                 and not self.is_banned(a[0])]
        random.shuffle(cands)
        for a in cands:
            g = group_of(a[0])
            if g in used and g != "local" and not g.startswith("name:"):
                continue                                          # one outbound connection per network group
            if g != "local":
                used.add(g)
            out.append(a)
        return out[:need]

    async def _connect_loop(self):
        while True:
            try:
                now = time.time()
                if now - self._last_seed_resolve > SEED_RESOLVE_EVERY:
                    self._last_seed_resolve = now
                    await self._resolve_seeds()
                outs = [p for p in self.peers if p.outbound]
                if len(outs) < self.max_outbound:
                    for a in self._pick_candidates(self.max_outbound - len(outs)):
                        self.known_addrs[a] = now
                        asyncio.create_task(self.connect(a))
                await asyncio.sleep(1)
            except asyncio.CancelledError:
                return
            except Exception as e:                       # an error here must not kill peer discovery
                self.log(f"error in the connection loop: {exc_label(e)}", "error")
                await asyncio.sleep(5)

    async def _ping_loop(self):
        while True:
            try:
                await asyncio.sleep(PING_EVERY)
                now = time.time()
                for p in list(self.peers):
                    if now - p.last_recv > IDLE_TIMEOUT:
                        p.close("idle timeout")
                    elif p.ready:
                        await p.send("ping", {"n": random.getrandbits(32)})
                if now - self._last_refresh > ADDR_REFRESH:        # keep the address table fresh
                    self._last_refresh = now
                    ready = [p for p in self.ready_peers() if p.outbound]
                    if ready:
                        await random.choice(ready).send("getaddr")
                    self._save_peers()
                self._save_anchors()
            except asyncio.CancelledError:
                return
            except Exception as e:
                self.log(f"error in the ping loop: {exc_label(e)}", "error")

    def _note_failure(self, addr) -> None:
        f = self._fails[addr] = self._fails.get(addr, 0) + 1
        if f >= MAX_FAILS and addr not in self.seeds:     # dead address: forget it (never seeds)
            self.book.forget(addr)
            self._fails.pop(addr, None)
            self.log(f"forgetting {format_hostport(addr)} after {f} failures", "debug")

    async def connect(self, addr):
        if self.is_banned(addr[0]):
            return None
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(*addr), 5)
        except Exception as e:
            self._note_failure(addr)
            why = type(e).__name__ if not isinstance(e, asyncio.TimeoutError) else "timeout"
            self.log(f"failed to connect to {format_hostport(addr)}: {why}", "debug")
            if addr in self.seeds and not self.ready_peers():
                self._warn_once(("seed", addr), f"cannot reach seed {format_hostport(addr)} ({why}); "
                                f"{self._fails.get(addr, 0)} consecutive failure(s), retrying with backoff")
            return None
        peer = Peer(self, r, w, True, addr)
        await self._run_peer(peer)

    def _strike(self, host: str, why: str) -> None:
        host = norm_host(host)
        now = time.time()
        lst = [t for t in self._strikes.get(host, []) if now - t < STRIKE_WINDOW] + [now]
        self._strikes[host] = lst
        if len(self._strikes) > MAX_STRIKE_HOSTS:
            self._strikes = {h: v for h, v in self._strikes.items() if v and now - v[-1] < STRIKE_WINDOW}
            if len(self._strikes) > MAX_STRIKE_HOSTS:                            # still over: keep only the most recent
                keep = sorted(self._strikes.items(), key=lambda kv: kv[1][-1], reverse=True)[: MAX_STRIKE_HOSTS // 2]
                self._strikes = dict(keep)
        if len(lst) >= HANDSHAKE_STRIKES:
            self._strikes.pop(host, None)
            self.ban(host, STRIKE_BAN, why=f"{len(lst)} failed handshakes ({why})")

    def _evict_for(self, host: str, group: str):
        """Inbound table full: if the newcomer's group is NOT represented, drop the youngest peer of the most represented group
        (attackers connect in bursts from one range; honest diversity wins the slot)."""
        inbound = [p for p in self.peers if not p.outbound and p.ready and not p.closed]
        by_group: dict = {}
        for p in inbound:
            by_group.setdefault(group_of(p.addr[0]), []).append(p)
        if group in by_group or group == "local" or not by_group:
            return None
        big = max(by_group.values(), key=len)
        if len(big) < 2:
            return None
        victim = max(big, key=lambda p: p.connected_at)
        victim.close(f"evicted to make room for a new network group ({group})")
        self.stats["evicted"] += 1
        return victim

    async def _on_inbound(self, reader, writer):
        pn = writer.get_extra_info("peername")
        if not pn:
            writer.close()
            return
        host, port = pn[:2]
        host = norm_host(host)
        inbound = [p for p in self.peers if not p.outbound]
        loopback = host in ("127.0.0.1", "::1") or host.startswith("127.")
        group = group_of(host)
        same_ip = sum(1 for p in inbound if p.addr[0] == host)
        same_group = sum(1 for p in inbound if group_of(p.addr[0]) == group)
        pending = sum(1 for p in inbound if not p.ready)
        exempt = loopback and self.exempt_loopback
        reason = None
        if self.is_banned(host):
            reason = "banned"
        elif not exempt and not self._inbound_rate.allow(host):
            reason = "connection rate limit for this address"
        elif pending >= self.max_pending_inbound and not exempt:
            reason = "too many connections still in handshake"
        elif same_ip >= self.max_per_ip and not exempt:
            reason = "per-IP limit"
        elif group != "local" and same_group >= self.max_inbound_per_group:
            reason = f"per-group limit ({group})"
        elif len(inbound) >= self.max_inbound:
            if self._evict_for(host, group) is None:
                reason = "inbound slots full"
        if reason:
            self.stats["inbound_refused"] += 1
            self.log(f"inbound connection from {host} refused: {reason}", "debug")
            self._warn_once(("refused", reason), f"inbound connections are being refused ({reason}); "
                            f"latest from {host}", 60, "info")
            writer.close()
            return
        await self._run_peer(Peer(self, reader, writer, False, (host, port)))

    # ---------- peer loop ----------
    async def _run_peer(self, peer: Peer):
        self.peers.append(peer)
        reason = "connection closed by the peer"
        try:
            await peer.send("version", self.node.version_payload())
            while not peer.closed:
                timeout = IDLE_TIMEOUT if peer.ready else HANDSHAKE_TIMEOUT
                body_timeout = 30
                if not peer.ready:                            # slow-drip: the whole handshake has a hard deadline
                    left = peer.connected_at + HANDSHAKE_TOTAL - time.time()
                    if left <= 0:
                        raise asyncio.TimeoutError()
                    timeout, body_timeout = min(timeout, left), min(body_timeout, left)
                hdr = await asyncio.wait_for(peer.reader.readexactly(4), timeout)
                n = int.from_bytes(hdr, "big")
                if n == 0 or n > (MAX_MESSAGE if peer.ready else MAX_PREHANDSHAKE_MESSAGE):
                    peer.misbehave(100, "invalid message size")
                    break
                raw = await asyncio.wait_for(peer.reader.readexactly(n), body_timeout)
                peer.last_recv = time.time()
                peer.msgs_in += 1
                peer.bytes_in += n
                hint = _peek_type(raw)
                if hint is not None and n > MAX_BY_TYPE.get(hint, MAX_MESSAGE):   # blocks it before parsing the JSON
                    peer.misbehave(50, f"message too large for the type ({n} bytes)")
                    continue
                try:
                    msg = json.loads(raw)
                    t, d = msg["t"], msg.get("d")
                    if not isinstance(t, str):
                        raise ValueError
                except Exception:
                    peer.misbehave(20, "malformed message")
                    continue
                if n > MAX_BY_TYPE.get(t, MAX_MESSAGE):
                    peer.misbehave(50, f"message too large for the type ({n} bytes)")
                    continue
                verdict = peer.rate_check(t, n, solicited=(t == "blocks" and peer.sync_inflight))
                if verdict == "drop":
                    continue                                  # hints: dropping bursts is safe
                if verdict == "slow":
                    peer.misbehave(1, "excess messages/bytes")
                    await asyncio.sleep(0.25)                 # backpressure: processes, but slowly
                await self._dispatch(peer, t, d)
        except asyncio.TimeoutError:
            reason = "handshake timeout" if not peer.ready else "idle timeout"
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as e:
            reason = "connection closed by the peer" if isinstance(e, asyncio.IncompleteReadError) \
                else f"connection error ({type(e).__name__})"
        except asyncio.CancelledError:
            raise
        except Exception as e:                      # never bring the node down because of a peer
            reason = f"internal error ({exc_label(e)})"
            self.log(f"{peer}: internal error {exc_label(e)}", "error")
        finally:
            peer.close(reason)
            if peer in self.peers:
                self.peers.remove(peer)
            self._on_disconnect(peer)

    def _on_disconnect(self, peer: Peer) -> None:
        why = peer.close_reason or "closed"
        direction = "outbound" if peer.outbound else "inbound"
        if peer.ready:
            self.log(f"peer disconnected: {format_hostport(peer.addr)} ({direction}, id {peer.node_id}) after "
                     f"{int(time.time() - peer.connected_at)}s, {peer.msgs_in} msgs / {peer.bytes_in // 1024} KiB received: "
                     f"{why} [{self._summary()}]", "info")
            if peer.outbound:
                self.book.mark_success(peer.addr, time.time())
        else:
            self.log(f"connection dropped before the handshake: {format_hostport(peer.addr)} ({direction}): {why}", "debug")
            if why in ("handshake timeout", "connection closed by the peer") and not peer.outbound:
                self._strike(peer.addr[0], why)

    async def _dispatch(self, peer: Peer, t: str, d):
        node = self.node
        if t == "version":
            return await self._on_version(peer, d)
        if not peer.ready:
            if t == "verack":
                peer.ready = True
                await self._after_handshake(peer)
                return
            peer.misbehave(50, "message before the handshake")
            return
        if t == "ping":
            await peer.send("pong", d)
        elif t == "pong" or t == "verack":
            pass
        elif t == "getaddr":
            now = time.time()
            if now - peer.getaddr_at < GETADDR_COOLDOWN:
                return                                          # answered recently: do not let a peer map the whole table
            peer.getaddr_at = now
            sample = self.book.sample_for_relay(peer.addr[0], MAX_ADDR, random)
            await peer.send("addr", [format_hostport(a) for a in sample])
        elif t == "addr":
            if isinstance(d, list):
                now = self._clock()
                for a in d[:MAX_ADDR]:
                    try:
                        pa = parse_hostport(a) if isinstance(a, str) and len(a) <= 300 else None
                    except ValidationError:
                        pa = None
                    if pa is None:
                        peer.misbehave(5, "invalid addr")
                        continue
                    self.book.add(pa, peer.addr[0], now)
                self._save_peers()
        elif t == "inv":
            await self._on_inv(peer, d)
        elif t == "getdata":
            await self._on_getdata(peer, d)
        elif t == "block":
            await node.on_block_message(peer, d)
        elif t == "tx":
            await node.on_tx_message(peer, d)
        elif t == "txb":
            if CAP_TXBIN not in peer.caps:
                return peer.misbehave(10, "binary tx without having advertised the capability")
            await node.on_txb_message(peer, d)
        elif t == "getblocks":
            await self._on_getblocks(peer, d)
        elif t == "blocks":
            await node.on_blocks_message(peer, d)
        elif t == "getmempool":
            ids = node.mempool.txids()[:MAX_INV]
            if ids:
                await peer.send("inv", {"blocks": [], "txs": ids})
        else:
            peer.misbehave(10, f"unknown message {t[:20]}")

    async def _on_version(self, peer: Peer, d):
        node = self.node
        try:
            ok = (isinstance(d, dict) and d["proto"] == PROTOCOL_VERSION
                  and d["chain_id"] == node.chain.params.chain_id
                  and d["genesis"] == node.chain.genesis_block.hash)
        except Exception:
            ok = False
        if not ok:
            peer.misbehave(100, "incompatible version/network")
            return
        if d["nonce"] == self.node_id:
            peer.close("connected to ourselves")
            self.book.forget(peer.addr)
            return
        if any(p is not peer and p.node_id == d["nonce"] and not p.closed for p in self.peers):
            peer.close("duplicate connection to the same node")
            return
        peer.node_id = d["nonce"]
        caps = d.get("caps", [])
        peer.caps = frozenset(c for c in caps[:8] if isinstance(c, str) and len(c) <= 16) if isinstance(caps, list) else frozenset()
        agent = d.get("agent", "")
        peer.agent = re.sub(r"[^A-Za-z0-9._/+-]", "?", agent[:48]) if isinstance(agent, str) else ""
        peer.height = int(d.get("height", 0)) if isinstance(d.get("height", 0), int) else 0
        try:
            peer.work = int(d.get("work", "0"), 16)
        except Exception:
            peer.work = 0
        lp = d.get("port", 0)
        peer.listen_port = lp if isinstance(lp, int) and 0 < lp < 65536 else 0
        if not peer.outbound and peer.listen_port:
            self.book.add((peer.addr[0], peer.listen_port), peer.addr[0], self._clock())
        await peer.send("verack")

    async def _after_handshake(self, peer: Peer):
        self._fails.pop(peer.addr, None)
        self._strikes.pop(norm_host(peer.addr[0]), None)
        self.stats["connected_total"] += 1
        if peer.outbound:
            self.book.mark_success(peer.addr, time.time())
        self.log(f"peer connected: {format_hostport(peer.addr)} ({'outbound' if peer.outbound else 'inbound'}, "
                 f"id {peer.node_id}, height {peer.height}, agent {peer.agent or '?'}, "
                 f"caps {','.join(sorted(peer.caps)) or '-'}) [{self._summary()}]", "info")
        await peer.send("getaddr")
        await peer.send("getmempool")
        await self.node.maybe_sync(peer)

    async def _on_inv(self, peer: Peer, d):
        node = self.node
        if not isinstance(d, dict):
            return peer.misbehave(10, "invalid inv")
        blocks, txs = d.get("blocks", []), d.get("txs", [])
        if not isinstance(blocks, list) or not isinstance(txs, list) or len(blocks) + len(txs) > MAX_INV:
            return peer.misbehave(20, "inv too large")
        want_b = [h for h in blocks if isinstance(h, str) and len(h) == 64 and not node.knows_block(h)]
        want_t = [h for h in txs if isinstance(h, str) and len(h) == 64 and not node.knows_tx(h)]
        for h in blocks + txs:
            if isinstance(h, str):
                peer.known.add(h)
        if want_b or want_t:
            await peer.send("getdata", {"blocks": want_b[:MAX_GETDATA], "txs": want_t[:MAX_GETDATA]})

    async def _on_getdata(self, peer: Peer, d):
        node = self.node
        if not isinstance(d, dict):
            return peer.misbehave(10, "invalid getdata")
        for h in list(d.get("blocks", []))[:MAX_GETDATA]:
            b = node.chain.get_any_block(h) if isinstance(h, str) else None
            if b is not None:
                await peer.send("block", b.to_dict())
        for h in list(d.get("txs", []))[:MAX_GETDATA]:
            tx = node.mempool.get(h) if isinstance(h, str) else None
            if tx is not None:
                if CAP_TXBIN in peer.caps:
                    await peer.send("txb", base64.b64encode(tx.to_bytes()).decode("ascii"))
                else:
                    await peer.send("tx", tx.to_dict())

    async def _on_getblocks(self, peer: Peer, d):
        if not isinstance(d, dict) or not isinstance(d.get("locator"), list):
            return peer.misbehave(10, "invalid getblocks")
        chain = self.node.chain
        blocks, size = [], 0
        more = False
        for b in chain.blocks_after(d["locator"], 500):
            sz = sum(t.size() for t in b.transactions) + 400
            if blocks and size + sz > BATCH_BYTES:
                more = True
                break
            blocks.append(b)
            size += sz
        else:
            more = bool(blocks) and blocks[-1].height < chain.height
        await peer.send("blocks", {"blocks": [b.to_dict() for b in blocks], "more": more})

    # ---------- broadcast ----------
    async def broadcast_inv(self, blocks=(), txs=(), exclude=None):
        for p in self.ready_peers():
            if p is exclude:
                continue
            nb = [h for h in blocks if h not in p.known]
            nt = [h for h in txs if h not in p.known]
            if nb or nt:
                p.known.update(nb); p.known.update(nt)
                if len(p.known) > 50_000:
                    p.known.clear()
                await p.send("inv", {"blocks": nb, "txs": nt})
