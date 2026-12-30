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
import errno
import ipaddress
import json
import os
import random
import re
import socket
import time
import traceback
from urllib.parse import urlsplit

from ..errors import ValidationError
from ..logs import exc_label, noop_log
from .addrbook import AddrBook, MAX_SEED_ADDRS, format_hostport, group_of, is_routable, parse_hostport
from .bootstrap import fetch_bootstrap_list
from .limits import KeyedLimiter, TokenBucket
from .nat import map_port_upnp, unmap_port_upnp
from .relay import send_control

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
MAX_PEER_KNOWN = 50_000                  # cap on the per-peer "already known" set (AULN-005)
MAX_ADDR_LEARNED_PER_PEER = 64           # new addresses accepted from one connection (PEX flood cap)
MAX_RELAYED_PER_PEER = 4096              # bound on the per-peer "already sent" address set (loop avoidance)
PEX_FORWARD_MAX = 32                     # newly learned addresses forwarded to each other peer per event
PEX_PERIODIC_SAMPLE = 16                 # addresses shared with a random peer on periodic refresh
LOW_PEER_GETADDR_COOLDOWN = 60           # s between getaddr requests when outbound peers are below target
SEED_RESOLVE_LOW = 60                    # s between DNS seed re-resolutions when peers are scarce
MAX_SAVED_PEERS = 1000                   # cap on peers persisted to peers.json
PEERS_FORMAT = "auleon-peers-v2"
CAP_TXBIN = "txbin1"
OUR_CAPS = (CAP_TXBIN,)
# Periodic chain-state refresh (height/work) over ping/pong. Backward compatible: old peers echo the ping
# payload unchanged (no "h"/"w"), which is ignored; new peers answer with their current height/work.
PING_STAT_FLAG = "q"
MAX_ANNOUNCED_HEIGHT = 10**12            # sanity bound on announced height
MAX_ANNOUNCED_WORK_HEX = 128             # sanity bound on announced work (hex chars)
PONG_STAT_TTL = 120                      # s a pong is accepted after the matching ping was sent
PING_EVERY = 30                          # s between pings (and chain-state refreshes)
CONNECT_TIMEOUT = 5                      # s for one outbound TCP dial
BOOTSTRAP_LOW = 60                       # s between bootstrap refreshes when outbound peers are scarce
BOOTSTRAP_EVERY = 600                    # s between bootstrap refreshes when healthy
RELAY_SEEK_LOW = 10                      # s between relay pairing attempts when outbound peers are scarce
MAX_CONNECT_ERRORS = 50                  # bounded diagnostic history kept in memory / status
MAX_RELAY_PEERS = 4                      # hard cap on relay-tunnelled peers kept at the same time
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
        self.ping_nonce = None
        self.ping_sent_at = 0.0
        self.last_stat_at = 0.0          # last time this peer's announced height/work was refreshed
        self.stat_updates = 0
        self.last_batch_sig = None       # signature of the last `blocks` batch (sync loop guard)
        self.no_progress_batches = 0
        self.last_sync_request_at = 0.0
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
        self.network = ""
        self.connected_at = time.time()
        self.close_reason = ""
        self.getaddr_at = 0.0
        self.asked_addr_at = 0.0
        self.addr_received: set = set()   # addresses this peer announced (dedup + loop avoidance)
        self.relayed: set = set()         # addresses we already sent to this peer (never echo)
        self.pex_new = 0                  # new addresses accepted from this peer (flood cap)
        self.pex_flooded = False
        self.shared_at = 0.0              # last periodic address push to this peer
        self.msgs_in = 0
        self.bytes_in = 0
        self.via_relay = False             # connection was tunnelled through a TCP relay (addr = relay endpoint)
        self.handshake_error = False       # a handshake failure was already recorded in diagnostics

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

    def remember(self, h) -> None:
        """Records a hash the peer already knows, bounded and only for valid 64-hex hashes (AULN-005)."""
        if not (isinstance(h, str) and len(h) == 64 and all(c in "0123456789abcdef" for c in h)):
            return
        if len(self.known) >= MAX_PEER_KNOWN:
            self.known.clear()
        self.known.add(h)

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


def _normalize_resolved_ip(ip: str) -> str:
    """IPv4-mapped IPv6 literals (::ffff:a.b.c.d) are folded to plain IPv4 so one host does not appear twice."""
    try:
        parsed = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return ip
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        return str(parsed.ipv4_mapped)
    return ip


async def resolve_host_addresses(loop, host: str, port: int, timeout: float = 5.0) -> list:
    """Resolves a host name to ALL available IPv4 and IPv6 addresses.

    `getaddrinfo(AF_UNSPEC)` is queried first, then AF_INET and AF_INET6 explicitly and the results are merged:
    on some systems/libc configurations an AF_UNSPEC lookup returns only one family (for example IPv4 only even
    though the host has an AAAA/`::1` record), and an explicit family query is the only reliable way to learn the
    other one. A failure of one family is ignored when another family answered; if every query fails the first
    error is raised (classified as `dns` by the caller). IPv4-mapped IPv6 entries are folded to IPv4.
    """
    ips: list = []
    errors: list = []
    for family in (socket.AF_UNSPEC, socket.AF_INET, socket.AF_INET6):
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM), timeout)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            errors.append(e)
            continue
        for fam, _, _, _, sa in (infos or []):
            if not isinstance(sa, (tuple, list)) or not sa:
                continue
            ip = _normalize_resolved_ip(str(sa[0]))
            if ip not in ips:
                ips.append(ip)
    if not ips and errors:
        raise errors[0]
    return ips


class P2P:
    def __init__(self, node, host="127.0.0.1", port=0, seeds=(), max_outbound=8, max_inbound=32,
                 peers_file=None, log=noop_log, max_per_ip=MAX_PER_IP, exempt_loopback=True,
                 max_inbound_per_group=MAX_INBOUND_PER_GROUP, max_pending_inbound=MAX_PENDING_INBOUND,
                 clock=time.time, bootstrap_urls=(), relays=(), nat_upnp=False, external_address=None,
                 relay_registrations=2):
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
        self._last_low_seek = 0.0
        self._last_bootstrap = 0.0
        self._last_relay_seek = 0.0
        self._relay_dialing: set = set()
        self._stopping = False
        self.max_relay_peers = MAX_RELAY_PEERS
        self.bootstrap_urls = [u.strip() for u in bootstrap_urls if isinstance(u, str) and u.strip()]
        self.relays = [self._parse(r) for r in relays]
        self.relay_registrations = max(1, int(relay_registrations))
        self.nat_upnp = bool(nat_upnp)
        self.nat_info = None
        self.external_address = self._parse(external_address) if external_address else None
        self.last_errors: list = []                       # recent connection diagnostics (bounded)
        self._connecting: set = set()                     # in-flight outbound dials (no simultaneous retries)
        self._seen_nodes: set = set()                     # node ids we already completed a handshake with (reconnect stats)
        self._seen_addrs: set = set()                     # outbound addresses we already completed a handshake with
        self._warned: dict = {}                           # rate-limits repeated warnings
        self.stats = {"inbound_refused": 0, "incompatible_refused": 0, "evicted": 0, "bans": 0,
                      "connected_total": 0, "addr_relayed": 0, "addr_learned": 0, "addr_rejected": 0,
                      "addr_forwarded": 0,
                      "getaddr_served": 0, "reconnects": 0, "stat_updates": 0, "stat_invalid": 0,
                      "sync_requests": 0, "blocks_batches": 0,
                      "fail_dns": 0, "fail_timeout": 0, "fail_refused": 0, "fail_handshake": 0, "fail_other": 0,
                      "bootstrap_fetches": 0, "bootstrap_failed": 0, "bootstrap_peers": 0,
                      "relay_registered": 0, "relay_paired": 0}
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

    @staticmethod
    def _task_cancelling(task) -> bool:
        """True when the current task has a pending cancellation. `Task.cancelling()` only exists on Python
        3.11+; older interpreters (3.10 and below) must not raise AttributeError here every loop iteration."""
        fn = getattr(task, "cancelling", None)
        if not callable(fn):
            return False
        try:
            return bool(fn())
        except Exception:
            return False

    def _log_loop_error(self, where: str, e: BaseException) -> None:
        """Logs a loop failure with the exception message AND the full traceback (bounded), so an unexpected
        error can be diagnosed from the node log without reproducing it. Redaction is applied by the log handler."""
        tb = traceback.format_exc(limit=12)
        if len(tb) > 4000:
            tb = tb[:4000] + "\n... (truncated)"
        self.log(f"error in {where}: {type(e).__name__}: {e}\n{tb}", "error")

    @staticmethod
    def classify_connect_error(exc) -> str:
        """Maps a connection exception to the diagnostic categories: timeout, refused, dns or other."""
        if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
            return "timeout"
        if isinstance(exc, socket.gaierror):
            return "dns"
        if isinstance(exc, ConnectionRefusedError):
            return "refused"
        if isinstance(exc, OSError):
            if exc.errno == errno.ECONNREFUSED:
                return "refused"
            if exc.errno == errno.ETIMEDOUT:
                return "timeout"
        return "other"

    def _record_connect_error(self, label: str, kind: str, detail: str = "") -> None:
        """Records a classified connection failure (bounded history + counters exposed in /api/status)."""
        if kind in ("dns", "timeout", "refused", "handshake", "other"):
            key = "fail_" + kind
            self.stats[key] = self.stats.get(key, 0) + 1
        self.last_errors.append({"addr": label, "kind": kind, "error": str(detail)[:200],
                                 "at": round(time.time(), 3)})
        if len(self.last_errors) > MAX_CONNECT_ERRORS:
            del self.last_errors[:-MAX_CONNECT_ERRORS]

    def announced_port(self) -> int:
        """Port announced in `version`: the external address's port when configured, else our listener port."""
        if self.external_address:
            return self.external_address[1]
        if self.nat_info and self.nat_info.get("ok") and self.nat_info.get("mapped_port"):
            return int(self.nat_info["mapped_port"])
        return self.port

    def announced_address(self):
        """Public address to gossip via PEX, when we know one (--external-address or UPnP external IP)."""
        if self.external_address:
            return self.external_address
        if self.nat_info and self.nat_info.get("ok"):
            ip = self.nat_info.get("external_ip")
            if isinstance(ip, str) and is_routable(ip):
                return (ip, self.announced_port())
        return None

    def _is_self_addr(self, addr) -> bool:
        """True for our listen address or our announced public/external address (never dial or store ourselves)."""
        if addr == (self.host, self.port):
            return True
        own = self.announced_address()
        return bool(own is not None and addr == own)

    def _mark_relayed(self, peer, addrs) -> None:
        """Records addresses sent to a peer (bounded) so PEX never echoes them back and cannot loop."""
        for a in addrs:
            peer.relayed.add(a)
        if len(peer.relayed) > MAX_RELAYED_PER_PEER:
            keep = list(peer.relayed)[-MAX_RELAYED_PER_PEER // 2:]
            peer.relayed = set(keep)

    async def _relay_addrs(self, addrs, origin=None) -> int:
        """Forwards newly learned valid addresses to other ready peers (one hop per peer, deduplicated).
        Never sends an address back to its origin, to a peer that already received/announced it, or to the
        peer's own address; never leaks a local address to a routable peer. Returns how many were sent."""
        if not addrs:
            return 0
        sent = 0
        for q in list(self.ready_peers()):
            if q is origin or q.closed:
                continue
            batch = []
            for a in addrs:
                if len(batch) >= MAX_ADDR:
                    break
                if a == q.addr or self._is_self_addr(a):
                    continue
                if a in q.relayed or a in q.addr_received:
                    continue
                if is_routable(q.addr[0]) and not is_routable(a[0]):
                    continue
                batch.append(a)
            if batch:
                self._mark_relayed(q, batch)
                self.stats["addr_relayed"] += len(batch)
                self.stats["addr_forwarded"] += len(batch)
                sent += len(batch)
                await q.send("addr", [format_hostport(a) for a in batch])
        return sent

    def _load_peers(self):
        """Loads persisted peers. Supports the legacy list of "host:port" strings and the v2 format that also
        stores last_success/last_attempt/failures so unreachable peers stay deprioritized after a restart.
        The loaded list is bounded (MAX_KNOWN) and validated; corrupt entries are skipped, not fatal."""
        if self.peers_file and os.path.exists(self.peers_file):
            try:
                doc = json.load(open(self.peers_file))
                if isinstance(doc, dict) and doc.get("format") == PEERS_FORMAT and isinstance(doc.get("peers"), list):
                    entries = doc["peers"]
                elif isinstance(doc, list):
                    entries = [{"addr": a} for a in doc]
                else:
                    entries = []
                loaded = 0
                for e in entries:
                    if loaded >= self.book.max_known:
                        break
                    if isinstance(e, str):
                        e = {"addr": e}
                    if not isinstance(e, dict) or not isinstance(e.get("addr"), str):
                        continue
                    try:
                        pa = self._parse(e["addr"])
                    except ValueError:
                        continue
                    if pa in self.known_addrs:
                        continue
                    self.book.add(pa, "local", self._clock(), force=True)
                    last_success = e.get("last_success") if isinstance(e.get("last_success"), (int, float)) else 0.0
                    last_attempt = e.get("last_attempt") if isinstance(e.get("last_attempt"), (int, float)) else 0.0
                    fails = e.get("fails") if isinstance(e.get("fails"), int) and e.get("fails") >= 0 else 0
                    if last_success:
                        self.book.mark_success(pa, float(last_success))
                    if pa in self.book.info:
                        self.book.info[pa].last_attempt = float(last_attempt)
                    self.known_addrs[pa] = float(last_attempt)
                    if fails and pa not in self.seeds:
                        self._fails[pa] = min(fails, MAX_FAILS)
                    loaded += 1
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
            f.flush()
            try:
                os.fsync(f.fileno())                 # survives a power cut, not only a clean shutdown
            except OSError:
                pass
        os.replace(tmp, path)

    def _save_peers(self):
        if not self.peers_file:
            return
        try:
            now = self._clock()
            stale = [a for a in self._fails if a not in self.known_addrs and a not in self.seeds]
            for a in stale:
                self._fails.pop(a, None)
            ranked = []
            for a, last_attempt in self.known_addrs.items():
                i = self.book.info.get(a)
                last_success = i.last_success if i is not None else 0.0
                fails = self._fails.get(a, 0)
                ranked.append(((1 if last_success else 0, last_success, -fails, last_attempt if isinstance(last_attempt, (int, float)) else 0.0),
                               {"addr": format_hostport(a), "last_success": round(float(last_success), 3),
                                "last_attempt": round(float(last_attempt), 3) if isinstance(last_attempt, (int, float)) else 0.0,
                                "fails": int(fails)}))
            ranked.sort(key=lambda x: x[0], reverse=True)
            doc = {"format": PEERS_FORMAT, "saved_at": round(float(now), 3),
                   "peers": [e for _, e in ranked[:MAX_SAVED_PEERS]]}
            self._atomic_dump(self.peers_file, doc)
        except Exception as e:
            self.log(f"could not write peers.json ({type(e).__name__})", "warning")

    def _save_anchors(self, peers=None):
        """The outbound peers that were doing fine: reconnected first after a restart (an eclipse attacker who forces a
        restart still has to displace them)."""
        if not self.anchors_file:
            return
        good = [p for p in (peers if peers is not None else self.peers)
                if p.outbound and p.ready and not p.closed and not getattr(p, "via_relay", False)]
        good.sort(key=lambda p: p.connected_at)                    # longest-lived first
        anchors = [p.addr for p in good][:MAX_ANCHORS]
        if anchors:
            try:
                self._atomic_dump(self.anchors_file, [format_hostport(a) for a in anchors])
            except Exception as e:
                self.log(f"could not write anchors.json ({type(e).__name__})", "warning")

    def learn_peer(self, addr, source: str = "discovery") -> bool:
        """Adds a peer learned from local-network discovery (a UDP beacon already validated against our chain_id and
        genesis hash) so the normal connection loop dials it. Local/LAN beacons are configuration-like hints; the P2P
        handshake still checks protocol version, chain_id and genesis before the peer is used."""
        try:
            a = self._parse(addr)
        except ValueError:
            return False
        if a == (self.host, self.port):
            return False
        if self.is_banned(a[0]):
            return False
        if a not in self.known_addrs:
            self.book.add(a, "127.0.0.1", self._clock(), force=True)
            self.known_addrs[a] = 0                   # make it immediately eligible for the connection loop
            self.log(f"discovered local peer {format_hostport(a)} ({source})", "debug")
        return True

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
                "target_outbound": self.target_outbound(),
                "banned": sum(1 for h in list(self.bans) if self.is_banned(h)),
                "seeds": len(self.seeds), "relays": len(self.relays),
                "bootstrap_urls": len(self.bootstrap_urls), "relay_peers": sum(1 for p in self.peers if p.ready and not p.closed and getattr(p, "via_relay", False)),
                **self.stats}

    def _summary(self) -> str:
        c = self.counts()
        return f"out {c['outbound']}/{self.max_outbound}, in {c['inbound']}/{self.max_inbound}, known {c['known_addrs']}"

    # ---------- lifecycle ----------
    async def start(self):
        self._server = await self._start_listener()
        self.port = self._server.sockets[0].getsockname()[1]
        if self.nat_upnp:
            try:
                info = await asyncio.to_thread(map_port_upnp, self.port)
            except Exception as e:
                info = {"ok": False, "error": f"{type(e).__name__}: {e}"}
            self.nat_info = info
            if info.get("ok"):
                self.log(f"UPnP: mapped TCP {self.port} -> {info.get('internal_host')}:{self.port}"
                         f" (external IP {info.get('external_ip') or 'unknown'})")
            else:
                self.log(f"UPnP port mapping unavailable ({info.get('error')}); "
                         f"inbound peers may need manual port forwarding or --relay", "info")
        self._tasks.append(asyncio.create_task(self._connect_loop()))
        self._tasks.append(asyncio.create_task(self._ping_loop()))
        if self.bootstrap_urls:
            self._tasks.append(asyncio.create_task(self._bootstrap_loop()))
        for relay in self.relays:
            for _ in range(self.relay_registrations):
                self._tasks.append(asyncio.create_task(self._relay_register_loop(relay)))
        self.log(f"P2P listening on {self.host}:{self.port}; {len(self.seeds)} seed(s), {len(self.known_addrs)} known "
                 f"address(es), {len(self.anchors)} anchor(s)")
        if self.relays:
            self.log(f"relay client enabled: {len(self.relays)} relay(s), {self.relay_registrations} registration(s) each")
        if self.bootstrap_urls:
            self.log(f"bootstrap peer discovery enabled: {len(self.bootstrap_urls)} URL(s)")
        if not self.seeds and not self.known_addrs:
            self.log("no seeds and no known peers yet: waiting for LAN discovery or inbound connections "
                     "(use --seed / --seeds-file / DNS seeds to join a network across the Internet)", "info")

    async def _start_listener(self):
        """Binds the P2P listener. An IPv6 wildcard `::` is bound dual-stack when the OS allows it, so the same
        socket accepts both IPv6 and IPv4 connections; any other address (IPv4 or IPv6 literal) binds normally."""
        if self.host == "::":
            sock = None
            try:
                sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                sock.bind(("::", self.port))
                sock.listen(128)
                sock.setblocking(False)
                return await asyncio.start_server(self._on_inbound, sock=sock)
            except OSError:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                # fall back to the standard IPv6-only listener (IPv4 use --listen 0.0.0.0:port)
        return await asyncio.start_server(self._on_inbound, self.host, self.port)

    async def stop(self):
        self._stopping = True
        self._save_anchors()                                  # before the peers are closed
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            done, pending = await asyncio.wait(self._tasks, timeout=1.5)
            for t in pending:
                t.cancel()                                    # a cancellation racing with a finished future may be lost
            if pending:
                await asyncio.wait(pending, timeout=2.0)
        for p in list(self.peers):
            p.close("node stopping")
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        if self.nat_info and self.nat_info.get("ok"):
            try:
                await asyncio.to_thread(unmap_port_upnp, self.port)
            except Exception:
                pass
        self._save_peers()

    def target_outbound(self) -> int:
        """Minimum healthy outbound connections: below this the node actively asks its peers for more addresses."""
        return max(1, min(self.max_outbound, (self.max_outbound + 1) // 2))

    def _retry_delay(self, addr) -> float:
        """Exponential backoff: 5 s, 10 s, 20 s... capped at RECONNECT_MAX (5 min), per failing address."""
        f = self._fails.get(addr, 0)
        return min(RECONNECT_MAX, RECONNECT_BASE * 2 ** max(0, f - 1)) if f else RECONNECT_BASE
    _retry_delay_max = RECONNECT_MAX

    async def _seek_peers(self, now: float) -> None:
        """Outbound peers below target: ask ready peers for addresses (PEX) and refresh DNS seeds sooner."""
        ready = [p for p in self.ready_peers() if not p.closed]
        for p in ready:
            if now - p.asked_addr_at >= LOW_PEER_GETADDR_COOLDOWN:
                p.asked_addr_at = now
                await p.send("getaddr")
        if ready and now - self._last_seed_resolve >= SEED_RESOLVE_LOW:
            self._last_seed_resolve = now
            await self._resolve_seeds()
        if self.bootstrap_urls and now - self._last_bootstrap >= BOOTSTRAP_LOW:
            await self._fetch_bootstraps()
        if self.relays and now - self._last_relay_seek >= RELAY_SEEK_LOW and self._relay_slots():
            self._last_relay_seek = now
            self._spawn_relay_seek()

    # ---------- bootstrap servers (HTTP peer lists) ----------
    async def _bootstrap_loop(self):
        """Initial fetch, then periodic refreshes (faster when outbound peers are scarce)."""
        while True:
            try:
                await self._fetch_bootstraps()
                low = len([p for p in self.ready_peers() if p.outbound]) < self.target_outbound()
                await asyncio.sleep(BOOTSTRAP_LOW if low else BOOTSTRAP_EVERY)
            except asyncio.CancelledError:
                return
            except Exception as e:
                self._log_loop_error("the bootstrap loop", e)
                await asyncio.sleep(30)

    async def _fetch_bootstraps(self):
        """Fetches configured bootstrap peer lists and admits valid addresses as candidates."""
        if not self.bootstrap_urls:
            return
        self._last_bootstrap = time.time()
        for url in list(self.bootstrap_urls):
            try:
                peers = await asyncio.wait_for(asyncio.to_thread(fetch_bootstrap_list, url), 10)
            except Exception as e:
                self.stats["bootstrap_failed"] += 1
                kind = self.classify_connect_error(e)
                self._record_connect_error(url, kind if kind != "other" else "other", f"bootstrap: {type(e).__name__}: {e}")
                self._warn_once(("bootstrap", url), f"bootstrap {url} failed: {type(e).__name__}: {e}", 120)
                continue
            self.stats["bootstrap_fetches"] += 1
            try:
                source = urlsplit(url).hostname or "bootstrap"
            except Exception:
                source = "bootstrap"
            added = 0
            for pa in peers:
                if pa == (self.host, self.port) or self.is_banned(pa[0]) or pa in self.known_addrs:
                    continue
                if self.book.add(pa, source, self._clock()):
                    added += 1
            self.stats["bootstrap_peers"] += added
            self.log(f"bootstrap {url}: {len(peers)} peer(s) listed, {added} new candidate(s)",
                     "info" if added else "debug")

    # ---------- TCP relay (NAT traversal fallback) ----------
    def _relay_ready(self) -> list:
        return [p for p in self.peers if p.ready and not p.closed and getattr(p, "via_relay", False)]

    def _relay_slots(self) -> bool:
        """True when this node should ask a relay for a peer: it has NO relay-tunnelled peer yet (one is enough
        to sync; more would only pair with the same node again and create duplicates) and is under the hard cap.
        Registrations stay open independently, so other nodes can still reach this one through the relay."""
        if self._relay_ready():
            return False
        relay_peers = [p for p in self.peers if not p.closed and getattr(p, "via_relay", False)]
        return len(relay_peers) < self.max_relay_peers

    def _spawn_relay_seek(self):
        if not self.relays or not self._relay_slots():
            return
        if len(self._relay_dialing) >= len(self.relays):
            return
        for relay in self.relays:
            if relay in self._relay_dialing:
                continue
            self._relay_dialing.add(relay)
            self._tasks = [x for x in self._tasks if not x.done()]
            t = asyncio.create_task(self._relay_seek_once(relay))
            self._tasks.append(t)
            t.add_done_callback(lambda _t, r=relay: self._relay_dialing.discard(r))
            break

    async def _relay_seek_once(self, relay):
        """Asks a relay for a waiting node of our chain and runs the normal P2P handshake over the pipe."""
        r = w = None
        try:
            if not self._relay_slots():
                return
            r, w = await asyncio.wait_for(asyncio.open_connection(*relay), CONNECT_TIMEOUT)
            c = self.node.chain
            reply = await send_control(r, w, {
                "type": "connect", "chain_id": c.params.chain_id, "genesis": c.genesis_block.hash,
                "network": getattr(self.node, "network_name", "custom"),
                "node_id": self.node_id, "port": self.port, "exclude": self.node_id})
            if reply.get("type") != "paired":
                w.close()
                return
            self.stats["relay_paired"] += 1
            peer = Peer(self, r, w, True, relay)
            peer.via_relay = True
            w = None                                  # ownership passed to the peer
            self.log(f"paired through relay {format_hostport(relay)}; starting P2P handshake", "debug")
            await self._run_peer(peer)
        except asyncio.CancelledError:
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass
            raise
        except Exception as e:
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass
            kind = self.classify_connect_error(e)
            self._record_connect_error(format_hostport(relay), kind,
                                       f"relay pairing: {type(e).__name__}: {e}")
            self.log(f"relay {format_hostport(relay)} pairing failed [{kind}]: {type(e).__name__}: {e}", "debug")

    async def _relay_register_loop(self, relay):
        """Keeps this node registered on a relay so dialers of the same chain can reach it through NAT."""
        delay = RECONNECT_BASE
        while True:
            r = w = None
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(*relay), CONNECT_TIMEOUT)
                c = self.node.chain
                reply = await send_control(r, w, {
                    "type": "register", "chain_id": c.params.chain_id, "genesis": c.genesis_block.hash,
                    "network": getattr(self.node, "network_name", "custom"),
                    "node_id": self.node_id, "port": self.port})
                if reply.get("type") != "ok":
                    raise ConnectionError(reply.get("error") or "relay refused registration")
                self.stats["relay_registered"] += 1
                self.log(f"registered with relay {format_hostport(relay)} (waiting for a peer)", "debug")
                raw = await asyncio.wait_for(r.readline(), 360)
                if not raw:
                    raise ConnectionError("relay closed the registration")
                try:
                    line = json.loads(raw.decode("utf-8"))
                except Exception:
                    line = None
                if not isinstance(line, dict) or line.get("type") != "paired":
                    raise ConnectionError("relay registration ended without pairing")
                self.stats["relay_paired"] += 1
                peer = Peer(self, r, w, False, relay)
                peer.via_relay = True
                w = None                              # ownership passed to the peer
                delay = RECONNECT_BASE
                await self._run_peer(peer)
            except asyncio.CancelledError:
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass
                raise
            except Exception as e:
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass
                self.log(f"relay {format_hostport(relay)} registration: {type(e).__name__}: {e}; "
                         f"retrying in {int(delay)}s", "debug")
                await asyncio.sleep(delay)
                delay = min(60, delay * 2)

    async def _resolve_seeds(self):
        """Host-name seeds ("DNS seeds") may resolve to several addresses: all of them (up to a cap) become candidates.
        Both IPv4 and IPv6 are collected (see `resolve_host_addresses`), even on systems whose AF_UNSPEC lookup hides
        one family when the other is available."""
        loop = asyncio.get_running_loop()
        for host, port in list(self.seeds):
            if not group_of(host).startswith("name:"):
                continue                                          # an IP literal: nothing to resolve
            try:
                ips = await resolve_host_addresses(loop, host, port)
            except Exception as e:
                kind = self.classify_connect_error(e)
                self._record_connect_error(format_hostport((host, port)), kind,
                                           f"seed resolve: {type(e).__name__}: {e}")
                self._warn_once(("dns", host), f"cannot resolve seed {host} ({kind}): {type(e).__name__}: {e}", 300)
                continue
            if not ips:
                continue
            random.shuffle(ips)
            for ip in ips[:MAX_SEED_ADDRS]:
                self.book.add((ip, port), host, self._clock())
            self.log(f"seed {host} resolved to {len(ips)} address(es) ({', '.join(ips[:4])}"
                     f"{', ...' if len(ips) > 4 else ''})", "debug")

    @staticmethod
    def _valid_addr(a) -> bool:
        return isinstance(a, tuple) and len(a) == 2 and isinstance(a[0], str) and isinstance(a[1], int)

    def _outbound_groups(self) -> set:
        out = set()
        for p in self.peers:
            a = getattr(p, "addr", None)
            if p.outbound and self._valid_addr(a) and not getattr(p, "via_relay", False):
                g = group_of(a[0])
                if g != "local":
                    out.add(g)
        return out

    def _pick_candidates(self, need: int) -> list:
        now = time.time()
        connected = set()
        for p in self.peers:
            a = getattr(p, "addr", None)
            if self._valid_addr(a):
                connected.add(a)
            lp = getattr(p, "listen_port", 0)
            if not getattr(p, "via_relay", False) and isinstance(lp, int) and 0 < lp < 65536:
                connected.add((a[0], lp))          # already connected/handshaking to that node's listen address
        connected |= {a for a in self._connecting if self._valid_addr(a)}
        connected.add((self.host, self.port))
        own = self.announced_address()
        if own is not None:
            connected.add(own)
        used = self._outbound_groups()
        out = []
        for a in self.anchors:                                    # anchors first (once the retry delay allows it)
            if self._valid_addr(a) and a in self.known_addrs and a not in connected \
                    and now - self.known_addrs[a] > self._retry_delay(a):
                out.append(a)
        cands = []
        for a, t in list(self.known_addrs.items()):
            if not self._valid_addr(a) or a in connected or a in out:
                continue
            if not isinstance(t, (int, float)):
                continue
            if now - t > min(self._retry_delay(a), RECONNECT_MAX) and not self.is_banned(a[0]):
                cands.append(a)
        random.shuffle(cands)

        def _rank(a):
            info = self.book.info.get(a)
            return (0 if (info is not None and getattr(info, "last_success", 0)) else 1, self._fails.get(a, 0))

        # prefer addresses that worked before (but keep group diversity below)
        cands.sort(key=_rank)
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
                if self._stopping or self._task_cancelling(asyncio.current_task()):
                    return
                now = time.time()
                # Direct outbound slots are tracked separately from relay-tunnelled peers: a relay peer must
                # never consume a direct seed slot (nor keep the node permanently "below target" so it would
                # dial the relay over and over creating duplicate pairings).
                outs = [p for p in self.peers
                        if p.outbound and not getattr(p, "via_relay", False)]
                ready_out = sum(1 for p in outs if p.ready and not p.closed)
                low = ready_out < self.target_outbound()
                if now - self._last_seed_resolve > (SEED_RESOLVE_LOW if low else SEED_RESOLVE_EVERY):
                    self._last_seed_resolve = now
                    await self._resolve_seeds()
                if low and self.bootstrap_urls and now - self._last_bootstrap > BOOTSTRAP_LOW:
                    await self._fetch_bootstraps()
                if low and now - self._last_low_seek >= 5:
                    self._last_low_seek = now
                    await self._seek_peers(now)
                if low and self.relays and self._relay_slots() \
                        and now - self._last_relay_seek >= RELAY_SEEK_LOW:
                    self._last_relay_seek = now
                    self._spawn_relay_seek()
                if len(outs) < self.max_outbound:
                    for a in self._pick_candidates(self.max_outbound - len(outs)):
                        if a in self._connecting:
                            continue
                        self.known_addrs[a] = now
                        asyncio.create_task(self.connect(a))
                await asyncio.sleep(1)
            except asyncio.CancelledError:
                return
            except Exception as e:                       # an error here must not kill peer discovery
                self._log_loop_error("the connection loop", e)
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
                        n = random.getrandbits(32)
                        p.ping_nonce = n
                        p.ping_sent_at = now
                        await p.send("ping", {"n": n, PING_STAT_FLAG: 1})
                if now - self._last_refresh > ADDR_REFRESH:        # keep the address table fresh
                    self._last_refresh = now
                    ready = [p for p in self.ready_peers() if not p.closed]
                    if ready:
                        # Ask one ready peer for addresses it knows (independent peers, not only the bootstrap).
                        ask = [p for p in ready if now - p.asked_addr_at >= LOW_PEER_GETADDR_COOLDOWN]
                        if ask:
                            p = random.choice(ask)
                            p.asked_addr_at = now
                            await p.send("getaddr")
                        # Push a small fresh sample to one other peer so knowledge spreads even when healthy.
                        share = [p for p in ready if now - p.shared_at >= ADDR_REFRESH]
                        if share:
                            p = random.choice(share)
                            p.shared_at = now
                            sample = self.book.sample_for_relay(
                                p.addr[0], PEX_PERIODIC_SAMPLE, random,
                                exclude=p.relayed | p.addr_received | {p.addr})
                            if sample:
                                self._mark_relayed(p, sample)
                                self.stats["addr_relayed"] += len(sample)
                                await p.send("addr", [format_hostport(a) for a in sample])
                self._save_peers()                                 # periodic (durable metadata, bounded list)
                self._save_anchors()
            except asyncio.CancelledError:
                return
            except Exception as e:
                self._log_loop_error("the ping loop", e)

    def _note_failure(self, addr) -> None:
        f = self._fails[addr] = self._fails.get(addr, 0) + 1
        if f >= MAX_FAILS and addr not in self.seeds:     # dead address: forget it (never seeds)
            self.book.forget(addr)
            self._fails.pop(addr, None)
            self.log(f"forgetting {format_hostport(addr)} after {f} failures", "debug")

    async def connect(self, addr):
        if self.is_banned(addr[0]) or addr in self._connecting:
            return None
        if any(p.addr == addr and not p.closed for p in self.peers):
            return None
        self._connecting.add(addr)
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(*addr), CONNECT_TIMEOUT)
        except Exception as e:
            self._connecting.discard(addr)
            self._note_failure(addr)
            kind = self.classify_connect_error(e)
            why = kind if kind != "other" else type(e).__name__
            detail = why if kind == "timeout" else f"{type(e).__name__}: {e}"
            self._record_connect_error(format_hostport(addr), kind, detail)
            self.log(f"failed to connect to {format_hostport(addr)} [{kind}]: {detail}", "debug")
            if addr in self.seeds and not self.ready_peers():
                self._warn_once(("seed", addr), f"cannot reach seed {format_hostport(addr)} ({kind}: {detail}); "
                                f"{self._fails.get(addr, 0)} consecutive failure(s), retrying with backoff")
            return None
        self._connecting.discard(addr)
        peer = Peer(self, r, w, True, addr)
        await self._run_peer(peer)          # reconnects are counted on a successful handshake (see _after_handshake)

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
            reason = f"internal error ({type(e).__name__})"
            self._log_loop_error(f"peer {format_hostport(peer.addr)}", e)
        finally:
            peer.close(reason)
            if peer in self.peers:
                self.peers.remove(peer)
            self._on_disconnect(peer)

    def _on_disconnect(self, peer: Peer) -> None:
        why = peer.close_reason or "closed"
        direction = "outbound" if peer.outbound else "inbound"
        if peer.ready:
            self.log(f"peer disconnected: {format_hostport(peer.addr)} ({direction}"
                     f"{' via relay' if peer.via_relay else ''}, id {peer.node_id}) after "
                     f"{int(time.time() - peer.connected_at)}s, {peer.msgs_in} msgs / {peer.bytes_in // 1024} KiB received: "
                     f"{why} [{self._summary()}]", "info")
            if peer.outbound and not getattr(peer, "via_relay", False):
                self.book.mark_success(peer.addr, time.time())
                self._save_peers()
        else:
            self.log(f"connection dropped before the handshake: {format_hostport(peer.addr)} ({direction}): {why}", "debug")
            if peer.outbound and not peer.handshake_error:
                peer.handshake_error = True
                self._record_connect_error(format_hostport(peer.addr), "handshake", why)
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
            await self._on_ping(peer, d)
        elif t == "pong":
            await self._on_pong(peer, d)
        elif t == "verack":
            pass
        elif t == "getaddr":
            now = time.time()
            if now - peer.getaddr_at < GETADDR_COOLDOWN:
                return                                          # answered recently: do not let a peer map the whole table
            peer.getaddr_at = now
            sample = self.book.sample_for_relay(peer.addr[0], MAX_ADDR, random,
                                                exclude=peer.relayed | {peer.addr})
            self._mark_relayed(peer, sample)                    # never send the same address twice to this peer
            self.stats["getaddr_served"] += 1
            self.stats["addr_relayed"] += len(sample)
            await peer.send("addr", [format_hostport(a) for a in sample])
        elif t == "addr":
            await self._on_addr(peer, d)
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

    @staticmethod
    def _valid_announced(d):
        """Validates an announced (height, work) pair. Returns (height, work) or None; never raises.
        height: int (not bool) in [0, MAX_ANNOUNCED_HEIGHT]; work: hex string (<= MAX_ANNOUNCED_WORK_HEX)."""
        if not isinstance(d, dict):
            return None
        h = d.get("h")
        w = d.get("w")
        if isinstance(h, bool) or not isinstance(h, int) or not (0 <= h <= MAX_ANNOUNCED_HEIGHT):
            return None
        if not isinstance(w, str) or not w or len(w) > MAX_ANNOUNCED_WORK_HEX:
            return None
        try:
            work = int(w, 16)
        except ValueError:
            return None
        if work < 0:
            return None
        return h, work

    def _apply_announced(self, peer: Peer, height: int, work: int, now: float) -> bool:
        """Updates a peer's announced height/work after validation. Returns True when the peer announces a chain
        with more accumulated work than ours (a sync should be re-evaluated)."""
        peer.height = height
        peer.work = work
        peer.last_stat_at = now
        peer.stat_updates += 1
        self.stats["stat_updates"] += 1
        local = self.node.chain.total_work
        return work > local or (work == local and height > self.node.chain.height)

    async def _on_ping(self, peer: Peer, d):
        """Ping: answers pong. New peers send {"n": nonce, "q": 1} and get back our current height/work;
        old peers send {"n": nonce} and receive the exact echo (legacy behaviour)."""
        now = time.time()
        if isinstance(d, dict) and d.get(PING_STAT_FLAG) == 1:
            await peer.send("pong", {"n": d.get("n"), "h": self.node.chain.height,
                                     "w": format(self.node.chain.total_work, "x")})
            return
        await peer.send("pong", d)
        # tolerate a peer that volunteers stats in its ping
        if isinstance(d, dict) and ("h" in d or "w" in d):
            v = self._valid_announced(d)
            if v is None:
                self.stats["stat_invalid"] += 1
                return
            if self._apply_announced(peer, v[0], v[1], now):
                await self.node.maybe_sync(peer)

    async def _on_pong(self, peer: Peer, d):
        """Pong: when it answers our stats ping (matching nonce, recent), validates and applies the peer's
        announced height/work. Invalid, stale or unsolicited pongs never change peer state."""
        if not isinstance(d, dict):
            return
        if "h" not in d and "w" not in d:
            return                                    # legacy echo: nothing to learn
        now = time.time()
        n = d.get("n")
        if peer.ping_nonce is None or n != peer.ping_nonce or now - peer.ping_sent_at > PONG_STAT_TTL:
            self.stats["stat_invalid"] += 1
            return
        v = self._valid_announced(d)
        if v is None:
            self.stats["stat_invalid"] += 1
            return
        peer.ping_nonce = None                        # one pong per ping: no replay
        if self._apply_announced(peer, v[0], v[1], now):
            await self.node.maybe_sync(peer)

    async def _on_version(self, peer: Peer, d):
        node = self.node
        expected_network = getattr(node, "network_name", "custom")
        try:
            chain_id = d["chain_id"]
            genesis = d["genesis"]
            proto_ok = d["proto"] == PROTOCOL_VERSION
            identity_ok = (chain_id == node.chain.params.chain_id
                           and genesis == node.chain.genesis_block.hash)
            # `network` is the human identifier of the network (mainnet/testnet/custom). New nodes always
            # send it; a peer that omits it (older build) is still accepted if chain_id and genesis match.
            network_ok = True
            if "network" in d and d.get("network") is not None:
                network_ok = isinstance(d["network"], str) and d["network"] == expected_network
            ok = isinstance(d, dict) and proto_ok and identity_ok and network_ok
        except Exception:
            ok = False
            proto_ok = identity_ok = network_ok = False
            chain_id = genesis = None
        if not ok:
            if isinstance(d, dict) and not (proto_ok and identity_ok and network_ok):
                why = ("incompatible protocol version" if not proto_ok else
                       "incompatible network identifier" if not identity_ok and network_ok else
                       "incompatible network (chain_id/genesis/network mismatch)")
                self.stats["incompatible_refused"] = self.stats.get("incompatible_refused", 0) + 1
                peer.handshake_error = True
                self._record_connect_error(format_hostport(peer.addr), "handshake", why)
                self.log(f"{peer}: connection rejected: {why} "
                         f"(peer chain_id={d.get('chain_id')!r} genesis={str(d.get('genesis'))[:12]!r} "
                         f"network={d.get('network')!r}; ours chain_id={node.chain.params.chain_id!r} "
                         f"genesis={node.chain.genesis_block.hash[:12]!r} network={expected_network!r})", "info")
            peer.misbehave(100, "incompatible version/network")
            return
        if d["nonce"] == self.node_id:
            peer.close("connected to ourselves")
            self.book.forget(peer.addr)
            return
        peer.node_id = d["nonce"]
        dup = next((p for p in self.peers
                    if p is not peer and not p.closed and p.node_id == peer.node_id), None)
        if dup is not None and not self._resolve_duplicate(peer, dup):
            return
        peer.network = d.get("network") if isinstance(d.get("network"), str) else ""
        caps = d.get("caps", [])
        peer.caps = frozenset(c for c in caps[:8] if isinstance(c, str) and len(c) <= 16) if isinstance(caps, list) else frozenset()
        agent = d.get("agent", "")
        peer.agent = re.sub(r"[^A-Za-z0-9._/+-]", "?", agent[:48]) if isinstance(agent, str) else ""
        v = self._valid_announced({"h": d.get("height", 0), "w": d.get("work", "0")})
        if v is None:
            self.stats["stat_invalid"] += 1
            peer.height, peer.work = 0, 0
        else:
            peer.height, peer.work = v
            peer.last_stat_at = time.time()
        lp = d.get("port", 0)
        peer.listen_port = lp if isinstance(lp, int) and 0 < lp < 65536 else 0
        if not peer.outbound and peer.listen_port and not peer.via_relay:
            self.book.add((peer.addr[0], peer.listen_port), peer.addr[0], self._clock())
            self.book.mark_success((peer.addr[0], peer.listen_port), self._clock())
        await peer.send("verack")

    def _note_connection_identity(self, peer: Peer) -> bool:
        """Records a completed handshake and returns True when it is a reconnection to a node/address we had
        already connected to successfully (either direction). Only called after a full handshake, so a failed
        attempt or a rejected duplicate never counts. Bounded to avoid unbounded growth."""
        if len(self._seen_nodes) > 10_000:
            self._seen_nodes = set(list(self._seen_nodes)[-5_000:])
        if len(self._seen_addrs) > 10_000:
            self._seen_addrs = set(list(self._seen_addrs)[-5_000:])
        is_reconnect = (peer.node_id in self._seen_nodes
                        or (peer.outbound and peer.addr in self._seen_addrs))
        self._seen_nodes.add(peer.node_id)
        if peer.outbound:
            self._seen_addrs.add(peer.addr)
        return is_reconnect

    def _resolve_duplicate(self, peer: Peer, dup: Peer) -> bool:
        """Decides which of two connections to the same node survives. Returns True to keep `peer` (closing
        `dup`), False after closing `peer`. Direct connections use a deterministic tie-break identical on both
        sides: keep the connection initiated by the node with the smaller node_id. Relay pairings keep the
        existing connection (as before). This prevents simultaneous redials from closing both connections."""
        if peer.via_relay or dup.via_relay:
            peer.handshake_error = True
            peer.close("duplicate connection to the same node")
            return False
        want_self_initiated = self.node_id < peer.node_id
        if bool(peer.outbound) == want_self_initiated:
            dup.handshake_error = True
            dup.close("duplicate connection to the same node")
            return True
        peer.handshake_error = True
        peer.close("duplicate connection to the same node")
        return False

    async def _after_handshake(self, peer: Peer):
        if peer.via_relay and len([p for p in self.peers if p is not peer and p.ready and not p.closed
                                   and getattr(p, "via_relay", False)]) >= self.max_relay_peers:
            peer.handshake_error = True
            peer.close("relay peer cap reached")
            return
        dup = next((q for q in self.peers
                    if q is not peer and q.ready and not q.closed and q.node_id == peer.node_id), None)
        if dup is not None:
            # Two relay pairings (or a simultaneous dial) can reach the same node twice. Relay pairings keep the
            # existing connection. For direct connections, both sides apply the same deterministic tie-break:
            # keep the connection initiated by the node with the smaller node_id, so a simultaneous redial can
            # never make both sides close their connections and leave the pair permanently disconnected.
            if not self._resolve_duplicate(peer, dup):
                return
        self._fails.pop(peer.addr, None)
        self._strikes.pop(norm_host(peer.addr[0]), None)
        if self._note_connection_identity(peer):
            self.stats["reconnects"] += 1
        self.stats["connected_total"] += 1
        if peer.outbound and not peer.via_relay:
            self.book.mark_success(peer.addr, time.time())
        # Gossip the new participant's address to the other ready peers (PEX): one hop, deduplicated,
        # never echoed back to a peer that already has it. The handshake still validates every address.
        # Relay peers expose only the relay endpoint, never the node's real (private) address.
        announce = None
        if not peer.via_relay:
            own = self.announced_address()
            if own is not None:
                announce = own
            elif peer.listen_port:
                announce = (peer.addr[0], peer.listen_port)
            elif peer.outbound:
                announce = peer.addr
            # an inbound peer that did not announce a listen port has only an ephemeral source port: do not gossip it
        if announce is not None and not self._is_self_addr(announce) and peer.addr != (self.host, self.port):
            own = self.announced_address()
            if own is None or announce != own:
                self.book.add(announce, peer.addr[0], self._clock())
            await self._relay_addrs([announce], origin=peer)
        self.log(f"peer connected: {format_hostport(peer.addr)} ({'outbound' if peer.outbound else 'inbound'}"
                 f"{' via relay' if peer.via_relay else ''}, "
                 f"id {peer.node_id}, network {peer.network or '?'}, height {peer.height}, "
                 f"agent {peer.agent or '?'}, caps {','.join(sorted(peer.caps)) or '-'}) [{self._summary()}]", "info")
        peer.asked_addr_at = time.time()
        await peer.send("getaddr")
        sample = self.book.sample_for_relay(peer.addr[0], MAX_ADDR, random,
                                            exclude=peer.relayed | {peer.addr})
        if sample:
            self._mark_relayed(peer, sample)
            self.stats["addr_relayed"] += len(sample)
            await peer.send("addr", [format_hostport(a) for a in sample])
        await peer.send("getmempool")
        self._save_peers()
        self._save_anchors()
        await self.node.maybe_sync(peer)

    async def _on_addr(self, peer: Peer, d):
        """PEX intake: validates each address, skips duplicates/echoes/self, caps what one connection can add
        and never trusts an announced address (the P2P handshake still validates the peer)."""
        if not isinstance(d, list):
            return peer.misbehave(10, "invalid addr")
        now = self._clock()
        added = 0
        new_addrs = []
        for a in d[:MAX_ADDR]:
            try:
                pa = parse_hostport(a) if isinstance(a, str) and len(a) <= 300 else None
            except ValidationError:
                pa = None
            if pa is None:
                self.stats["addr_rejected"] += 1
                peer.misbehave(5, "invalid addr")
                continue
            if pa == peer.addr or self._is_self_addr(pa):
                continue                                        # a peer cannot teach us its own/our address
            if pa in self.known_addrs or pa in peer.addr_received:
                self.stats["addr_rejected"] += 1
                continue                                        # duplicate / loop: silently ignore
            if len(peer.addr_received) >= 4 * MAX_ADDR:
                peer.addr_received.clear()
            peer.addr_received.add(pa)
            if peer.pex_new >= MAX_ADDR_LEARNED_PER_PEER:
                if not peer.pex_flooded:
                    peer.pex_flooded = True
                    peer.misbehave(20, "addr flood (too many new addresses from one peer)")
                self.stats["addr_rejected"] += 1
                continue
            if self.book.add(pa, peer.addr[0], now):
                added += 1
                peer.pex_new += 1
                self.stats["addr_learned"] += 1
                new_addrs.append(pa)
            else:
                self.stats["addr_rejected"] += 1
        if added:
            self._save_peers()
            # Progressive propagation: newly admitted valid addresses are forwarded to other ready peers
            # (bounded, deduplicated, never back to the origin). This lets knowledge spread hop by hop
            # without any central registry and survives the original bootstrap going offline.
            await self._relay_addrs(new_addrs[:PEX_FORWARD_MAX], origin=peer)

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
            peer.remember(h)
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
        await peer.send("blocks", {"blocks": [b.to_dict() for b in blocks], "more": more,
                                   "height": chain.height, "work": format(chain.total_work, "x")})

    # ---------- broadcast ----------
    async def broadcast_inv(self, blocks=(), txs=(), exclude=None):
        for p in self.ready_peers():
            if p is exclude:
                continue
            nb = [h for h in blocks if h not in p.known]
            nt = [h for h in txs if h not in p.known]
            if nb or nt:
                for h in nb + nt:
                    p.remember(h)
                await p.send("inv", {"blocks": nb, "txs": nt})
