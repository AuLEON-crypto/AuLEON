"""Peer-address bookkeeping for a public network: parsing, network groups, admission limits, seeds.

Why this exists (eclipse resistance). An attacker who controls every connection of a node can feed it a fake chain
(or hide the real one). The usual levers are cheap IP addresses and a node that learns peers from whoever talks first.
The rules here make that more expensive, without any central authority:

* **Groups.** Addresses are grouped by network (`/16` for IPv4, `/32` for IPv6). Outbound connections go to different groups,
  inbound slots per group are capped, and the address table accepts only a few entries per group and per *source* group:
  one hosting provider cannot fill the table or all the connections, whatever number of IPs it rents inside one range.
* **Routability.** A peer on a public address can never make this node dial loopback / private / link-local addresses
  (SSRF-style probing of the operator's LAN). Peers on private addresses (local testnets) can still exchange private ones.
* **Seeds are configuration, not authority.** `--seed` / `--seeds-file` are only bootstrap hints: a host name may resolve to
  several addresses (a "DNS seed"); seeds are retried forever but carry no special trust once connected.

Everything in this module is pure (no sockets, injectable clock) so it can be tested exhaustively.
"""
import ipaddress
import re
from dataclasses import dataclass, field

from ..errors import ValidationError

MAX_KNOWN = 2000                 # entries in the address table
MAX_PER_GROUP = 16               # entries from one network group (/16, /32)
MAX_PER_SOURCE_GROUP = 64        # entries one source group (the peers that told us) may contribute
MAX_SEED_ADDRS = 16              # addresses taken from one seed host name
_HOST_RX = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


# ------------------------------------------------------------------ parsing
def parse_hostport(s, default_port: int | None = None) -> tuple:
    """`host:port`, `[v6]:port`, bare host (with `default_port`) or an already parsed tuple -> `(host, port)`.
    Raises ValidationError (never anything else) for anything that is not a plausible endpoint."""
    if isinstance(s, tuple) and len(s) == 2 and isinstance(s[0], str) and isinstance(s[1], int):
        host, port = s
    elif isinstance(s, str):
        s = s.strip()
        if s.startswith("["):                                   # [::1]:8333
            host, sep, rest = s[1:].partition("]")
            if not sep:
                raise ValidationError("invalid endpoint")
            if rest == "" and default_port:
                port = default_port
            elif rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])
            else:
                raise ValidationError("invalid port")
        elif s.count(":") == 1:
            host, _, p = s.partition(":")
            port = int(p) if p.isdigit() else None
        elif s.count(":") == 0 and default_port:
            host, port = s, default_port
        else:
            raise ValidationError("invalid endpoint")
    else:
        raise ValidationError("invalid endpoint")
    if port is None or not 0 < port < 65536:
        raise ValidationError("invalid port")
    if not isinstance(host, str) or not host or host.startswith("-"):
        raise ValidationError("invalid host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_RX.match(host):
            raise ValidationError("invalid host name") from None
    return (host, port)


def format_hostport(addr: tuple) -> str:
    h, p = addr
    return f"[{h}]:{p}" if ":" in h else f"{h}:{p}"


def load_seeds_file(path: str) -> list:
    """One endpoint per line; `#` starts a comment; blank lines ignored. Invalid lines raise (a typo in a seeds file should be
    loud at startup, not silently shrink the bootstrap set)."""
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                out.append(parse_hostport(line))
            except ValidationError as e:
                raise ValidationError(f"{path}:{n}: {e}") from None
    return out


# ------------------------------------------------------------------ classification
def _ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def is_routable(host: str) -> bool:
    """True only for globally routable IP literals. Host names are not routable until resolved."""
    ip = _ip(host)
    return bool(ip is not None and ip.is_global and not ip.is_multicast)


def is_local(host: str) -> bool:
    """Loopback / private / link-local literal (local testnets)."""
    ip = _ip(host)
    return bool(ip is not None and (ip.is_loopback or ip.is_private or ip.is_link_local))


def group_of(host: str) -> str:
    """Network group used for diversity limits. Local addresses all share the exempt group `local`."""
    ip = _ip(host)
    if ip is None:
        return "name:" + host.lower()
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not ip.is_global:
        return "local"
    if ip.version == 4:
        return "4:" + ".".join(str(ip).split(".")[:2])
    return "6:" + ":".join(ip.exploded.split(":")[:2])


def may_learn(addr: tuple, from_host: str) -> bool:
    """A routable peer cannot make us dial non-routable addresses; local peers may share local ones.
    Host names are NOT learnable from peers (AULN-002): they cannot be classified as routable before DNS
    resolution and could resolve to loopback/private addresses. Seeds are configured explicitly (`force=True`)."""
    if _ip(addr[0]) is None:
        return False
    if is_routable(addr[0]):
        return True
    return not is_routable(from_host)


# ------------------------------------------------------------------ the table
@dataclass
class AddrInfo:
    source_group: str
    first_seen: float
    last_success: float = 0.0
    last_attempt: float = 0.0


@dataclass
class AddrBook:
    """Admission policy for the address table. `known` maps `(host, port) -> last attempt time` and is the same dict the
    P2P class exposes as `known_addrs`, so existing code keeps working."""
    known: dict
    max_known: int = MAX_KNOWN
    per_group: int = MAX_PER_GROUP
    per_source_group: int = MAX_PER_SOURCE_GROUP
    protected: set = field(default_factory=set)       # seeds: never evicted, never counted against the caps
    info: dict = field(default_factory=dict)

    def _count(self, pred) -> int:
        return sum(1 for a in self.known if a not in self.protected and pred(a))

    def add(self, addr: tuple, source_host: str, now: float, *, force: bool = False) -> bool:
        """Adds `addr` learned from `source_host`. Returns True if it was admitted (or already known).
        Protected seeds never count against `max_known`; the table rejects new entries once full (bounded growth)."""
        if addr in self.known:
            return True
        if not force:
            if not may_learn(addr, source_host):
                return False
            g, sg = group_of(addr[0]), group_of(source_host)
            if g != "local" and self._count(lambda a: group_of(a[0]) == g) >= self.per_group:
                return False
            if self._count(lambda a: self.info.get(a) is not None and self.info[a].source_group == sg) >= self.per_source_group:
                return False
            if self._count(lambda a: True) >= self.max_known:
                return False
            self.info[addr] = AddrInfo(sg, now)
        self.known[addr] = 0
        return True

    def forget(self, addr: tuple) -> None:
        self.known.pop(addr, None)
        self.info.pop(addr, None)

    def mark_success(self, addr: tuple, now: float) -> None:
        i = self.info.get(addr)
        if i is None:
            i = self.info[addr] = AddrInfo("local", now)
        i.last_success = now

    def sample_for_relay(self, to_host: str, n: int, rnd, exclude=()) -> list:
        """Addresses to hand to a peer: routable ones to routable peers (never leak our LAN), group-diverse.
        `exclude` holds addresses already sent to that peer or announced by it, so PEX does not echo addresses
        back and cannot loop."""
        skip = set(exclude)
        pool = [a for a in self.known if a not in skip]
        if is_routable(to_host):
            pool = [a for a in pool if is_routable(a[0])]
        rnd.shuffle(pool)
        out, per_group = [], {}
        for a in pool:
            g = group_of(a[0])
            if g != "local" and per_group.get(g, 0) >= 2:        # never more than 2 per group in one reply
                continue
            per_group[g] = per_group.get(g, 0) + 1
            out.append(a)
            if len(out) >= n:
                break
        return out
