"""Local-network peer discovery (UDP beacons) for automatic bootstrap.

A node with discovery enabled (the default) periodically sends a small JSON beacon on UDP and listens for beacons from
other nodes on the same LAN. A beacon carries the sender's `chain_id` and genesis block hash; a node only learns a peer
whose chain/genesis matches its own (a node on another network is ignored). Nothing is trusted beyond the address hint:
the normal P2P handshake still validates protocol version, `chain_id` and genesis hash before a peer is used.

The datagram layer is deliberately small and stateless: no authority, no signed records, no relay over the Internet.
`--no-discover` disables it; `--discover-port` changes the UDP port (default 8334). Nodes on the same machine can share
the port (SO_REUSEADDR/SO_REUSEPORT), which also makes multi-node local tests possible.
"""
import asyncio
import json
import socket
import time

from ..logs import noop_log

DISCOVERY_PORT = 8334
MAGIC = "auleon/discover/1"
MULTICAST_GROUP = "239.255.83.33"
MAX_DATAGRAM = 2048
REPLY_COOLDOWN = 1.0                 # s between unicast replies to discovery requests from the same host


def make_beacon(chain_id: str, genesis: str, p2p_port: int, node_id: str, api: str | None = None,
                request: bool = False, network: str | None = None) -> dict:
    d = {"magic": MAGIC, "chain_id": chain_id, "genesis": genesis, "port": int(p2p_port), "node": node_id}
    if network:
        d["network"] = network
    if api:
        d["api"] = api
    if request:
        d["request"] = True
    return d


def parse_beacon(data: bytes):
    """Returns the decoded dict if it is a well-formed discovery datagram, else None."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_DATAGRAM:
        return None
    try:
        d = json.loads(data.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(d, dict) or d.get("magic") != MAGIC:
        return None
    return d


def matches_network(d: dict, chain_id: str, genesis: str, network: str | None = None) -> bool:
    if d.get("chain_id") != chain_id or d.get("genesis") != genesis:
        return False
    # The network identifier is checked when both sides announce it (older beacons may omit it).
    if network is not None and d.get("network") is not None and d.get("network") != network:
        return False
    return True


def valid_peer_port(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 < v < 65536


def _make_socket(port: int, bind: str = "0.0.0.0", family: int = socket.AF_INET) -> socket.socket:
    if family == socket.AF_INET6:
        return _make_socket6(port, bind)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        s.bind((bind, port))
    except OSError:
        s.close()
        raise
    # best-effort multicast membership (loopback included so nodes on one machine see each other)
    try:
        mreq = socket.inet_aton(MULTICAST_GROUP) + socket.inet_aton(bind if bind != "0.0.0.0" else "127.0.0.1")
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    except OSError:
        pass
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
    except OSError:
        pass
    s.setblocking(False)
    return s


def _make_socket6(port: int, bind: str = "::") -> socket.socket:
    """Best-effort IPv6 UDP socket for LAN discovery (separate from IPv4; never required)."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    try:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    except OSError:
        pass
    s.bind((bind, port))
    s.setblocking(False)
    return s


class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, discovery):
        self.discovery = discovery

    def datagram_received(self, data, addr):
        try:
            self.discovery.handle_datagram(data, addr)
        except Exception as e:                      # a malformed datagram must never kill discovery
            self.discovery.log(f"discovery datagram error: {type(e).__name__}", "debug")

    def error_received(self, exc):
        pass


class LanDiscovery:
    def __init__(self, node, port: int = DISCOVERY_PORT, interval: float = 15.0, targets=(), bind: str = "0.0.0.0",
                 api_advertise: str | None = None, log=noop_log):
        self.node = node
        self.port = port
        self.interval = interval
        self.targets = tuple(targets)
        self.bind = bind
        self.api_advertise = api_advertise
        self.log = log
        self.transport = None
        self.transport6 = None
        self._sock = None
        self._sock6 = None
        self._task = None
        self._replies: dict = {}
        self.started = False
        self.learned = 0
        self.received = 0

    def _beacon(self, request: bool = False) -> bytes:
        c = self.node.chain
        return json.dumps(make_beacon(c.params.chain_id, c.genesis_block.hash, self.node.p2p.port,
                                      self.node.p2p.node_id, self.api_advertise, request=request,
                                      network=getattr(self.node, "network_name", None))).encode()

    def _destinations(self) -> list:
        """Beacon destinations: IPv4 broadcast/multicast/loopback plus IPv6 loopback, then the configured targets.
        Targets accept `host:port`, `[IPv6]:port` and bare hosts (default discovery port)."""
        from ..errors import ValidationError
        from ..network.addrbook import parse_hostport
        dests = [("255.255.255.255", self.port), (MULTICAST_GROUP, self.port), ("127.0.0.1", self.port),
                 ("ff02::1", self.port), ("::1", self.port)]
        for t in self.targets:
            if isinstance(t, str):
                try:
                    dests.append(parse_hostport(t, self.port))
                except ValidationError:
                    continue                                # ignore a malformed target instead of crashing discovery
            elif isinstance(t, tuple) and len(t) == 2:
                try:
                    dests.append((str(t[0]), int(t[1])))
                except (TypeError, ValueError):
                    continue
        seen, out = set(), []
        for d in dests:
            if d not in seen:
                seen.add(d)
                out.append(d)
        return out

    def send_beacon(self, request: bool = False, dest=None) -> None:
        raw = self._beacon(request=request)
        for d in ([dest] if dest else self._destinations()):
            host = d[0]
            if ":" in host:
                if self.transport6 is None:
                    continue                                # IPv6 discovery unavailable on this host
                try:
                    self.transport6.sendto(raw, d)
                except OSError:
                    pass                                    # e.g. link-local multicast without scope id
            else:
                if self.transport is None:
                    continue
                try:
                    self.transport.sendto(raw, d)
                except OSError:
                    pass

    def handle_datagram(self, data, addr) -> None:
        d = parse_beacon(data)
        if d is None:
            return
        self.received += 1
        host = addr[0]
        if d.get("request"):
            # A wallet (or a node) asks who is here: reply unicast with our beacon, rate-limited per host.
            if host != "127.0.0.1" and not _private_host(host):
                return                                  # never answer public Internet scanners
            now = time.monotonic()
            if now - self._replies.get(host, -1e9) < REPLY_COOLDOWN:
                return
            self._replies[host] = now
            self.send_beacon(dest=(host, addr[1]))
            return
        c = self.node.chain
        if not matches_network(d, c.params.chain_id, c.genesis_block.hash,
                               getattr(self.node, "network_name", None)):
            return                                      # another network: ignored (handshake would reject it anyway)
        if d.get("node") == self.node.p2p.node_id:
            return                                      # our own beacon
        port = d.get("port")
        if not valid_peer_port(port):
            return
        self.node.p2p.learn_peer((host, port), "discovery")
        self.learned += 1

    async def start(self) -> bool:
        loop = asyncio.get_running_loop()
        try:
            self._sock = _make_socket(self.port, self.bind)
        except OSError as e:
            self.log(f"LAN discovery disabled: cannot bind UDP :{self.port} ({type(e).__name__})", "warning")
            return False
        self.transport, _ = await loop.create_datagram_endpoint(lambda: _Protocol(self), sock=self._sock)
        try:                                                # IPv6 is optional: IPv4 discovery still works without it
            self._sock6 = _make_socket6(self.port, "::")
            self.transport6, _ = await loop.create_datagram_endpoint(lambda: _Protocol(self), sock=self._sock6)
        except OSError:
            self._sock6 = None
            self.transport6 = None
        self.started = True
        self._task = asyncio.create_task(self._loop())
        self.log(f"LAN discovery on UDP :{self.port} (beacon every {self.interval:.0f}s"
                 + (", IPv4+IPv6" if self.transport6 else ", IPv4") + ")", "info")
        return True

    async def _loop(self):
        try:
            self.send_beacon(request=True)              # ask existing nodes once at startup
            self.send_beacon()
            while True:
                await asyncio.sleep(self.interval)
                self.send_beacon()
                if not self.node.p2p.ready_peers():
                    self.send_beacon(request=True)
        except asyncio.CancelledError:
            return
        except Exception as e:
            self.log(f"discovery loop error: {type(e).__name__}", "debug")

    async def stop(self):
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        if self.transport:
            self.transport.close()
            self.transport = None
        if self.transport6:
            self.transport6.close()
            self.transport6 = None
        self._sock = None
        self._sock6 = None
        self.started = False


def _private_host(host: str) -> bool:
    import ipaddress
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local
