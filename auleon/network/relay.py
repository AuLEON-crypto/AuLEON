"""TCP rendezvous relay for nodes that cannot accept direct inbound connections (NAT, CGNAT, mobile hotspot).

How it works (a tiny pre-handshake control line, then the normal AuLEØN P2P stream is piped untouched):

* A node behind NAT keeps one or more TCP connections open to a relay and sends
  `{"type":"register","chain_id":...,"genesis":...,"network":...,"node_id":...,"port":...}\\n`.
  The relay answers `{"type":"ok"}\\n` and parks the socket as a waiting registrant.
* Another node that wants a peer connects to the relay and sends
  `{"type":"connect","chain_id":...,"genesis":...,"network":...,"exclude":<own node_id>}\\n`.
  The relay pairs it with a waiting registrant of the SAME chain_id/genesis/network (never another
  node of the same node_id), answers `{"type":"paired"}\\n` on both sockets and pipes bytes in both
  directions. Both nodes then run the normal `version`/`verack` handshake over the pipe, so the relay
  is not trusted: wrong networks, incompatible protocol versions and invalid blocks are still refused.

The relay never parses P2P messages and holds no chain state; it only sees chain_id/genesis/network
(public identifiers already sent in every `version`) and the node id.
"""
import asyncio
import json
import socket
import time

from ..logs import exc_label, noop_log
from .addrbook import format_hostport

MAX_CONTROL_LINE = 2048
CONTROL_TIMEOUT = 10
REGISTER_TTL = 300
MAX_REGISTERED = 512
MAX_PER_CHAIN = 128
MAX_ACTIVE_PAIRS = 256


def _valid_identity(d: dict) -> bool:
    if not isinstance(d, dict):
        return False
    for k in ("chain_id", "genesis", "network"):
        v = d.get(k)
        if not isinstance(v, str) or not v or len(v) > 128:
            return False
    nid = d.get("node_id")
    if not isinstance(nid, str) or not nid or len(nid) > 64:
        return False
    port = d.get("port", 0)
    if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port < 65536):
        return False
    return True


class RelayServer:
    def __init__(self, host="0.0.0.0", port=8335, log=noop_log, max_registered=MAX_REGISTERED,
                 max_per_chain=MAX_PER_CHAIN, max_active_pairs=MAX_ACTIVE_PAIRS, register_ttl=REGISTER_TTL,
                 control_timeout=CONTROL_TIMEOUT):
        self.host, self.port = host, port
        self.log = log
        self.max_registered = max_registered
        self.max_per_chain = max_per_chain
        self.max_active_pairs = max_active_pairs
        self.register_ttl = register_ttl
        self.control_timeout = control_timeout
        self._server = None
        self._status_server = None
        self.status_port = None
        self._started_at = None
        self._registrants: list[dict] = []          # waiting registrations (FIFO)
        self._active_pairs = 0
        self._tasks: set = set()
        self.stats = {"registered": 0, "paired": 0, "rejected": 0, "errors": 0}

    @property
    def listening(self) -> bool:
        return self._server is not None

    async def start(self):
        if self.host == "::":
            try:
                sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                sock.bind(("::", self.port))
                sock.listen(128)
                sock.setblocking(False)
                self._server = await asyncio.start_server(self._on_client, sock=sock)
            except OSError:
                self._server = await asyncio.start_server(self._on_client, self.host, self.port)
        else:
            self._server = await asyncio.start_server(self._on_client, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]
        self._started_at = time.time()
        self.log(f"relay listening on {format_hostport((self.host, self.port))}", "info")

    async def start_status_server(self, host: str = "127.0.0.1", port: int = 0):
        """Optional read-only HTTP endpoint (`GET /health`, `/status`, `/metrics`) for monitoring a relay."""
        self._status_server = await asyncio.start_server(self._on_status, host, port)
        self.status_port = self._status_server.sockets[0].getsockname()[1]
        self.log(f"relay status HTTP on {format_hostport((host, self.status_port))}", "info")
        return self.status_port

    async def _on_status(self, reader, writer):
        try:
            raw = await asyncio.wait_for(reader.readline(), 3)
            parts = raw.decode("latin-1", "replace").split()
            path = parts[1].split("?", 1)[0] if len(parts) >= 2 else "/"
            doc = self.status()
            if path in ("/health", "/healthz", "/status", "/metrics", "/"):
                body = json.dumps(doc, separators=(",", ":")).encode()
                status = "200 OK"
            else:
                body = b'{"error":"not found"}'
                status = "404 Not Found"
            head = (f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\n"
                    f"Connection: close\r\n\r\n").encode()
            writer.write(head + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._status_server:
            self._status_server.close()
            await self._status_server.wait_closed()
            self._status_server = None
        for r in list(self._registrants):
            self._close_registrant(r)
        self._registrants.clear()
        for t in list(self._tasks):
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks.clear()

    def _spawn(self, coro):
        t = asyncio.create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        return t

    @staticmethod
    def _close_registrant(entry: dict):
        for w in (entry.get("writer"),):
            try:
                w.close()
            except Exception:
                pass

    def _prune(self):
        now = time.time()
        alive = []
        for r in self._registrants:
            if r["writer"].is_closing() or now - r["at"] > self.register_ttl:
                self._close_registrant(r)
            else:
                alive.append(r)
        self._registrants = alive

    async def _send_line(self, writer, obj):
        writer.write((json.dumps(obj, separators=(",", ":")) + "\n").encode())
        await writer.drain()

    async def _on_client(self, reader, writer):
        try:
            raw = await asyncio.wait_for(reader.readline(), self.control_timeout)
        except Exception:
            writer.close()
            return
        if not raw or len(raw) > MAX_CONTROL_LINE:
            writer.close()
            return
        try:
            msg = json.loads(raw.decode("utf-8"))
        except Exception:
            self.stats["rejected"] += 1
            writer.close()
            return
        kind = msg.get("type") if isinstance(msg, dict) else None
        if kind == "register":
            await self._handle_register(msg, reader, writer)
        elif kind == "connect":
            await self._handle_connect(msg, reader, writer)
        else:
            self.stats["rejected"] += 1
            try:
                await self._send_line(writer, {"type": "error", "error": "unknown request"})
            except Exception:
                pass
            writer.close()

    async def _handle_register(self, msg: dict, reader, writer):
        self._prune()
        if not _valid_identity(msg):
            self.stats["rejected"] += 1
            try:
                await self._send_line(writer, {"type": "error", "error": "invalid registration"})
            except Exception:
                pass
            writer.close()
            return
        key = (msg["chain_id"], msg["genesis"], msg["network"])
        same_chain = sum(1 for r in self._registrants if r["key"] == key)
        if len(self._registrants) >= self.max_registered or same_chain >= self.max_per_chain:
            self.stats["rejected"] += 1
            try:
                await self._send_line(writer, {"type": "error", "error": "relay full"})
            except Exception:
                pass
            writer.close()
            return
        try:
            await self._send_line(writer, {"type": "ok"})
        except Exception:
            writer.close()
            return
        entry = {"key": key, "node_id": msg["node_id"], "port": msg.get("port", 0), "writer": writer,
                 "reader": reader, "at": time.time(), "paired": asyncio.get_running_loop().create_future()}
        self._registrants.append(entry)
        self.stats["registered"] += 1
        try:
            await asyncio.wait_for(entry["paired"], self.register_ttl)
        except asyncio.TimeoutError:
            if entry in self._registrants:
                self._registrants.remove(entry)
            try:
                await self._send_line(writer, {"type": "error", "error": "registration expired"})
            except Exception:
                pass
            writer.close()
        except asyncio.CancelledError:
            if entry in self._registrants:
                self._registrants.remove(entry)
            writer.close()
            raise
        # When paired, _handle_connect owns both sockets and the piping.

    async def _handle_connect(self, msg: dict, reader, writer):
        self._prune()
        if not _valid_identity(msg) or self._active_pairs >= self.max_active_pairs:
            self.stats["rejected"] += 1
            try:
                await self._send_line(writer, {"type": "error", "error": "invalid request or relay busy"})
            except Exception:
                pass
            writer.close()
            return
        key = (msg["chain_id"], msg["genesis"], msg["network"])
        exclude = msg.get("exclude")
        target = None
        for r in self._registrants:
            if r["key"] == key and r["node_id"] != exclude and not r["paired"].done() \
                    and not r["writer"].is_closing():
                target = r
                break
        if target is None:
            self.stats["rejected"] += 1
            try:
                await self._send_line(writer, {"type": "error", "error": "no waiting peer"})
            except Exception:
                pass
            writer.close()
            return
        self._registrants.remove(target)
        target["paired"].set_result(True)
        self.stats["paired"] += 1
        self._active_pairs += 1
        self._spawn(self._pair(target, reader, writer))
        self.log(f"relay paired a waiting node of {key[0]} with a dialer", "debug")

    async def _pair(self, target: dict, dialer_reader, dialer_writer):
        r1, w1 = target["reader"], target["writer"]
        r2, w2 = dialer_reader, dialer_writer
        try:
            await self._send_line(w1, {"type": "paired"})
            await self._send_line(w2, {"type": "paired"})
        except Exception:
            for w in (w1, w2):
                try:
                    w.close()
                except Exception:
                    pass
            self._active_pairs -= 1
            return
        try:
            await asyncio.gather(self._pipe(r1, w1, w2), self._pipe(r2, w2, w1), return_exceptions=True)
        finally:
            for w in (w1, w2):
                try:
                    w.close()
                except Exception:
                    pass
            self._active_pairs -= 1

    @staticmethod
    async def _pipe(reader, writer_src, writer_dst):
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer_dst.write(data)
                await writer_dst.drain()
        except Exception:
            pass
        finally:
            try:
                if not writer_dst.is_closing():
                    writer_dst.close()
            except Exception:
                pass

    def status(self) -> dict:
        return {"listening": self.listening, "host": self.host, "port": self.port,
                "waiting": len(self._registrants), "active_pairs": self._active_pairs,
                "uptime": round(time.time() - self._started_at, 1) if self._started_at else 0.0,
                "ok": self.listening, **self.stats}


async def send_control(reader, writer, obj: dict, timeout: float = CONTROL_TIMEOUT) -> dict:
    """Sends one JSON control line and reads the reply line (used by P2P relay client)."""
    writer.write((json.dumps(obj, separators=(",", ":")) + "\n").encode())
    await writer.drain()
    raw = await asyncio.wait_for(reader.readline(), timeout)
    if not raw or len(raw) > MAX_CONTROL_LINE:
        raise ConnectionError("relay closed the control channel")
    reply = json.loads(raw.decode("utf-8"))
    if not isinstance(reply, dict):
        raise ValueError("invalid relay reply")
    return reply
