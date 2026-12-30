"""Public bootstrap peer lists over HTTP(S).

A bootstrap server is a tiny read-only HTTP service that returns a JSON list of reachable peer
endpoints (`{"peers": ["host:port", ...]}` or a bare list). Nodes configured with `--bootstrap URL`
(or `$AULEON_BOOTSTRAP`, comma-separated) fetch the list at startup and again when outbound peers
are scarce. Entries are only hints: every peer is still validated by the P2P handshake
(chain_id/genesis/network) and the address table admission rules (public bootstrap URLs may only
introduce globally routable addresses).

The server side (`BootstrapServer`) is in this module too; the CLI wrapper is
`python -m auleon.tools.bootstrap_server`.
"""
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..errors import ValidationError
from .addrbook import format_hostport, is_routable, parse_hostport

MAX_BOOTSTRAP_BYTES = 128 * 1024
MAX_BOOTSTRAP_PEERS = 256
BOOTSTRAP_TIMEOUT = 6.0


def fetch_bootstrap_list(url: str, timeout: float = BOOTSTRAP_TIMEOUT) -> list:
    """Fetches and validates a bootstrap peer list. Returns a list of (host, port) tuples.
    Raises on transport/parse errors; invalid individual entries are skipped."""
    if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
        raise ValueError("bootstrap URL must be http:// or https://")
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "auleon-node"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_BOOTSTRAP_BYTES + 1)
    if len(raw) > MAX_BOOTSTRAP_BYTES:
        raise ValueError("bootstrap response too large")
    doc = json.loads(raw.decode("utf-8"))
    if isinstance(doc, dict):
        entries = doc.get("peers", [])
    elif isinstance(doc, list):
        entries = doc
    else:
        raise ValueError("bootstrap response must be a JSON object or list")
    if not isinstance(entries, list):
        raise ValueError("bootstrap 'peers' must be a list")
    out, seen = [], set()
    for e in entries[: MAX_BOOTSTRAP_PEERS * 2]:
        if isinstance(e, dict):
            e = e.get("addr")
        if not isinstance(e, str) or len(e) > 300:
            continue
        try:
            pa = parse_hostport(e)
        except ValidationError:
            continue
        if pa not in seen:
            seen.add(pa)
            out.append(pa)
        if len(out) >= MAX_BOOTSTRAP_PEERS:
            break
    return out


def bootstrap_document(peers, network: str | None = None, allow_private: bool = False) -> dict:
    """Builds the JSON document served by a bootstrap server from host:port strings or tuples."""
    out, seen = [], set()
    for p in peers:
        try:
            pa = parse_hostport(p)
        except ValidationError:
            continue
        if not allow_private and not is_routable(pa[0]):
            continue
        if pa not in seen:
            seen.add(pa)
            out.append(format_hostport(pa))
    doc = {"format": "auleon-bootstrap-v1", "updated_at": int(time.time()), "peers": out}
    if network:
        doc["network"] = network
    return doc


class BootstrapServer:
    """Small HTTP server exposing `/peers` (and `/peers.json`, `/peers.txt`) for a fixed peer list.
    Runs in a background thread; `start()` binds (use port=0 for a free port) and `stop()` shuts down."""

    def __init__(self, peers=(), host: str = "0.0.0.0", port: int = 8081, network: str | None = None,
                 allow_private: bool = False, log=None):
        self.peers = list(peers)
        self.host, self.port = host, port
        self.network = network
        self.allow_private = allow_private
        self.log = log
        self._httpd = None
        self._thread = None

    def _document(self):
        return bootstrap_document(self.peers, self.network, self.allow_private)

    def start(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                if outer.log:
                    outer.log("bootstrap: " + (fmt % args), "debug")

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if path in ("/peers", "/peers.json"):
                    body = json.dumps(outer._document(), separators=(",", ":")).encode()
                    ctype = "application/json"
                elif path == "/peers.txt":
                    body = ("\n".join(outer._document()["peers"]) + "\n").encode()
                    ctype = "text/plain; charset=utf-8"
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        if self.log:
            self.log(f"bootstrap server on {self.host}:{self.port} ({len(self._document()['peers'])} peers)", "info")
        return self.port

    def stop(self):
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread:
            self._thread.join(timeout=3)
            self._thread = None

    @property
    def url(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{h}:{self.port}/peers.json"
