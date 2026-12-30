"""Standalone AuLEØN bootstrap peer-list server.

Serves a JSON peer list at /peers and /peers.json (and plain text at /peers.txt) for nodes started
with `--bootstrap URL`. Entries come from `--peers-file` (seeds.txt format) and/or `--seed`.

    python -m auleon.tools.bootstrap_server --listen 0.0.0.0:8081 --peers-file seeds.txt --network testnet

By default only globally routable addresses are served (use --allow-private for LAN/test setups).
"""
import argparse
import signal
import sys

from ..logs import LEVELS, make_log, setup_logging
from ..network.addrbook import load_seeds_file, format_hostport
from ..network.bootstrap import BootstrapServer
from ..node.main import _hostport


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", default="0.0.0.0:8081")
    ap.add_argument("--peers-file", action="append", default=[], help="seeds.txt-style file with host:port per line")
    ap.add_argument("--seed", action="append", default=[], help="host:port to include (repeatable/comma-separated)")
    ap.add_argument("--network", default=None, help="network label included in the JSON document")
    ap.add_argument("--allow-private", action="store_true", help="also serve loopback/private endpoints (LAN/test only)")
    ap.add_argument("--log-level", default="info", choices=list(LEVELS))
    ap.add_argument("--log-file", default=None)
    a = ap.parse_args(argv)
    setup_logging(a.log_level, a.log_file)
    host, port = _hostport(a.listen, "0.0.0.0")
    peers = []
    try:
        for f in a.peers_file:
            peers += [format_hostport(x) for x in load_seeds_file(f)]
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for item in a.seed:
        peers += [p.strip() for p in item.split(",") if p.strip()]
    srv = BootstrapServer(peers, host=host, port=port, network=a.network, allow_private=a.allow_private,
                          log=make_log("bootstrap"))
    try:
        srv.start()
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    stop = {"flag": False}

    def _stop(*_):
        stop["flag"] = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _stop)
        except (ValueError, OSError):
            pass
    make_log("bootstrap")(f"serving {len(srv._document()['peers'])} peer(s) at http://{host}:{srv.port}/peers.json")
    try:
        while not stop["flag"]:
            import time
            time.sleep(0.5)
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
