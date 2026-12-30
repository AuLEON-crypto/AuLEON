"""Standalone AuLEØN TCP relay server (NAT traversal fallback).

Run on a host with a public address:

    python -m auleon.tools.relay_server --listen 0.0.0.0:8335

Nodes behind NAT start with `--relay public-host:8335`; they register and can be paired with
other nodes of the same network without needing an inbound connection. See auleon/network/relay.py.
"""
import argparse
import asyncio
import signal
import sys

from ..logs import LEVELS, make_log, setup_logging
from ..network.relay import RelayServer
from ..node.main import _hostport


async def serve(args) -> None:
    host, port = _hostport(args.listen, "0.0.0.0")
    relay = RelayServer(host, port, log=make_log("relay"), max_registered=args.max_registered,
                        max_per_chain=args.max_per_chain, max_active_pairs=args.max_active_pairs)
    await relay.start()
    if args.status_listen:
        sh, sp = _hostport(args.status_listen, "127.0.0.1")
        await relay.start_status_server(sh, sp)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    await stop.wait()
    await relay.stop()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", default="0.0.0.0:8335")
    ap.add_argument("--status-listen", default=None, help="host:port for the read-only HTTP status endpoint "
                    "(GET /health, /status, /metrics); e.g. 127.0.0.1:8081")
    ap.add_argument("--max-registered", type=int, default=512)
    ap.add_argument("--max-per-chain", type=int, default=128)
    ap.add_argument("--max-active-pairs", type=int, default=256)
    ap.add_argument("--log-level", default="info", choices=list(LEVELS))
    ap.add_argument("--log-file", default=None)
    a = ap.parse_args(argv)
    setup_logging(a.log_level, a.log_file)
    try:
        asyncio.run(serve(a))
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
