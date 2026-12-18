"""Runs a AuLEØN node.

    python -m auleon.node.main --genesis genesis.json --datadir ~/.auleon         --listen 0.0.0.0:8333 --api 127.0.0.1:8080 --seed host:8333 [--mine auln3...] \\
        [--log-level info] [--log-file node.log]

Anyone can run this without asking permission. The genesis is verified by yourself:
the `chain_id` and the genesis hash must be the same as your peers'.
"""
import argparse
import asyncio
import signal
import sys

from ..api.server import ApiServer, make_tls_context
from ..blockchain.genesis import load_genesis_config
from ..crypto.address import is_valid_address
from ..errors import StorageError, ValidationError
from ..network.addrbook import load_seeds_file, format_hostport
from ..logs import LEVELS, make_log, setup_logging
from .node import Node


def _hostport(s: str, default_host="127.0.0.1"):
    host, _, port = s.rpartition(":")
    return (host or default_host, int(port))


async def run(args) -> None:
    cfg = load_genesis_config(args.genesis)
    lh, lp = _hostport(args.listen, "0.0.0.0")
    seeds = list(args.seed) + [format_hostport(a) for f in args.seeds_file for a in load_seeds_file(f)]
    node = Node(cfg, datadir=args.datadir, host=lh, port=lp, seeds=seeds, mine_to=args.mine,
                p2p_options={"max_inbound_per_group": args.max_inbound_per_group},
                max_outbound=args.max_outbound, max_inbound=args.max_inbound,
                max_inbound_per_ip=args.max_inbound_per_ip, log=make_log("node"))
    await node.start()
    api = None
    if args.api:
        ah, ap = _hostport(args.api)
        api = ApiServer(node, ah, ap, rate_per_min=args.api_rate, tx_rate_per_min=args.api_tx_rate,
                        trust_proxy=args.api_trust_proxy, log=make_log("api"),
                        ssl_context=make_tls_context(args.api_tls_cert, args.api_tls_key) if args.api_tls_cert else None)
        await api.start()
    make_log("node")(f"AuLEØN {cfg.params.chain_id}: height {node.chain.height}, P2P :{node.port}"
                     + (f", API {api.host}:{api.port}" if api else "") + (", mining" if node.mining else ""))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    await stop.wait()
    if api:
        await api.stop()
    await node.stop()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--genesis", required=True)
    ap.add_argument("--datadir", default="auleon-data")
    ap.add_argument("--listen", default="0.0.0.0:8333")
    ap.add_argument("--api", default="127.0.0.1:8080", help="empty to disable")
    ap.add_argument("--seed", action="append", default=[], help="host:port of a known node (repeatable)")
    ap.add_argument("--seeds-file", action="append", default=[], help="file with one host:port per line (# comments); repeatable")
    ap.add_argument("--max-inbound-per-group", type=int, default=4, help="inbound connections per network group (/16 IPv4, /32 IPv6)")
    ap.add_argument("--api-tls-cert", default=None, help="PEM certificate: serves the API over TLS (or use a reverse proxy)")
    ap.add_argument("--api-tls-key", default=None)
    ap.add_argument("--mine", default=None, help="address that receives the rewards; turns mining on")
    ap.add_argument("--log-level", default="info", choices=list(LEVELS))
    ap.add_argument("--log-file", default=None, help="also writes to a file (rotation 5 MB x 3)")
    ap.add_argument("--max-outbound", type=int, default=8)
    ap.add_argument("--max-inbound", type=int, default=32)
    ap.add_argument("--max-inbound-per-ip", type=int, default=8, help="inbound connections per IP (loopback exempt)")
    ap.add_argument("--api-rate", type=int, default=600, help="requests/min per IP on the API (default 600)")
    ap.add_argument("--api-tx-rate", type=int, default=60, help="POST /api/tx per min per IP (default 60)")
    ap.add_argument("--api-trust-proxy", action="store_true",
                    help="uses the last X-Forwarded-For as the client IP (ONLY behind your own proxy, never exposed)")
    a = ap.parse_args(argv)
    if bool(a.api_tls_cert) != bool(a.api_tls_key):
        ap.error("--api-tls-cert and --api-tls-key go together")
    if a.mine and not is_valid_address(a.mine):
        ap.error("invalid mining address")
    setup_logging(a.log_level, a.log_file)
    try:
        asyncio.run(run(a))
    except FileNotFoundError as e:
        print(f"error: file not found: {e.filename}", file=sys.stderr)
        return 2
    except (ValidationError, StorageError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except OSError as e:                      # port in use, no permission, disk...
        print(f"system error while starting the node: {e.strerror or type(e).__name__}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
