"""Runs a AuLEØN node.

Official networks ship with the software; no genesis file has to be downloaded or copied:

    python -m auleon.node.main --network mainnet --datadir ~/.auleon --listen 0.0.0.0:8333 --api 127.0.0.1:8080
    python -m auleon.node.main --network testnet --datadir ~/.auleon
    python -m auleon.node.main --datadir ~/.auleon            # auto: reuses the datadir network, else testnet

Custom/private networks keep using an explicit genesis file:

    python -m auleon.node.main --network custom --genesis genesis.json --datadir ./private-data

Anyone can run this without asking permission. The genesis is verified by yourself: official
bundles are checked against the pinned SHA-256/ML-DSA-44 identity, and the `chain_id`, network
identifier and genesis hash must be the same as your peers' during the P2P handshake.
"""
import argparse
import asyncio
import ipaddress
import os
import signal
import socket
import sys

from ..api.server import ApiServer, make_tls_context
from ..crypto.address import is_valid_address
from ..errors import NetworkError, StorageError, ValidationError
from ..network.addrbook import load_seeds_file, format_hostport, parse_hostport
from ..network.discovery import DISCOVERY_PORT
from ..logs import LEVELS, make_log, setup_logging
from ..networks import OFFICIAL_NETWORK_NAMES, resolve_network
from .node import Node


def _hostport(s: str, default_host="127.0.0.1"):
    """Parses an endpoint for --listen/--api: `host:port`, `[IPv6]:port`, `:port`/`port` (default_host), or an
    IPv4/IPv6 literal without brackets only when it is unambiguous. Brackets around IPv6 are removed: the host
    returned is the bare address expected by asyncio.start_server(). Raises ValueError for invalid endpoints/ports."""
    if not isinstance(s, str):
        raise ValueError("endpoint must be a string")
    s = s.strip()
    if not s:
        raise ValueError("empty endpoint")
    if s.startswith("["):                                   # [IPv6]:port (brackets required around IPv6)
        host, sep, rest = s[1:].partition("]")
        if not sep:
            raise ValueError(f"missing ']' in endpoint {s!r}")
        if not rest.startswith(":"):
            raise ValueError(f"missing port in endpoint {s!r}")
        port_s = rest[1:]
        if not host:
            raise ValueError(f"empty host in endpoint {s!r}")
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError(f"invalid IPv6 address in endpoint {s!r}") from None
    else:
        host, sep, port_s = s.rpartition(":")
        if not sep:
            # bare port ("8333") keeps the historical behaviour (default host)
            if s.isdigit():
                host, port_s = default_host, s
            else:
                raise ValueError(f"missing port in endpoint {s!r}")
        elif not host:
            host = default_host
        elif ":" in host:
            raise ValueError(f"IPv6 addresses must be enclosed in brackets, e.g. [::1]:8333 (got {s!r})")
    if not port_s or not port_s.isdigit():
        raise ValueError(f"invalid port in endpoint {s!r}")
    port = int(port_s)
    if not 0 <= port < 65536:                              # 0 = OS-assigned ephemeral port (existing behaviour)
        raise ValueError(f"port out of range in endpoint {s!r}")
    if not host or host.startswith("-") or any(c.isspace() for c in host):
        raise ValueError(f"invalid host in endpoint {s!r}")
    return (host, port)


def _lan_ip() -> str | None:
    """Best-effort primary LAN IPv4 address of this host (no packet is sent). Used only to advertise the API on the LAN."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
        finally:
            s.close()
        return ip if ip and not ip.startswith("127.") and ip != "0.0.0.0" else None
    except OSError:
        return None


def _dns_seed_entries(cli_values=(), env_value: str = "") -> list:
    """Expands --dns-seed / $AULEON_DNS_SEEDS entries into `host:port` strings (default port 8333).
    Accepts host, host:port, [IPv6]:port, repeatable and/or comma-separated. Raises ValueError on bad input."""
    items = list(cli_values)
    for item in (env_value or "").split(","):
        item = item.strip()
        if item and item not in items:
            items.append(item)
    out = []
    for item in items:
        for part in str(item).split(","):
            part = part.strip()
            if not part:
                continue
            try:
                pa = parse_hostport(part, 8333)
            except ValidationError as e:
                raise ValueError(f"invalid --dns-seed {part!r}: {e}") from None
            out.append(format_hostport(pa))
    return out


def _default_seed_files(datadir: str) -> list:
    """seeds.txt locations used when the user gave no --seed/--seeds-file: env var, datadir, working dir, repo root.
    None of them is required; missing files are ignored (the file ships with comments only until real seeds exist)."""
    out = []
    env = os.environ.get("AULEON_SEEDS_FILE")
    if env:
        out.append(env)
    out += [os.path.join(datadir, "seeds.txt"), os.path.abspath("seeds.txt"),
            os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "seeds.txt")]
    seen, uniq = set(), []
    for f in out:
        a = os.path.abspath(f)
        if a not in seen:
            seen.add(a)
            uniq.append(f)
    return uniq


async def run(args) -> None:
    resolved = resolve_network(datadir=args.datadir, network=args.network, genesis_path=args.genesis,
                               use_stored_genesis=args.use_stored_genesis)
    cfg = resolved.config
    lh, lp = _hostport(args.listen, "0.0.0.0")
    seed_files = list(args.seeds_file)
    if not args.seed and not seed_files:
        seed_files = [f for f in _default_seed_files(args.datadir) if os.path.exists(f)]
    seed_args = []
    for item in args.seed:
        seed_args += [part.strip() for part in item.split(",") if part.strip()]
    # DNS seeds: host names (optionally host:port, default 8333) resolved over IPv4 and IPv6 like any seed.
    # They are entry points only, never authorities: the P2P handshake still validates chain_id/genesis/network.
    seed_args += _dns_seed_entries(args.dns_seed, os.environ.get("AULEON_DNS_SEEDS", ""))
    seeds = seed_args + [format_hostport(a) for f in seed_files for a in load_seeds_file(f)]
    if resolved.official and not args.seed and not args.seeds_file:
        seeds += [format_hostport(a) for a in resolved.seeds if format_hostport(a) not in seeds]
    bootstrap_urls = list(args.bootstrap)
    env_bootstrap = os.environ.get("AULEON_BOOTSTRAP", "")
    for item in env_bootstrap.split(","):
        item = item.strip()
        if item and item not in bootstrap_urls:
            bootstrap_urls.append(item)
    relay_listen = _hostport(args.relay_listen, "0.0.0.0") if args.relay_listen else None
    external_address = None
    if args.external_address:
        try:
            external_address = format_hostport(parse_hostport(args.external_address))
        except ValidationError as e:
            raise ValueError(f"invalid --external-address: {e}") from None
    api_advertise = args.api_advertise
    if not api_advertise and args.api:
        ah, ap = _hostport(args.api)
        if ah not in ("127.0.0.1", "localhost", "::1", ""):
            host = ah if ah not in ("0.0.0.0", "::") else _lan_ip()
            if host:
                api_advertise = format_hostport((host, ap))
    node = Node(cfg, datadir=args.datadir, host=lh, port=lp, seeds=seeds, mine_to=args.mine,
                p2p_options={"max_inbound_per_group": args.max_inbound_per_group},
                max_outbound=args.max_outbound, max_inbound=args.max_inbound,
                max_inbound_per_ip=args.max_inbound_per_ip, log=make_log("node"),
                discover=not args.no_discover, discover_port=args.discover_port,
                discover_interval=args.discover_interval, discover_targets=args.discover_target,
                api_advertise=api_advertise, network_name=resolved.name,
                network_source=resolved.source, network_pinned=resolved.pinned,
                network_status=resolved.status, network_seeds_bundled=len(resolved.seeds),
                bootstrap_urls=bootstrap_urls, relays=list(args.relay), relay_listen=relay_listen,
                nat_upnp=args.nat_upnp, external_address=external_address,
                mempool_max_age=(args.mempool_expiry if args.mempool_expiry > 0 else None))
    if resolved.official and resolved.status == "draft":
        make_log("node")(f"WARNING: {resolved.name} is a DRAFT network (not published/activated); "
                         f"its genesis is a draft bundle, not a production mainnet genesis", "warning")
    if resolved.official and not seeds:
        make_log("node")(f"WARNING: no public bootstrap seeds are bundled/configured for {resolved.name}; "
                         f"LAN discovery (UDP {args.discover_port}) still works, and you can pass "
                         f"--seed host:port or --seeds-file FILE for Internet bootstrap", "warning")
    await node.start()
    api = None
    if args.api:
        ah, ap = _hostport(args.api)
        api = ApiServer(node, ah, ap, rate_per_min=args.api_rate, tx_rate_per_min=args.api_tx_rate,
                        trust_proxy=args.api_trust_proxy, log=make_log("api"),
                        ssl_context=make_tls_context(args.api_tls_cert, args.api_tls_key) if args.api_tls_cert else None,
                        cors_origins=tuple(args.api_cors_origin or ()))
        await api.start()
    make_log("node")(f"AuLEØN {resolved.name} {cfg.params.chain_id} (genesis {resolved.genesis_hash[:16]}, "
                     f"source {resolved.source}): height {node.chain.height}, P2P :{node.port}"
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
    ap.add_argument("--network", default=None, choices=["auto", *OFFICIAL_NETWORK_NAMES, "custom"],
                    help="network to run: mainnet or testnet (bundled and verified), custom (needs --genesis), "
                         "auto (default: reuse the datadir's network, else $AULEON_NETWORK, else testnet)")
    ap.add_argument("--genesis", default=None,
                    help="genesis file for a custom/private network (official networks need no file; "
                         "kept for backward compatibility)")
    ap.add_argument("--use-stored-genesis", action="store_true",
                    help="explicitly keep the genesis already pinned in --datadir even if this software release "
                         "bundles a different genesis for the same official network (never automatic)")
    ap.add_argument("--datadir", default="auleon-data")
    ap.add_argument("--listen", default="0.0.0.0:8333")
    ap.add_argument("--api", default="127.0.0.1:8080", help="empty to disable")
    ap.add_argument("--seed", action="append", default=[], help="host:port of a known node; repeatable and/or "
                    "comma-separated; IPv6 as [addr]:port; host names are resolved over IPv4 and IPv6")
    ap.add_argument("--seeds-file", action="append", default=[], help="file with one host:port per line (# comments); repeatable. "
                    "Without --seed/--seeds-file the node reads seeds.txt from $AULEON_SEEDS_FILE, the datadir, the "
                    "working directory and the repository root (DNS seeds are host names in that file)")
    ap.add_argument("--dns-seed", action="append", default=[], help="DNS seed host name (optionally host:port, default "
                    "8333); repeatable and/or comma-separated. Resolved over IPv4 and IPv6; also read from "
                    "$AULEON_DNS_SEEDS (comma-separated). Entry points only, never consensus authorities")
    ap.add_argument("--bootstrap", action="append", default=[], help="HTTP(S) URL of a public bootstrap peer list "
                    "(JSON); repeatable. Also read from $AULEON_BOOTSTRAP (comma-separated)")
    ap.add_argument("--relay", action="append", default=[], help="host:port of a TCP relay server used for NAT traversal "
                    "when direct connections fail; repeatable")
    ap.add_argument("--relay-listen", default=None, help="host:port to run an embedded TCP relay server (e.g. 0.0.0.0:8335)")
    ap.add_argument("--nat-upnp", action="store_true", help="best-effort UPnP IGD port mapping of the P2P port")
    ap.add_argument("--external-address", default=None, help="public host:port to announce (manual port forwarding / "
                    "static public IP); also advertised via PEX")
    ap.add_argument("--no-discover", action="store_true", help="disables LAN UDP discovery (on by default)")
    ap.add_argument("--discover-port", type=int, default=DISCOVERY_PORT, help=f"UDP port for LAN discovery (default {DISCOVERY_PORT})")
    ap.add_argument("--discover-interval", type=float, default=15.0, help="seconds between LAN discovery beacons (default 15)")
    ap.add_argument("--discover-target", action="append", default=[], help="extra host:port to send discovery beacons to (repeatable)")
    ap.add_argument("--api-advertise", default=None, help="API host:port announced in LAN discovery beacons (default: the "
                    "API bind address when it is not loopback)")
    ap.add_argument("--max-inbound-per-group", type=int, default=4, help="inbound connections per network group (/16 IPv4, /32 IPv6)")
    ap.add_argument("--api-tls-cert", default=None, help="PEM certificate: serves the API over TLS (or use a reverse proxy)")
    ap.add_argument("--api-tls-key", default=None)
    ap.add_argument("--mine", default=None, help="address that receives the rewards; turns mining on")
    ap.add_argument("--mempool-expiry", type=float, default=14 * 86400,
                    help="drop unconfirmed transactions older than this many seconds (local policy, default 14 days; 0 = never)")
    ap.add_argument("--log-level", default="info", choices=list(LEVELS))
    ap.add_argument("--log-file", default=None, help="also writes to a file (rotation 5 MB x 3)")
    ap.add_argument("--max-outbound", type=int, default=8)
    ap.add_argument("--max-inbound", type=int, default=32)
    ap.add_argument("--max-inbound-per-ip", type=int, default=8, help="inbound connections per IP (loopback exempt)")
    ap.add_argument("--api-rate", type=int, default=600, help="requests/min per IP on the API (default 600)")
    ap.add_argument("--api-tx-rate", type=int, default=60, help="POST /api/tx per min per IP (default 60)")
    ap.add_argument("--api-cors-origin", action="append", default=[],
                    help="extra allowed CORS origin (repeatable; use '*' to allow any origin, not recommended). "
                         "By default only localhost/127.0.0.1/[::1] origins are allowed.")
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
    except (NetworkError, ValidationError, StorageError, ValueError) as e:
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
