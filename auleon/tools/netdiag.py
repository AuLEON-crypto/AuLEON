"""P2P connectivity diagnostics: DNS (IPv4/IPv6), TCP and AuLEØN handshake, with a clear failure category.

    python -m auleon.tools.netdiag 203.0.113.10:8333 --network testnet
    python -m auleon.tools.netdiag seed.example.org:8333 --chain-id auleon-testnet-b951ad1a --genesis-hash <hash>

Categories: dns (name did not resolve), timeout (no answer), refused (port closed / rejected),
handshake (TCP connected but the P2P version handshake failed: wrong chain_id/genesis/network/protocol
or timeout). A successful TCP connection is NOT reported as success: only a completed, compatible
handshake is.
"""
import argparse
import asyncio
import json
import socket
import sys
import tempfile
import time

from ..network.addrbook import format_hostport, parse_hostport
from ..network.p2p import P2P, PROTOCOL_VERSION, resolve_host_addresses
from ..networks import resolve_network


def _frame(obj) -> bytes:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return len(raw).to_bytes(4, "big") + raw


async def _read_frame(reader, timeout=5.0):
    hdr = await asyncio.wait_for(reader.readexactly(4), timeout)
    n = int.from_bytes(hdr, "big")
    if n == 0 or n > 4 * 1024 * 1024:
        raise ValueError("invalid frame size")
    raw = await asyncio.wait_for(reader.readexactly(n), timeout)
    return json.loads(raw.decode())


async def diagnose(endpoint: str, chain_id: str, genesis_hash: str, network: str, timeout: float = 5.0) -> dict:
    """Diagnoses one endpoint without modifying anything. Returns a structured result dict."""
    host, port = parse_hostport(endpoint)
    out = {"target": format_hostport((host, port)), "dns": {"addresses": [], "error": None},
           "tcp": {"ok": False, "address": None, "error": None, "kind": None},
           "handshake": {"ok": False, "error": None, "peer": None}, "ok": False}
    loop = asyncio.get_running_loop()
    try:
        ips = await resolve_host_addresses(loop, host, port, timeout=timeout)
    except Exception as e:
        kind = P2P.classify_connect_error(e)
        out["dns"]["error"] = f"{kind}: {type(e).__name__}: {e}"
        out["tcp"]["kind"] = kind
        out["tcp"]["error"] = out["dns"]["error"]
        return out
    addrs = []
    for ip in ips:
        fam_name = "IPv6" if ":" in ip else "IPv4"
        item = {"family": fam_name, "host": ip, "port": port}
        if (ip, port) not in [(a["host"], a["port"]) for a in addrs]:
            addrs.append(item)
    out["dns"]["addresses"] = addrs

    last_err = None
    for a in addrs:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(a["host"], a["port"]), timeout)
        except Exception as e:
            kind = P2P.classify_connect_error(e)
            last_err = (kind, f"{type(e).__name__}: {e}" if kind != "timeout" else "timeout")
            continue
        out["tcp"] = {"ok": True, "address": format_hostport((a["host"], a["port"])), "error": None, "kind": None}
        try:
            w.write(_frame({"t": "version", "d": {
                "proto": PROTOCOL_VERSION, "chain_id": chain_id, "genesis": genesis_hash, "network": network,
                "nonce": "diag-" + format(int(time.time() * 1000), "x"), "height": 0, "work": "0", "port": 0,
                "agent": "auleon-netdiag/1", "caps": []}}))
            await w.drain()
            peer_version = None
            verack = False
            problems = []
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and not problems and not (peer_version is not None and verack):
                msg = await _read_frame(r, max(0.1, deadline - time.monotonic()))
                if not isinstance(msg, dict):
                    raise ValueError("malformed message")
                if msg.get("t") == "version":
                    peer_version = msg.get("d")
                    if not isinstance(peer_version, dict):
                        raise ValueError("malformed version")
                    pv = peer_version
                    out["handshake"]["peer"] = {k: pv.get(k) for k in ("proto", "chain_id", "genesis", "network", "height", "agent", "port")}
                    if pv.get("proto") != PROTOCOL_VERSION:
                        problems.append(f"protocol {pv.get('proto')!r} != {PROTOCOL_VERSION}")
                    if pv.get("chain_id") != chain_id:
                        problems.append(f"chain_id {pv.get('chain_id')!r} != {chain_id!r}")
                    if pv.get("genesis") != genesis_hash:
                        problems.append(f"genesis {str(pv.get('genesis'))[:12]!r} != {genesis_hash[:12]!r}")
                    if pv.get("network") not in (None, network):
                        problems.append(f"network {pv.get('network')!r} != {network!r}")
                    if not problems:
                        w.write(_frame({"t": "verack"}))
                        await w.drain()
                elif msg.get("t") == "verack":
                    verack = True
            if peer_version is None:
                out["handshake"]["error"] = "handshake timeout: no version received"
            elif problems:
                out["handshake"]["error"] = "handshake failed: " + "; ".join(problems)
            elif not verack:
                out["handshake"]["error"] = "handshake failed: verack not received"
            else:
                out["handshake"]["ok"] = True
                out["ok"] = True
        except Exception as e:
            if out["handshake"]["peer"] is not None and out["handshake"]["error"] is None:
                pv = out["handshake"]["peer"]
                why = []
                if pv.get("chain_id") != chain_id:
                    why.append("chain_id mismatch")
                if pv.get("genesis") != genesis_hash:
                    why.append("genesis mismatch")
                out["handshake"]["error"] = "handshake failed: " + (", ".join(why) or f"{type(e).__name__}: {e}")
            else:
                out["handshake"]["error"] = f"handshake failed: {type(e).__name__}: {e}"
        finally:
            try:
                w.close()
            except Exception:
                pass
        return out
    kind, detail = last_err if last_err else ("other", "no address to try")
    out["tcp"] = {"ok": False, "address": None, "error": detail, "kind": kind}
    return out


def _identity(args):
    if args.chain_id and args.genesis_hash:
        return args.chain_id, args.genesis_hash, args.network or "custom"
    datadir = args.datadir
    tmp = None
    if not datadir:
        tmp = tempfile.mkdtemp(prefix="auleon-netdiag-")
        datadir = tmp
    resolved = resolve_network(datadir=datadir, network=args.network or "auto", genesis_path=args.genesis)
    return resolved.config.params.chain_id, resolved.genesis_hash, resolved.name


async def _run_many(args):
    chain_id, genesis_hash, network = _identity(args)
    results = []
    for ep in args.endpoints:
        try:
            results.append(await diagnose(ep, chain_id, genesis_hash, network, timeout=args.timeout))
        except Exception as e:
            results.append({"target": ep, "ok": False, "error": f"{type(e).__name__}: {e}"})
    return {"network": network, "chain_id": chain_id, "genesis": genesis_hash, "results": results}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("endpoints", nargs="+", help="host:port (IPv6 as [addr]:port)")
    ap.add_argument("--network", default=None, help="official network name (mainnet/testnet) or custom")
    ap.add_argument("--genesis", default=None, help="genesis file for a custom network")
    ap.add_argument("--datadir", default=None)
    ap.add_argument("--chain-id", default=None, help="override chain_id (with --genesis-hash)")
    ap.add_argument("--genesis-hash", default=None)
    ap.add_argument("--timeout", type=float, default=5.0)
    a = ap.parse_args(argv)
    try:
        report = asyncio.run(_run_many(a))
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if all(r.get("ok") for r in report["results"]) else 1


if __name__ == "__main__":
    sys.exit(main())
