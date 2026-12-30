"""Command-line access to the bundled official networks.

    python -m auleon.networks list
    python -m auleon.networks verify [mainnet|testnet ...]
    python -m auleon.networks show mainnet
    python -m auleon.networks genesis mainnet --out genesis.json
"""
import argparse
import json
import sys

from ..errors import NetworkError
from . import registry, write_official_genesis


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list the official networks bundled in this release")
    v = sub.add_parser("verify", help="cryptographically verify official genesis bundles")
    v.add_argument("networks", nargs="*", default=[], help="mainnet, testnet (default: all)")
    s = sub.add_parser("show", help="show the verified manifest of an official network")
    s.add_argument("network")
    g = sub.add_parser("genesis", help="write the verified official genesis.json to a file")
    g.add_argument("network")
    g.add_argument("--out", required=True)
    g.add_argument("--force", action="store_true", help="overwrite an existing file")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "list":
            for spec in registry.list_networks():
                print(f"{spec.name:8} {spec.status:6} chain_id={spec.chain_id} genesis={spec.genesis_block_hash}"
                      + ("  (draft: not published/activated)" if spec.status == "draft" else ""))
            return 0
        if a.cmd == "verify":
            names = a.networks or list(registry.OFFICIAL_NETWORK_NAMES)
            for name in names:
                info = registry.verify_official_network(name)
                tag = " [DRAFT - not published/activated]" if info["spec"].status == "draft" else ""
                print(f"OK: {name} chain_id={info['chain_id']} genesis={info['genesis_hash']} "
                      f"(SHA-256 + ML-DSA-44 verified){tag}")
            return 0
        if a.cmd == "show":
            info = registry.verify_official_network(a.network)
            print(json.dumps(info["manifest"], indent=2, sort_keys=True))
            return 0
        if a.cmd == "genesis":
            info = write_official_genesis(a.network, a.out, force=a.force)
            print(f"written {a.out}: {info['chain_id']} genesis {info['genesis_hash']}")
            return 0
    except (NetworkError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
