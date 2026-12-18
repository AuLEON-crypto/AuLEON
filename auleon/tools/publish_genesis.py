"""Creates (and verifies) the release bundle of a PUBLIC testnet: genesis + chain_id + manifest + checksums.

    python -m auleon.tools.publish_genesis create --name testnet --out release/ \
        --seed seed1.example.org:8333 --seed seed2.example.net:8333 [--block-time 60] [--faucet-url https://...] [--gpg-key KEYID]
    python -m auleon.tools.publish_genesis verify release/ [--expect-genesis-hash <hash from a second channel>]

The bundle contains `genesis.json`, `testnet.json` (chain_id, genesis block hash, seeds, software version), `seeds.txt` and
`SHA256SUMS` (optionally a detached GPG signature). The genesis is DATA: it gives its publisher no power, but a node that
starts from a forged one is on another network. So publish the genesis block hash through at least two independent channels
(docs/testnet.md, "Publishing the genesis and the seeds safely") and have users run `verify`.
Nothing here ever touches a private key: a fair-launch genesis has no allocations and no authorities.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

from .. import __version__
from ..blockchain.genesis import build_genesis_block, load_genesis_config, save_genesis_config
from ..errors import ValidationError
from ..network.addrbook import format_hostport, parse_hostport
from .netgen import make_genesis

FILES = ("genesis.json", "testnet.json", "seeds.txt")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def create_bundle(out_dir: str, name: str = "testnet", seeds=(), block_time: int = 60, initial_hashes: int = 2**20,
                  maturity: int = 100, faucet_url: str = "", gpg_key: str = "", now=time.time) -> dict:
    parsed = [parse_hostport(s, 8333) for s in seeds]
    os.makedirs(out_dir, exist_ok=True)
    gpath = os.path.join(out_dir, "genesis.json")
    if os.path.exists(gpath):
        raise ValidationError(f"{gpath} already exists: refusing to overwrite a published genesis")
    cfg = make_genesis(name, block_time=block_time, initial_hashes=initial_hashes, maturity=maturity)
    save_genesis_config(cfg, gpath)
    block = build_genesis_block(cfg)
    manifest = {
        "name": name, "chain_id": cfg.params.chain_id, "genesis_block_hash": block.hash,
        "genesis_file_sha256": _sha256_file(gpath), "genesis_timestamp": cfg.timestamp,
        "consensus": cfg.params.consensus, "target_block_time": cfg.params.target_block_time,
        "premine": 0, "authorities": 0, "seeds": [format_hostport(a) for a in parsed],
        "software_version": __version__, "faucet_url": faucet_url, "created_at": int(now()),
    }
    with open(os.path.join(out_dir, "testnet.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(out_dir, "seeds.txt"), "w", encoding="utf-8") as f:
        f.write(f"# {cfg.params.chain_id} seeds (one host:port per line)\n")
        for a in parsed:
            f.write(format_hostport(a) + "\n")
    sums = "".join(f"{_sha256_file(os.path.join(out_dir, n))}  {n}\n" for n in FILES)
    with open(os.path.join(out_dir, "SHA256SUMS"), "w", encoding="utf-8") as f:
        f.write(sums)
    if gpg_key:
        if not shutil.which("gpg"):
            raise ValidationError("gpg not found: install it or omit --gpg-key")
        subprocess.run(["gpg", "--batch", "--yes", "--armor", "--detach-sign", "--local-user", gpg_key,
                        os.path.join(out_dir, "SHA256SUMS")], check=True)
    return manifest


def verify_bundle(bundle_dir: str, expect_genesis_hash: str = "", expect_chain_id: str = "") -> dict:
    """Recomputes everything from `genesis.json` and compares with the manifest, the checksums and (optionally) the values
    obtained from another channel. Raises ValidationError on ANY mismatch."""
    p = lambda n: os.path.join(bundle_dir, n)
    for n in FILES + ("SHA256SUMS",):
        if not os.path.exists(p(n)):
            raise ValidationError(f"missing {n}")
    for line in open(p("SHA256SUMS"), encoding="utf-8").read().splitlines():
        digest, _, fname = line.partition("  ")
        if fname not in FILES or _sha256_file(p(fname)) != digest:
            raise ValidationError(f"checksum mismatch for {fname or line!r}")
    cfg = load_genesis_config(p("genesis.json"))
    block = build_genesis_block(cfg)
    m = json.load(open(p("testnet.json"), encoding="utf-8"))
    if m.get("chain_id") != cfg.params.chain_id or m.get("genesis_block_hash") != block.hash:
        raise ValidationError("the manifest does not match genesis.json")
    if cfg.allocations or cfg.params.authorities or cfg.params.consensus != "pow":
        raise ValidationError("not a fair-launch PoW genesis (allocations or authorities present)")
    if expect_genesis_hash and expect_genesis_hash.lower() != block.hash:
        raise ValidationError(f"genesis block hash {block.hash} differs from the expected {expect_genesis_hash}")
    if expect_chain_id and expect_chain_id != cfg.params.chain_id:
        raise ValidationError(f"chain_id {cfg.params.chain_id} differs from the expected {expect_chain_id}")
    return m


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--name", default="testnet"); c.add_argument("--out", required=True)
    c.add_argument("--seed", action="append", default=[]); c.add_argument("--block-time", type=int, default=60)
    c.add_argument("--initial-hashes", type=int, default=2**20); c.add_argument("--maturity", type=int, default=100)
    c.add_argument("--faucet-url", default=""); c.add_argument("--gpg-key", default="")
    v = sub.add_parser("verify")
    v.add_argument("dir"); v.add_argument("--expect-genesis-hash", default=""); v.add_argument("--expect-chain-id", default="")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "create":
            m = create_bundle(a.out, a.name, a.seed, a.block_time, a.initial_hashes, a.maturity, a.faucet_url, a.gpg_key)
            print(f"bundle written to {a.out}\n  chain_id:           {m['chain_id']}\n  genesis block hash: {m['genesis_block_hash']}")
            print("PUBLISH the genesis block hash on at least two independent channels; users verify with:\n"
                  f"  python -m auleon.tools.publish_genesis verify {a.out} --expect-genesis-hash {m['genesis_block_hash']}")
        else:
            m = verify_bundle(a.dir, a.expect_genesis_hash, a.expect_chain_id)
            print(f"OK: {m['chain_id']} genesis {m['genesis_block_hash']}")
        return 0
    except (ValidationError, OSError, subprocess.CalledProcessError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
