"""Official AuLEØN networks: bundled genesis files, pinned identity and cryptographic verification.

The distribution ships the official genesis of Mainnet and Testnet inside the package
(``auleon/networks/data/<network>/``).  Each bundle contains:

* ``genesis.json``   — the genesis configuration (chain parameters, timestamp, allocations);
* ``manifest.json``  — network name, chain_id, genesis block hash, file SHA-256 and seeds;
* ``seeds.txt``      — bootstrap seed addresses (may be empty until operators publish them);
* ``SHA256SUMS``     — SHA-256 of every file in the bundle;
* ``signature.json`` — ML-DSA-44 (post-quantum) signature of ``manifest.json`` made with the release key.

The trust root is compiled into this module: the pinned ``chain_id``, genesis block hash,
genesis file SHA-256 and the ML-DSA-44 public key.  Verification recomputes everything from
``genesis.json`` (never trusting the manifest or the checksum file alone), checks the checksums,
checks the ML-DSA-44 signature and finally compares the result with the pinned values.  A tampered
or mismatched bundle is refused instead of being used.

Custom genesis files (private networks, devnet, local tests) are never routed through this
registry: they keep using the ``--genesis PATH`` flow.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from importlib import resources

from ..blockchain.genesis import GenesisConfig, build_genesis_block
from ..errors import NetworkError, ValidationError
from ..network.addrbook import format_hostport, parse_hostport

DEFAULT_NETWORK = "testnet"
OFFICIAL_NETWORK_NAMES = ("mainnet", "testnet")
REQUIRED_BUNDLE_FILES = ("genesis.json", "manifest.json", "seeds.txt")
SIGNATURE_FILE = "signature.json"

# Trust root for release 1.x official bundles.  The private signing key is never shipped.
OFFICIAL_SIGNING_KEY_ID = "auleon-release-1"
OFFICIAL_SIGNING_PUBLIC_KEY_HEX = "b956ea8011e108e826bcdb6f5f11de7dd9cf84e505fcb77edcb492046bf4b02d1257eb0f2253e1b302b379f7b22e28bc04914c9188231060b3de330d25c81b19b293da351e5da3bc3d6b2fb86f6805634fee46bd06e3b39251df82dbfa27249cae2fba3fd1c5f266846c728c4ae58744bc2cdfb1e873f5dcf931517f2eaa06853b1bdeeee6082bf7a15220e05b255fe9e1ba917fbccd62f1d9b76e919e4f45ee585d583d22ca12c923e536e91de60c92bf807c35b42d9f06669626633266fa001b61a3784e2829977167bd96283057d9e73cc12ff77accf6bc9d798b34265009b4560e95a805396327c000cad544808b67af5e189dd6f1479cca9f9bdb9cc9b4c67cf42dbc2c97ee373d2860f3f3d3436cf4153c4ce44cae82e917750c1e47dedcca0d61f48db1abfb9598c1494eb72505ddee6b3306be1a77229b67b31266e9b7eb4298839ef48b3f7442909e48989ec4a7ace5affd0c8316764d4afaac424fed1772014a0542f84b758962a1fa5b27952cfac8f98fb02fb41bf15ff00e07bc12e002d3e5332cf98491aa1880eb0a952ad8182ca2970d1bb9108f2bada74586b94552bbbd531b669d3054e610a1a54fd42c2a0ad35269f6dc3876301c24136c5dbb858581b8dd051ecc60701bd7d631101e6584c599595ee3978fb4f26bde5bcd96304bca367cda7df9e31f88fd294f34c8d26b42ae43f2cacd3fc7bd2258e5109ec0e167f8f49cf231c84c206ced984127e8c7a41a4ab83a8106436199b46d517aa3e0874de5210a209d4faa135f4de8fa4da8853e30a501526002cfd3c609720d452b0cf1292540be4562a626a44b7bb0488d49a8f0d22f4cd0a8ff1e96b03d97206389b23bd639f18891706817b12b58a5156011ae5596226fa4680fabb4918ab98168650302e9f2ee2b8c6c86141f96e9237fd8bea921cc5bc457a37b8e69628f35ab20b966083296b476b19ef690c61867590eb2e521f9366e8f5f83f588340c292fb37bb38edd80b30b2842a97dbbb046a2c0388b325defa935abd6797e2c87b9badfff2d837a9eb8380a7d1ed2a99e218e7bd591616f9a7bb332dadf66d21a748c7cc1e5361adef8115efd92a18c713fdc6c0bfd1d3125eceea8c2150a28af1cbb0b10439cc87ef6e8ed2ed87fc406bccbb02d9a6caf6cc6d913cc5033f9edd533756142ae8956b8dce0ee02339cc9aa736fc7c6725e32465ffddd360c98030635c2848bb40045212f3446dd9968c5c8dad9d95f59e9c52db4be4533088a519f4b6cd41a4c9fd671f2bc6fb23161a6477bfa148f69df26a5599c3435cde75946931beb730dedb9aeb003992987427c10d2da6d7b95f37a8b4c57cbad225960da25b4c8ad503a4051b29b64f90a1870842dccaec1cdefd49e868e9dfbb7e759fe23b4e4dcd0b629aa568c72a312fbe4a042ec70dcf8c2b5da0623785af0394e0a33739d816ccce24cc026fb4702c67aa11c30f49e9875b3e60957297f633782141674dfcc36bfa78ad36b2b49ee1c05b23f2f9539edd5f59449a8024c0f30fb649e81a0ea90cde361ad4c596d834a817024c194af7f62364ca5dee91a679393babd023b98c8a20b22cd8d428c6c7875f4945f6282fec38bdae239ab4a5288793857a8a2a6830c6f5bab889dcc3898725bebe00acb174ca89210cf5330cebed97fae307f86ded7501ba4b2dffc5b62d9144e12dcaef0609d55fc1ed322a0d8eb3af6229f41ee0c435b6f9cf6e674257823ebe2e5f6a4d1b38b4c69dad47dea4a537a0c2abe6b62aa372e132b89572996a76d5873649faf6b88893aadcdeca6d835dd5a13b248b9119c99e5ce7438827cc50f3a59f686fc5fd066ae4e85"


@dataclass(frozen=True)
class NetworkSpec:
    name: str
    display_name: str
    chain_id: str
    genesis_block_hash: str
    genesis_file_sha256: str
    bundle_dir: str
    status: str                 # "active" | "draft"
    default_seeds: tuple = ()


# Pinned official identities.  Changing any value here is a new release and must never
# rewrite the genesis of an existing datadir (see selection.py).
OFFICIAL_NETWORKS = {
    "mainnet": NetworkSpec(
        name="mainnet",
        display_name="AuLEØN Mainnet",
        chain_id="auleon-mainnet-8b475eda",
        genesis_block_hash="ef01bb8cb9bca7cecdfb8bb8a7aa623665ec4b802a1838c69aed2616fb4a58fc",
        genesis_file_sha256="e1dc51a0de924f7c526a1213696e2862e9c66abd90ecb914077a62557a1f681c",
        bundle_dir="mainnet",
        status="draft",
        default_seeds=(),
    ),
    "testnet": NetworkSpec(
        name="testnet",
        display_name="AuLEØN Testnet",
        chain_id="auleon-testnet-b951ad1a",
        genesis_block_hash="d8216fe9206eeb15e61ea5669413835ff8f8d891496526fdaf87e40402767ba8",
        genesis_file_sha256="474ba614908c9183e5660d65a059f3e025b2717624cf7c646a0e2a7d50566db1",
        bundle_dir="testnet",
        status="active",
        default_seeds=(),
    ),
}


def list_networks() -> tuple:
    return tuple(OFFICIAL_NETWORKS[n] for n in OFFICIAL_NETWORK_NAMES)


def get_network(name: str) -> NetworkSpec:
    if not isinstance(name, str):
        raise NetworkError("network name must be a string")
    key = name.strip().lower()
    spec = OFFICIAL_NETWORKS.get(key)
    if spec is None:
        raise NetworkError(f"unknown network {name!r}; official networks: {', '.join(OFFICIAL_NETWORK_NAMES)}")
    return spec


def identify_network(chain_id: str, genesis_hash: str) -> str:
    """Official network name when ``chain_id`` and ``genesis_hash`` match the pinned bundle, else ``custom``."""
    for spec in OFFICIAL_NETWORKS.values():
        if chain_id == spec.chain_id and genesis_hash == spec.genesis_block_hash:
            return spec.name
    return "custom"


def claimed_network(chain_id: str) -> str | None:
    """Official network name a ``chain_id`` claims (exact or ``auleon-<name>-*`` prefix), used only to detect an
    existing datadir that belonged to an official network whose bundled genesis changed."""
    if not isinstance(chain_id, str):
        return None
    for spec in OFFICIAL_NETWORKS.values():
        if chain_id == spec.chain_id or chain_id.startswith(f"auleon-{spec.name}-"):
            return spec.name
    return None


def bundle_files(name: str) -> dict:
    """Reads every file of an official network bundle from the installed package."""
    spec = get_network(name)
    base = resources.files("auleon.networks").joinpath("data", spec.bundle_dir)
    files = {}
    for fname in REQUIRED_BUNDLE_FILES + ("SHA256SUMS", SIGNATURE_FILE):
        try:
            files[fname] = base.joinpath(fname).read_bytes()
        except (FileNotFoundError, ModuleNotFoundError, OSError) as e:
            raise NetworkError(f"official {spec.name} bundle is missing {fname}: {type(e).__name__}") from None
    return files


def _parse_seeds(text: str, spec: NetworkSpec) -> tuple:
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            out.append(parse_hostport(line, 8333))
        except ValidationError as e:
            raise NetworkError(f"official {spec.name} seeds.txt has an invalid entry: {e}") from None
    return tuple(out)


def verify_bundle_files(files: dict, spec: NetworkSpec, verify_signature: bool = True) -> dict:
    """Verifies a complete bundle given as ``{filename: bytes}``. Raises NetworkError on any mismatch."""
    for fname in REQUIRED_BUNDLE_FILES + ("SHA256SUMS",) + ((SIGNATURE_FILE,) if verify_signature else ()):
        if fname not in files:
            raise NetworkError(f"official {spec.name} bundle is missing {fname}")
    # 1. SHA256SUMS must cover exactly the three bundle files and match their bytes.
    try:
        sums_text = files["SHA256SUMS"].decode("utf-8")
    except UnicodeDecodeError:
        raise NetworkError(f"official {spec.name} SHA256SUMS is not valid UTF-8") from None
    seen = set()
    for raw in sums_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        digest, sep, fname = line.partition("  ")
        if not sep or fname not in REQUIRED_BUNDLE_FILES or fname in seen or len(digest) != 64:
            raise NetworkError(f"official {spec.name} SHA256SUMS has a malformed line: {raw!r}")
        if hashlib.sha256(files[fname]).hexdigest() != digest:
            raise NetworkError(f"official {spec.name} bundle checksum mismatch for {fname}")
        seen.add(fname)
    if seen != set(REQUIRED_BUNDLE_FILES):
        raise NetworkError(f"official {spec.name} SHA256SUMS does not cover every bundle file")
    # 2. Manifest must describe this network and the pinned identity.
    try:
        manifest = json.loads(files["manifest.json"].decode("utf-8"))
    except Exception as e:
        raise NetworkError(f"official {spec.name} manifest.json is malformed: {type(e).__name__}") from None
    if not isinstance(manifest, dict):
        raise NetworkError(f"official {spec.name} manifest.json is not an object")
    if manifest.get("name") != spec.name:
        raise NetworkError(f"official {spec.name} manifest names another network: {manifest.get('name')!r}")
    if "network" in manifest and manifest.get("network") != spec.name:
        raise NetworkError(f"official {spec.name} manifest network field differs")
    if manifest.get("chain_id") != spec.chain_id:
        raise NetworkError(f"official {spec.name} manifest chain_id differs from the pinned value")
    if manifest.get("genesis_block_hash") != spec.genesis_block_hash:
        raise NetworkError(f"official {spec.name} manifest genesis block hash differs from the pinned value")
    genesis_sha = hashlib.sha256(files["genesis.json"]).hexdigest()
    if manifest.get("genesis_file_sha256") != genesis_sha:
        raise NetworkError(f"official {spec.name} manifest genesis_file_sha256 does not match genesis.json")
    if genesis_sha != spec.genesis_file_sha256:
        raise NetworkError(f"official {spec.name} genesis.json SHA-256 differs from the pinned value")
    # 3. Recompute the genesis from genesis.json itself.
    try:
        cfg = GenesisConfig.from_dict(json.loads(files["genesis.json"].decode("utf-8")))
        block = build_genesis_block(cfg)
    except (ValidationError, ValueError, KeyError, TypeError) as e:
        raise NetworkError(f"official {spec.name} genesis.json is invalid: {e}") from None
    if cfg.params.chain_id != spec.chain_id:
        raise NetworkError(f"official {spec.name} genesis chain_id {cfg.params.chain_id!r} differs from pinned {spec.chain_id!r}")
    if block.hash != spec.genesis_block_hash:
        raise NetworkError(f"official {spec.name} recomputed genesis hash {block.hash} differs from pinned {spec.genesis_block_hash}")
    if manifest.get("genesis_timestamp") != cfg.timestamp:
        raise NetworkError(f"official {spec.name} manifest genesis_timestamp differs from genesis.json")
    if cfg.allocations or cfg.params.authorities or cfg.params.consensus != "pow":
        raise NetworkError(f"official {spec.name} is not a fair-launch PoW genesis (allocations or authorities present)")
    if manifest.get("premine") != 0 or manifest.get("authorities") != 0:
        raise NetworkError(f"official {spec.name} manifest reports premine/authorities")
    if manifest.get("consensus") != cfg.params.consensus:
        raise NetworkError(f"official {spec.name} manifest consensus differs from genesis.json")
    seeds = _parse_seeds(files["seeds.txt"].decode("utf-8"), spec)
    manifest_seeds = manifest.get("seeds")
    if not isinstance(manifest_seeds, list) or tuple(str(s) for s in manifest_seeds) != tuple(
            format_hostport(a) for a in seeds):
        raise NetworkError(f"official {spec.name} manifest seeds do not match seeds.txt")
    # 4. ML-DSA-44 (FIPS 204) signature over the exact manifest bytes, verified with the pinned release key.
    if verify_signature:
        from ..crypto.keys import verify_signature as verify_pq_signature
        try:
            sig_doc = json.loads(files[SIGNATURE_FILE].decode("utf-8"))
        except Exception as e:
            raise NetworkError(f"official {spec.name} signature.json is malformed: {type(e).__name__}") from None
        if not isinstance(sig_doc, dict) or sig_doc.get("algorithm") != "mldsa44":
            raise NetworkError(f"official {spec.name} signature is not ML-DSA-44")
        if sig_doc.get("key_id") != OFFICIAL_SIGNING_KEY_ID:
            raise NetworkError(f"official {spec.name} signature uses an unknown key id")
        if sig_doc.get("signed_file") != "manifest.json":
            raise NetworkError(f"official {spec.name} signature does not cover manifest.json")
        if sig_doc.get("public_key") != OFFICIAL_SIGNING_PUBLIC_KEY_HEX:
            raise NetworkError(f"official {spec.name} signature public key differs from the pinned release key")
        try:
            sig = bytes.fromhex(sig_doc.get("signature", ""))
        except (ValueError, TypeError):
            raise NetworkError(f"official {spec.name} manifest signature is malformed") from None
        if not verify_pq_signature(bytes.fromhex(OFFICIAL_SIGNING_PUBLIC_KEY_HEX), sig, files["manifest.json"]):
            raise NetworkError(f"official {spec.name} manifest signature is invalid")
    return {"spec": spec, "manifest": manifest, "config": cfg, "genesis_bytes": files["genesis.json"],
            "genesis_hash": block.hash, "chain_id": cfg.params.chain_id, "seeds": seeds,
            "genesis_file_sha256": genesis_sha}


def verify_official_network(name: str, verify_signature: bool = True) -> dict:
    spec = get_network(name)
    return verify_bundle_files(bundle_files(spec.name), spec, verify_signature=verify_signature)


def load_official_genesis(name: str) -> GenesisConfig:
    """Returns the verified GenesisConfig of an official network (raises NetworkError if verification fails)."""
    return verify_official_network(name)["config"]


def official_genesis_bytes(name: str) -> bytes:
    return verify_official_network(name)["genesis_bytes"]


def official_seeds(name: str) -> tuple:
    return verify_official_network(name)["seeds"]


def write_official_genesis(name: str, path: str, force: bool = False) -> dict:
    """Writes the verified official genesis.json to ``path`` (refuses to overwrite an existing file unless forced)."""
    import os
    v = verify_official_network(name)
    if os.path.exists(path) and not force:
        raise NetworkError(f"{path} already exists; refusing to overwrite it (use --force to replace)")
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "wb") as f:
        f.write(v["genesis_bytes"])
    return v
