"""Network selection and datadir pinning.

Rules:
* ``--network mainnet|testnet`` selects an official bundled genesis (verified cryptographically first).
* ``--network custom --genesis PATH`` keeps the private-network / devnet flow untouched.
* ``--network auto`` (the default) reuses the network already pinned in the datadir; with no pin it
  honours ``$AULEON_NETWORK`` and otherwise defaults to Testnet.
* A datadir is pinned on first start (``genesis.json`` + ``network.json``).  The node never rewrites
  that genesis: a later software release that ships a different genesis for the same network is
  refused (``GenesisUpdateRequired``) unless the operator explicitly asks to keep the stored genesis
  (``--use-stored-genesis``) or points the node at a new datadir.  This is what makes updates
  incapable of silently replacing the genesis of an existing network.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from dataclasses import dataclass

from .. import __version__
from ..blockchain.genesis import GenesisConfig, build_genesis_block
from ..errors import GenesisMismatchError, GenesisUpdateRequired, NetworkError, ValidationError
from . import registry

PIN_FORMAT = "auleon-network-pin-v1"
DATADIR_GENESIS = "genesis.json"
DATADIR_PIN = "network.json"
CHAIN_DB = "chain.db"


@dataclass(frozen=True)
class ResolvedNetwork:
    name: str                     # "mainnet" | "testnet" | "custom"
    official: bool
    verified_official: bool
    config: GenesisConfig
    genesis_bytes: bytes
    chain_id: str
    genesis_hash: str
    genesis_file_sha256: str
    source: str                   # "official:testnet" | "custom:/path" | "datadir" | "legacy-chain-db"
    seeds: tuple = ()
    datadir_genesis_path: str | None = None
    pinned: bool = False
    status: str = "active"        # "active" | "draft" (official) | "custom"


@dataclass
class DatadirState:
    genesis_bytes: bytes | None
    config: GenesisConfig | None
    chain_id: str | None
    genesis_hash: str | None
    genesis_file_sha256: str | None
    network_name: str
    official: bool
    pin: dict | None
    has_genesis_file: bool
    chain_db_hash: str | None = None


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_genesis_bytes(data: bytes, label: str):
    try:
        cfg = GenesisConfig.from_dict(json.loads(data.decode("utf-8")))
        block = build_genesis_block(cfg)
    except (ValidationError, ValueError, KeyError, TypeError, UnicodeDecodeError) as e:
        raise NetworkError(f"{label}: invalid genesis: {e}") from None
    return cfg, block.hash, _sha256(data)


def _atomic_write(path: str, data: bytes) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _read_chain_db_genesis_hash(datadir: str) -> str | None:
    path = os.path.join(datadir, CHAIN_DB)
    if not os.path.exists(path):
        return None
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
        try:
            row = db.execute("SELECT hash FROM blocks WHERE height = 0").fetchone()
        finally:
            db.close()
        return row[0] if row else None
    except Exception:
        return None


def _read_datadir_state(datadir: str) -> DatadirState | None:
    gpath = os.path.join(datadir, DATADIR_GENESIS)
    ppath = os.path.join(datadir, DATADIR_PIN)
    has_gen, has_pin = os.path.exists(gpath), os.path.exists(ppath)
    db_hash = _read_chain_db_genesis_hash(datadir)
    if not has_gen and not has_pin:
        if db_hash is not None:
            return DatadirState(None, None, None, db_hash, None, "unknown", False, None, False, db_hash)
        return None
    if has_pin and not has_gen:
        raise NetworkError(f"datadir {datadir!r} has {DATADIR_PIN} but no {DATADIR_GENESIS}: refusing to guess the genesis")
    try:
        gbytes = open(gpath, "rb").read()
    except OSError as e:
        raise NetworkError(f"could not read {gpath}: {e.strerror or type(e).__name__}") from None
    cfg, ghash, gsha = _parse_genesis_bytes(gbytes, gpath)
    pin = None
    if has_pin:
        try:
            pin = json.loads(open(ppath, "r", encoding="utf-8").read())
        except Exception as e:
            raise NetworkError(f"{ppath} is unreadable or malformed: {type(e).__name__}") from None
        if not isinstance(pin, dict):
            raise NetworkError(f"{ppath} is malformed (not a JSON object)")
        if pin.get("chain_id") != cfg.params.chain_id or pin.get("genesis_block_hash") != ghash:
            raise NetworkError(f"{ppath} does not match {gpath} (the datadir's network pin is inconsistent)")
        if pin.get("genesis_file_sha256") and pin.get("genesis_file_sha256") != gsha:
            raise NetworkError(f"{ppath} genesis_file_sha256 does not match {gpath}")
    if db_hash is not None and db_hash != ghash:
        raise GenesisMismatchError(
            f"datadir {datadir!r} has chain.db on genesis {db_hash} but genesis.json is {ghash}; "
            f"refusing to start with an inconsistent datadir (restore a backup or use a separate datadir)")
    identified = registry.identify_network(cfg.params.chain_id, ghash)
    if identified != "custom":
        name, official = identified, True
    else:
        claimed = None
        if pin and pin.get("official"):
            cand = pin.get("network")
            if cand in registry.OFFICIAL_NETWORK_NAMES:
                claimed = cand
        if claimed is None:
            claimed = registry.claimed_network(cfg.params.chain_id)
        if claimed in registry.OFFICIAL_NETWORK_NAMES:
            name, official = claimed, False       # genesis of an official network that this release no longer ships
        else:
            name, official = "custom", False
    return DatadirState(gbytes, cfg, cfg.params.chain_id, ghash, gsha, name, official, pin, True, db_hash)


def _pin_datadir(datadir: str, resolved: ResolvedNetwork) -> ResolvedNetwork:
    """Stores the genesis and the network pin in the datadir without ever overwriting a different genesis."""
    os.makedirs(datadir, exist_ok=True)
    gpath = os.path.join(datadir, DATADIR_GENESIS)
    ppath = os.path.join(datadir, DATADIR_PIN)
    if os.path.exists(gpath):
        existing = open(gpath, "rb").read()
        _, ex_hash, _ = _parse_genesis_bytes(existing, gpath)
        if ex_hash != resolved.genesis_hash:
            raise GenesisMismatchError(
                f"{gpath} already holds genesis {ex_hash}; refusing to replace it with {resolved.genesis_hash}")
        file_sha = _sha256(existing)
    else:
        _atomic_write(gpath, resolved.genesis_bytes)
        file_sha = _sha256(resolved.genesis_bytes)
    pin = {
        "format": PIN_FORMAT,
        "network": resolved.name,
        "official": bool(resolved.official),
        "chain_id": resolved.chain_id,
        "genesis_block_hash": resolved.genesis_hash,
        "genesis_file_sha256": file_sha,
        "source": resolved.source,
        "software_version": __version__,
        "pinned_at": int(time.time()),
    }
    if os.path.exists(ppath):
        try:
            old = json.loads(open(ppath, "r", encoding="utf-8").read())
        except Exception:
            old = None
        if not isinstance(old, dict) or old.get("chain_id") != pin["chain_id"] or \
                old.get("genesis_block_hash") != pin["genesis_block_hash"]:
            raise GenesisMismatchError(
                f"{ppath} belongs to another genesis; refusing to overwrite the datadir's network pin")
    else:
        _atomic_write(ppath, (json.dumps(pin, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return ResolvedNetwork(
        name=resolved.name, official=resolved.official, verified_official=resolved.verified_official,
        config=resolved.config, genesis_bytes=resolved.genesis_bytes, chain_id=resolved.chain_id,
        genesis_hash=resolved.genesis_hash, genesis_file_sha256=file_sha, source=resolved.source,
        seeds=resolved.seeds, datadir_genesis_path=gpath, pinned=True, status=resolved.status)


def _official_resolved(v: dict, source: str) -> ResolvedNetwork:
    return ResolvedNetwork(
        name=v["spec"].name, official=True, verified_official=True, config=v["config"],
        genesis_bytes=v["genesis_bytes"], chain_id=v["chain_id"], genesis_hash=v["genesis_hash"],
        genesis_file_sha256=v["genesis_file_sha256"], source=source, seeds=v["seeds"],
        status=v["spec"].status)


def _stored_official(state: DatadirState, v: dict, datadir: str | None) -> ResolvedNetwork:
    r = ResolvedNetwork(
        name=v["spec"].name, official=True, verified_official=True, config=state.config,
        genesis_bytes=state.genesis_bytes, chain_id=state.chain_id, genesis_hash=state.genesis_hash,
        genesis_file_sha256=state.genesis_file_sha256, source=f"official:{v['spec'].name}", seeds=v["seeds"],
        status=v["spec"].status)
    if datadir:
        r = _pin_datadir(datadir, r)
    return r


def _stored_custom(state: DatadirState, datadir: str | None, source: str = "datadir") -> ResolvedNetwork:
    r = ResolvedNetwork(
        name="custom", official=False, verified_official=False, config=state.config,
        genesis_bytes=state.genesis_bytes, chain_id=state.chain_id, genesis_hash=state.genesis_hash,
        genesis_file_sha256=state.genesis_file_sha256, source=source, seeds=(), status="custom")
    if datadir:
        r = _pin_datadir(datadir, r)
    return r


def resolve_network(datadir: str | None = None, network: str | None = None, genesis_path: str | None = None,
                    use_stored_genesis: bool = False, env=None) -> ResolvedNetwork:
    """Resolves the network to run, verifies official bundles and pins the datadir safely."""
    env = os.environ if env is None else env
    requested = (network or "auto").strip().lower() or "auto"
    if requested not in ("auto", "custom") + registry.OFFICIAL_NETWORK_NAMES:
        raise NetworkError(
            f"unknown network {network!r}; use one of: auto, {', '.join(registry.OFFICIAL_NETWORK_NAMES)}, custom")
    state = _read_datadir_state(datadir) if datadir else None

    # ---------- explicit genesis file (custom networks, or an official file on disk) ----------
    if genesis_path is not None:
        try:
            gbytes = open(genesis_path, "rb").read()
        except OSError as e:
            raise NetworkError(f"could not read genesis file {genesis_path!r}: {e.strerror or type(e).__name__}") from None
        cfg, ghash, gsha = _parse_genesis_bytes(gbytes, genesis_path)
        identified = registry.identify_network(cfg.params.chain_id, ghash)
        seeds = ()
        if requested in registry.OFFICIAL_NETWORK_NAMES:
            v = registry.verify_official_network(requested)
            spec = v["spec"]
            if ghash != spec.genesis_block_hash or cfg.params.chain_id != spec.chain_id:
                raise GenesisMismatchError(
                    f"{genesis_path!r} is not the official {requested} genesis: expected chain_id "
                    f"{spec.chain_id} / genesis {spec.genesis_block_hash}, got {cfg.params.chain_id} / {ghash}")
            resolved = _official_resolved(v, f"official:{requested}")
        elif identified != "custom":
            # --network custom (or auto) with the exact official genesis: the identity is still that official network.
            v = registry.verify_official_network(identified)
            resolved = _official_resolved(v, f"official:{identified}")
        else:
            resolved = ResolvedNetwork(
                name="custom", official=False, verified_official=False, config=cfg, genesis_bytes=gbytes,
                chain_id=cfg.params.chain_id, genesis_hash=ghash, genesis_file_sha256=gsha,
                source=f"custom:{os.path.abspath(genesis_path)}", seeds=seeds, status="custom")
        if state is not None:
            if state.genesis_hash and state.genesis_hash != resolved.genesis_hash:
                raise GenesisMismatchError(
                    f"datadir {datadir!r} already belongs to a network with genesis {state.genesis_hash}; "
                    f"refusing to replace it with {genesis_path!r} (genesis {resolved.genesis_hash}). "
                    f"Use a separate --datadir for another network.")
            if state.chain_db_hash and state.chain_db_hash != resolved.genesis_hash:
                raise GenesisMismatchError(
                    f"datadir {datadir!r} has chain.db on genesis {state.chain_db_hash}; refusing to start with "
                    f"a different genesis ({resolved.genesis_hash})")
        if datadir:
            resolved = _pin_datadir(datadir, resolved)
        return resolved

    # ---------- no genesis path: use datadir, explicit official network, or auto ----------
    if state is not None and state.genesis_bytes is not None:
        stored_name = state.network_name
        if requested == "auto" or requested == "custom":
            if stored_name in registry.OFFICIAL_NETWORK_NAMES:
                v = registry.verify_official_network(stored_name)
                if state.genesis_hash == v["genesis_hash"] and state.chain_id == v["chain_id"]:
                    return _stored_official(state, v, datadir)
                if requested == "custom":
                    raise GenesisMismatchError(
                        f"datadir {datadir!r} already belongs to official network {stored_name!r}; "
                        f"omit --network or use a separate datadir")
                if use_stored_genesis:
                    return _stored_custom(state, datadir, source="datadir:stored-genesis")
                raise GenesisUpdateRequired(
                    f"datadir {datadir!r} is pinned to {stored_name} genesis {state.genesis_hash}, but this "
                    f"software release bundles genesis {v['genesis_hash']} for {stored_name}. Refusing to replace "
                    f"the existing network's genesis silently. To keep the existing chain, pass "
                    f"--use-stored-genesis (or --genesis {os.path.join(datadir, DATADIR_GENESIS)}); to move to the "
                    f"new network, use a new --datadir.")
            return _stored_custom(state, datadir)
        if requested in registry.OFFICIAL_NETWORK_NAMES:
            if stored_name != requested:
                raise GenesisMismatchError(
                    f"datadir {datadir!r} already belongs to network {stored_name!r}; refusing to switch it to "
                    f"{requested!r} (use a separate --datadir for another network)")
            v = registry.verify_official_network(requested)
            if state.genesis_hash == v["genesis_hash"] and state.chain_id == v["chain_id"]:
                return _stored_official(state, v, datadir)
            if use_stored_genesis:
                return _stored_custom(state, datadir, source="datadir:stored-genesis")
            raise GenesisUpdateRequired(
                f"datadir {datadir!r} is pinned to {requested} genesis {state.genesis_hash}, but this software "
                f"release bundles genesis {v['genesis_hash']} for {requested}. Refusing to replace the existing "
                f"network's genesis silently. To keep the existing chain, pass --use-stored-genesis; to move to "
                f"the new network, use a new --datadir.")
        # requested == "custom" with an official datadir
        raise GenesisMismatchError(
            f"datadir {datadir!r} already belongs to official network {stored_name!r}; "
            f"use --genesis PATH with a separate --datadir for a custom network")

    if state is not None and state.genesis_bytes is None and state.chain_db_hash is not None:
        # Legacy datadir that has chain.db but no genesis.json/network.json yet.
        if requested == "custom":
            raise NetworkError(
                f"datadir {datadir!r} has chain.db (genesis {state.chain_db_hash}) but no genesis.json; "
                f"pass --genesis PATH matching that genesis")
        if requested == "auto":
            for name in registry.OFFICIAL_NETWORK_NAMES:
                v = registry.verify_official_network(name)
                if v["genesis_hash"] == state.chain_db_hash:
                    r = _official_resolved(v, f"official:{name}")
                    return _pin_datadir(datadir, r) if datadir else r
            env_name = (env.get("AULEON_NETWORK") or "").strip().lower()
            if env_name in registry.OFFICIAL_NETWORK_NAMES:
                requested = env_name
            else:
                raise GenesisMismatchError(
                    f"datadir {datadir!r} has chain.db on genesis {state.chain_db_hash}, which does not match "
                    f"any official genesis bundled in this release; pass --genesis PATH matching it (the genesis "
                    f"file was not replaced)")
        if requested in registry.OFFICIAL_NETWORK_NAMES:
            v = registry.verify_official_network(requested)
            if v["genesis_hash"] != state.chain_db_hash:
                raise GenesisUpdateRequired(
                    f"datadir {datadir!r} has chain.db on genesis {state.chain_db_hash}, but this release bundles "
                    f"{requested} genesis {v['genesis_hash']}; refusing to replace the existing network. Restore the "
                    f"original genesis file and pass --genesis PATH, or use a new --datadir for the new network.")
            r = _official_resolved(v, f"official:{requested}")
            return _pin_datadir(datadir, r) if datadir else r

    # No existing datadir network: pick the explicit network, $AULEON_NETWORK or the default (testnet).
    if requested == "auto":
        env_name = (env.get("AULEON_NETWORK") or "").strip().lower()
        if env_name in ("", "auto"):
            requested = registry.DEFAULT_NETWORK
        elif env_name in registry.OFFICIAL_NETWORK_NAMES or env_name == "custom":
            requested = env_name
        else:
            raise NetworkError(f"invalid AULEON_NETWORK={env_name!r}; use one of: auto, "
                               f"{', '.join(registry.OFFICIAL_NETWORK_NAMES)}, custom")
    if requested in registry.OFFICIAL_NETWORK_NAMES:
        v = registry.verify_official_network(requested)
        r = _official_resolved(v, f"official:{requested}")
        return _pin_datadir(datadir, r) if datadir else r
    raise NetworkError("a custom network requires --genesis PATH (official networks need no file: use --network mainnet or --network testnet)")
