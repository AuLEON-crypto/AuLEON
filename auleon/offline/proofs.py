"""Checkpoints and vault proofs for OFFLINE verification (A1).

A *checkpoint* commits to the `state_root` of the vault registry. A *vault proof* shows that slot `i` of vault `V`
exists, with certain parameters and state, in the `state_root` of a checkpoint. The receiver verifies everything without
consulting the network. The checkpoint format depends on the network's consensus (`params.consensus`):

* **PoA** (devnet): one block header signed by the authority of that height: `{"header", "signature"}`.
* **PoW** (public testnet): a *header chain* `{"headers": [h0 ... hk]}`. `h0` carries the `state_root` the proof is built
  against; `h1 ... hk` are `k` descendants. Every header must satisfy `hash <= max_target` and link to the previous one.
  Forging such a checkpoint costs about `k + 1` blocks of work at `max_target` (SPV model, see docs/security-assumptions.md).
  The target is not in the header (it is derived from history), so the RECEIVER chooses `max_target`: the tighter it is
  (taken from the node's `next_target` when the receiver was last online), the more a forged header chain costs.

Assumed limits (see docs/security-assumptions.md): the proof only shows the state AT the checkpoint; a payer can
present an old checkpoint, so the receiver keeps the newest checkpoint it has seen (CheckpointStore) and
rejects older proofs. PoA has no finality (it only proves the authority signed); PoW is probabilistic: a reorg deeper
than `k` blocks can invalidate the state the proof showed.
"""
import re
from dataclasses import dataclass

from ..blockchain import state_root as SR
from ..blockchain.block import Block
from ..blockchain.vaults import COMMITMENT_HEX_LEN, KEY_TYPES
from ..crypto.address import is_valid_address
from ..crypto.hashing import canonical_json
from ..errors import ValidationError
from .voucher import chain_id_hash

PROOF_VERSION = 2
POW_MIN_CONFIRMATIONS = 6          # descendants of the state header required by default (PoW checkpoints)
POW_MAX_HEADERS = 64               # upper bound on a header chain in a proof (size / CPU)
_HEX = re.compile(r"^[0-9a-f]*$")
_HEADER_KEYS = {"height", "prev_hash", "timestamp", "merkle_root", "producer", "nonce", "meta", "state_root"}


# ------------------------------------------------------------------ strict field validation
def _int(x, lo=0, hi=2**63) -> int:
    if not isinstance(x, int) or isinstance(x, bool) or not lo <= x <= hi:
        raise ValidationError("invalid integer field in the proof")
    return x


def _hex(x, n: int, allow_empty=False) -> str:
    if allow_empty and x == "":
        return x
    if not (isinstance(x, str) and len(x) == n and _HEX.match(x)):
        raise ValidationError("invalid hexadecimal field in the proof")
    return x


def _keys(d, keys: set) -> dict:
    if not isinstance(d, dict) or set(d) != keys:
        raise ValidationError("invalid proof structure")
    return d


def _path(p) -> list:
    if not isinstance(p, list) or len(p) > SR.MAX_PATH:
        raise ValidationError("invalid Merkle path")
    return [bytes.fromhex(_hex(x, 64)) for x in p]


# ------------------------------------------------------------------ checkpoint
def make_checkpoint(block: Block) -> dict:
    """Checkpoint = signed header (without the transactions)."""
    if not block.signature:
        raise ValidationError("a block without a signature is not a checkpoint")
    return {"header": block.header(), "signature": block.signature}


def _block_from_checkpoint(cp) -> Block:
    cp = _keys(cp, {"header", "signature"})
    h = _keys(cp["header"], {"height", "prev_hash", "timestamp", "merkle_root", "producer", "nonce",
                             "meta", "state_root"})
    if not (isinstance(h["meta"], str) and len(h["meta"]) <= 128):
        raise ValidationError("invalid header")
    return Block(_int(h["height"]), _hex(h["prev_hash"], 64), _int(h["timestamp"]),
                 _hex(h["merkle_root"], 64), _hex(h["producer"], 2624), _int(h["nonce"]), h["meta"], (),
                 _hex(cp["signature"], 4840), _hex(h["state_root"], 64))


def verify_checkpoint(cp, params, consensus) -> Block:
    """PoA only: verifies the authority and the signature (without the transactions). Returns the header block.
    PoW checkpoints are header chains: see `verify_pow_checkpoint`."""
    if params.consensus != "poa":
        raise ValidationError("this network uses proof of work: its checkpoint is a header chain")
    block = _block_from_checkpoint(cp)
    consensus.verify_block(block, None, params)
    return block


# ------------------------------------------------------------------ PoW checkpoint (header chain)
def make_pow_checkpoint(blocks) -> dict:
    """Checkpoint = consecutive headers (no transactions): the state header followed by its descendants."""
    blocks = list(blocks)
    if not 2 <= len(blocks) <= POW_MAX_HEADERS:
        raise ValidationError("a PoW checkpoint needs between 2 and %d headers" % POW_MAX_HEADERS)
    return {"headers": [b.header() for b in blocks]}


def _pow_header_block(h) -> Block:
    h = _keys(h, _HEADER_KEYS)
    if not (isinstance(h["meta"], str) and len(h["meta"]) <= 128):
        raise ValidationError("invalid header")
    if h["producer"] != "":
        raise ValidationError("a PoW header has no producer")
    return Block(_int(h["height"]), _hex(h["prev_hash"], 64), _int(h["timestamp"]),
                 _hex(h["merkle_root"], 64), "", _int(h["nonce"], 0, 2**63 - 1), h["meta"], (), "",
                 _hex(h["state_root"], 64))


def _parse_anchor(anchor) -> tuple:
    """`(height, hash)` or `{"height", "hash"}` -> validated tuple."""
    if isinstance(anchor, dict):
        if set(anchor) != {"height", "hash"}:
            raise ValidationError("invalid checkpoint anchor")
        h, hh = anchor["height"], anchor["hash"]
    elif isinstance(anchor, (tuple, list)) and len(anchor) == 2:
        h, hh = anchor
    else:
        raise ValidationError("invalid checkpoint anchor")
    return _int(h), _hex(hh, 64)


def verify_pow_checkpoint(cp, params, *, max_target: int | None = None,
                          min_confirmations: int = POW_MIN_CONFIRMATIONS, now: int | None = None,
                          anchor=None):
    """Verifies a header chain. Returns `(state_block, tip_block)`.

    * every header satisfies `hash <= max_target`;
    * heights grow by 1 and `prev_hash` links each header to the previous one; under the legacy
      timestamp rule timestamps strictly increase, under the activated MTP-only rule equal timestamps
      are allowed (the full MTP check needs the ancestor chain and is done by the node);
    * at least `min_confirmations` descendants after the state header;
    * if `now` is given, the newest header is not from the future (`max_future_drift`).

    TRUST ANCHOR (AULN-001): a self-contained header chain proves only that some headers satisfy `hash <= target`.
    Without an external reference an attacker can fabricate a chain at any height. Therefore:
      * an explicit `max_target` (learned from a trusted node's `next_target`) is REQUIRED unless `anchor` is given,
        and a target equal to the network `pow_limit` is refused without an anchor (the default/easiest target gives
        no protection);
      * `anchor` = `(height, hash)` of a block the receiver already trusts (e.g. the tip seen online). The header
        chain must contain that block or start right after it (`prev_hash == anchor hash`).
    """
    if params.consensus != "pow":
        raise ValidationError("this network does not use proof of work")
    from ..consensus.pow import MAX_NONCE, hash_to_int      # local import: avoids a cycle at module load
    cp = _keys(cp, {"headers"})
    hs = cp["headers"]
    if not isinstance(hs, list) or not min_confirmations + 1 <= len(hs) <= POW_MAX_HEADERS:
        raise ValidationError("the checkpoint needs at least %d headers (and at most %d)" % (min_confirmations + 1, POW_MAX_HEADERS))
    limit = int(params.pow_limit, 16)
    if max_target is None and anchor is None:
        raise ValidationError("untrusted PoW checkpoint: an explicit target (from a trusted node) or an anchor is required")
    target = limit if max_target is None else min(limit, max_target)
    if target < 1:
        raise ValidationError("invalid target")
    if anchor is None and target >= limit:
        raise ValidationError("untrusted PoW checkpoint: a target equal to the network pow_limit requires an anchor")
    anchor_h = _parse_anchor(anchor) if anchor is not None else None
    blocks, prev = [], None
    for raw in hs:
        b = _pow_header_block(raw)
        if b.nonce > MAX_NONCE or hash_to_int(b.hash) > target:
            raise ValidationError("insufficient proof of work in the checkpoint")
        if prev is not None:
            from ..blockchain.consensus_rules import timestamp_equal_parent_active
            if b.prev_hash != prev.hash or b.height != prev.height + 1:
                raise ValidationError("the checkpoint headers do not form a chain")
            if not timestamp_equal_parent_active(params, b.height) and b.timestamp <= prev.timestamp:
                raise ValidationError("the checkpoint headers do not form a chain")
        blocks.append(b)
        prev = b
    if anchor_h is not None:
        ah, ahash = anchor_h
        inside = any(b.height == ah and b.hash == ahash for b in blocks)
        continues = blocks[0].height == ah + 1 and blocks[0].prev_hash == ahash
        if not (inside or continues):
            raise ValidationError("the checkpoint does not connect to the trusted anchor")
    if now is not None and blocks[-1].timestamp > now + params.max_future_drift:
        raise ValidationError("checkpoint from the future")
    return blocks[0], blocks[-1]


# ------------------------------------------------------------------ proof construction (payer's side, online)
def build_vault_proof(chain, vault_id: str, slot_index: int, confirmations: int = POW_MIN_CONFIRMATIONS) -> dict:
    """Slot proof. PoA: against the state of the chain TIP (the signed tip is the checkpoint).
    PoW: against the state `confirmations` blocks below the tip, with the headers from there up to the tip as the
    checkpoint (the vault must therefore already exist that deep)."""
    if chain.params.consensus == "pow":
        if not 1 <= confirmations <= POW_MAX_HEADERS - 1:
            raise ValidationError("invalid number of confirmations")
        state_height = chain.height - confirmations
        if state_height < 0:
            raise ValidationError("the chain is too short for a PoW checkpoint with %d confirmations" % confirmations)
        vaults = chain.vaults_at(state_height)
        checkpoint = make_pow_checkpoint(chain.blocks[state_height:])
    else:
        if not chain.tip.signature:
            raise ValidationError("there is no signed block yet to serve as a checkpoint")
        vaults = chain.vaults.values_sorted()
        checkpoint = make_checkpoint(chain.tip)
    vault = next((v for v in vaults if v.vault_id == vault_id), None)
    if vault is None:
        if chain.get_vault(vault_id) is not None:
            raise ValidationError("the vault is not yet confirmed deep enough for a PoW checkpoint")
        raise ValidationError("nonexistent vault")
    if not 0 <= slot_index < len(vault.slots):
        raise ValidationError("nonexistent slot")
    chash = chain_id_hash(chain.params.chain_id)
    vidx = [v.vault_id for v in vaults].index(vault_id)
    vpath = SR.merkle_path([SR.vault_leaf(chash, v) for v in vaults], vidx)
    records = [SR.slot_record(i, s) for i, s in enumerate(vault.slots)]
    spath = SR.merkle_path([SR.slot_leaf(i, r) for i, r in enumerate(records)], slot_index)
    return {
        "v": PROOF_VERSION,
        "checkpoint": checkpoint,
        "vault": {"id": vault_id, "static": SR.static_fields(vault), "state": vault.state,
                  "fraud": vault.fraud, "index": vidx, "count": len(vaults),
                  "path": [x.hex() for x in vpath]},
        "slot": {"index": slot_index, "count": len(vault.slots), "record": records[slot_index],
                 "path": [x.hex() for x in spath]},
    }


# ------------------------------------------------------------------ verification (receiver's side, offline)
@dataclass(frozen=True)
class VerifiedSlot:
    vault_id: str
    slot: int
    cap: int
    collateral_left: int
    paid: int
    claimed: bool            # the slot was already occupied AT the checkpoint
    compensated: int
    slot_key: str            # slot's own key ("" for a voucher slot)
    device_key: str
    key_type: str
    refund_address: str
    opened_height: int
    expires_height: int
    state: str               # OPEN | CLOSED
    fraud: bool
    checkpoint_height: int       # height of the block whose state_root the proof is built against ("state header")
    checkpoint_hash: str
    checkpoint_timestamp: int
    tip_height: int | None = None      # newest header attested (PoW: the last of the chain; PoA: same as the checkpoint)
    tip_timestamp: int | None = None
    confirmations: int = 0             # PoW: descendants of the state header inside the checkpoint

    def __post_init__(self):
        if self.tip_height is None:
            object.__setattr__(self, "tip_height", self.checkpoint_height)
        if self.tip_timestamp is None:
            object.__setattr__(self, "tip_timestamp", self.checkpoint_timestamp)


def verify_vault_proof(proof, params, consensus, *, min_checkpoint_height: int = 0, pow_max_target: int | None = None,
                       pow_confirmations: int = POW_MIN_CONFIRMATIONS, now: int | None = None,
                       anchor=None) -> VerifiedSlot:
    """Cryptographically verifies the proof. It does NOT decide the policy (state, fraud, value, deadline): that belongs to the
    receiver's verifier, which uses the returned `VerifiedSlot`.

    `pow_max_target` / `pow_confirmations` / `now` only matter on PoW networks (see `verify_pow_checkpoint`)."""
    p = _keys(proof, {"v", "checkpoint", "vault", "slot"})
    if p["v"] != PROOF_VERSION:
        raise ValidationError("unsupported proof version")
    if params.consensus == "pow":
        block, tip = verify_pow_checkpoint(p["checkpoint"], params, max_target=pow_max_target,
                                           min_confirmations=pow_confirmations, now=now, anchor=anchor)
    else:
        block = tip = verify_checkpoint(p["checkpoint"], params, consensus)
    if block.height < min_checkpoint_height:
        raise ValidationError("checkpoint older than the one already known to the receiver")

    v = _keys(p["vault"], {"id", "static", "state", "fraud", "index", "count", "path"})
    vid = _hex(v["id"], 64)
    st = _keys(v["static"], {"refund_address", "device_key", "key_type", "opened_height", "expires_height"})
    if not (isinstance(st["key_type"], str) and st["key_type"] in KEY_TYPES):
        raise ValidationError("invalid key type in the proof")
    _hex(st["device_key"], 2 * KEY_TYPES[st["key_type"]])
    if not is_valid_address(st["refund_address"]):
        raise ValidationError("invalid address in the proof")
    _int(st["opened_height"]); _int(st["expires_height"])
    if not (isinstance(v["state"], str) and v["state"] in SR.STATE_CODES and isinstance(v["fraud"], bool)):
        raise ValidationError("invalid vault state in the proof")
    v_index, v_count = _int(v["index"]), _int(v["count"], 1)

    s = _keys(p["slot"], {"index", "count", "record", "path"})
    s_index, s_count = _int(s["index"]), _int(s["count"], 1, 65535)
    r = _keys(s["record"], {"cap", "collateral_left", "paid", "claimed_by", "compensated", "comp_digest", "key"})
    for k in ("cap", "collateral_left", "paid", "compensated"):
        _int(r[k])
    _hex(r["claimed_by"], 64, allow_empty=True)
    _hex(r["comp_digest"], 64)
    _hex(r["key"], COMMITMENT_HEX_LEN, allow_empty=True)

    slots_top = SR.top_from_path(SR.slot_leaf(s_index, r), s_index, s_count, _path(s["path"]))
    if slots_top is None:
        raise ValidationError("inconsistent slot path")
    leaf = SR.vault_leaf_from_parts(chain_id_hash(params.chain_id), vid, st, v["state"], v["fraud"],
                                    SR.bind_slots(s_count, slots_top))
    vault_top = SR.top_from_path(leaf, v_index, v_count, _path(v["path"]))
    if vault_top is None or SR.bind_vaults(v_count, vault_top).hex() != block.state_root:
        raise ValidationError("the proof does not match the checkpoint's state_root")
    return VerifiedSlot(vid, s_index, r["cap"], r["collateral_left"], r["paid"], r["claimed_by"] != "",
                        r["compensated"], r["key"], st["device_key"], st["key_type"], st["refund_address"],
                        st["opened_height"], st["expires_height"], v["state"], v["fraud"],
                        block.height, block.hash, block.timestamp, tip.height, tip.timestamp,
                        tip.height - block.height)


# ------------------------------------------------------------------ clock and deadlines (without trusting the payer)
def estimated_height(checkpoint_height: int, checkpoint_timestamp: int, now: int, target_block_time: int) -> int:
    """Height estimated by the receiver's OWN clock; never uses time declared by the payer."""
    return checkpoint_height + max(0, (now - checkpoint_timestamp) // target_block_time)


def blocks_until_claim_deadline(vs: VerifiedSlot, now: int, params) -> int:
    est = estimated_height(vs.tip_height, vs.tip_timestamp, now, params.target_block_time)
    return vs.expires_height + params.claim_window_blocks - est


class CheckpointStore:
    """Receiver's local memory: the newest checkpoint seen. Prevents accepting older proofs (a
    payer showing a state in which the slot was still free) and detects conflicting checkpoints.

    `height`/`hash` are those of the STATE header the proofs were built against.
    PoW: two different headers at the same height are an ordinary stale block, not fraud, so conflicts are not an
    error there (`strict=False`); the older-state check still applies. `pow_max_target` is the easiest target the
    receiver will accept in a PoW header chain: refresh it with `observe_target` whenever the receiver is online
    (taken from the node's `next_target`, ideally with a small margin)."""

    def __init__(self):
        self.height = 0
        self.hash = ""
        self.pow_max_target: int | None = None
        self.anchor_height: int | None = None
        self.anchor_hash: str = ""

    def observe(self, height: int, block_hash: str, strict: bool = True) -> None:
        if strict and height == self.height and self.hash and block_hash != self.hash:
            raise ValidationError("conflicting checkpoints at the same height (possible fork or fraud)")
        if height > self.height:
            self.height, self.hash = height, block_hash

    def observe_anchor(self, height: int, block_hash: str, target: int | None = None) -> None:
        """Records a block the receiver trusts (e.g. the node's tip when last online) as the anchor that every PoW
        checkpoint must connect to, and optionally the target required at that time. Monotonic in height."""
        if not isinstance(height, int) or isinstance(height, bool) or height < 0:
            raise ValidationError("invalid anchor height")
        if not (isinstance(block_hash, str) and len(block_hash) == 64 and _HEX.match(block_hash)):
            raise ValidationError("invalid anchor hash")
        if self.anchor_height is None or height >= self.anchor_height:
            self.anchor_height, self.anchor_hash = height, block_hash
        if target is not None:
            self.observe_target(target)

    def anchor(self):
        return None if self.anchor_height is None else (self.anchor_height, self.anchor_hash)

    def observe_target(self, target: int) -> None:
        """Records the target the real network required when the receiver was last online (a trusted `next_target`).
        A header chain easier than this is rejected. If the real difficulty later rises, this bound is looser than
        reality until refreshed; if it falls, honest proofs are rejected until refreshed (fail-safe)."""
        if not isinstance(target, int) or isinstance(target, bool) or target < 1:
            raise ValidationError("invalid target")
        self.pow_max_target = target

    def min_height(self) -> int:
        return self.height
