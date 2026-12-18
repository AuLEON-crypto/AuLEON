"""Merkle commitment to the vault registry (state root) and inclusion proofs.

Consensus-critical: every block carries `state_root` and every node recomputes it. Two-level structure:

    state_root = H("AULN-VAULT-ROOT-V1" ‖ n_vaults ‖ top(vault leaves, sorted by vault_id))
    vault_leaf = H(0x00 ‖ chain_hash ‖ vault_id ‖ static_hash ‖ state ‖ fraud ‖ slots_root)
    slots_root = H("AULN-SLOTS-V1" ‖ n_slots ‖ top(slot leaves))

Defenses: prefixes 0x00 (leaf) and 0x01 (internal node) against leaf/node confusion; the count enters the
commitment (tree size is not malleable); the vault leaf includes the network hash (a proof from one
network is not valid on another). Trees padded up to a power of 2 with a fixed filler leaf.
"""
import struct

from ..crypto.hashing import canonical_json, sha256
from ..offline.voucher import chain_id_hash

_LEAF, _NODE = b"\x00", b"\x01"
_PAD = sha256(b"AULN-PAD-V1")
_EMPTY_TOP = sha256(b"AULN-EMPTY-TREE-V1")
_VAULT_TAG, _SLOTS_TAG = b"AULN-VAULT-ROOT-V1", b"AULN-SLOTS-V1"
STATE_CODES = {"OPEN": 1, "CLOSED": 2}
MAX_PATH = 40


def _leaf(data: bytes) -> bytes:
    return sha256(_LEAF + data)


def _node(left: bytes, right: bytes) -> bytes:
    return sha256(_NODE + left + right)


def depth_for(count: int) -> int:
    return (count - 1).bit_length() if count > 1 else 0


def merkle_top(leaf_hashes: list) -> bytes:
    n = len(leaf_hashes)
    if n == 0:
        return _EMPTY_TOP
    level = list(leaf_hashes) + [_PAD] * ((1 << depth_for(n)) - n)
    while len(level) > 1:
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_path(leaf_hashes: list, index: int) -> list:
    n = len(leaf_hashes)
    if not 0 <= index < n:
        raise IndexError("index outside the tree")
    level = list(leaf_hashes) + [_PAD] * ((1 << depth_for(n)) - n)
    path, i = [], index
    while len(level) > 1:
        path.append(level[i ^ 1])
        level = [_node(level[j], level[j + 1]) for j in range(0, len(level), 2)]
        i //= 2
    return path


def top_from_path(leaf_hash: bytes, index: int, count: int, path: list) -> bytes | None:
    """Recomputes the top from a leaf and the path; None if the format is inconsistent."""
    if not 0 <= index < count or len(path) != depth_for(count) or len(path) > MAX_PATH:
        return None
    cur = leaf_hash
    for level, sib in enumerate(path):
        cur = _node(sib, cur) if (index >> level) & 1 else _node(cur, sib)
    return cur


def bind(tag: bytes, count: int, top: bytes) -> bytes:
    return sha256(tag + struct.pack(">Q", count) + top)


# ------------------------------------------------------------------ records
def bind_slots(count: int, top: bytes) -> bytes:
    return bind(_SLOTS_TAG, count, top)


def bind_vaults(count: int, top: bytes) -> bytes:
    return bind(_VAULT_TAG, count, top)


def slot_record(index: int, slot) -> dict:
    return {"cap": slot.cap, "collateral_left": slot.collateral_left, "paid": slot.paid,
            "claimed_by": slot.claimed_by or "", "compensated": slot.compensated,
            "comp_digest": sha256(canonical_json(list(slot.comp_leaves))).hex(), "key": slot.key}


def slot_leaf(index: int, record: dict) -> bytes:
    return _leaf(canonical_json([index, record["cap"], record["collateral_left"], record["paid"],
                                 record["claimed_by"], record["compensated"], record["comp_digest"],
                                 record["key"]]))


def slots_root(slots: list) -> bytes:
    return bind(_SLOTS_TAG, len(slots), merkle_top([slot_leaf(i, slot_record(i, s)) for i, s in enumerate(slots)]))


def static_fields(vault) -> dict:
    return {"refund_address": vault.refund_address, "device_key": vault.device_key,
            "key_type": vault.key_type, "opened_height": vault.opened_height,
            "expires_height": vault.expires_height}


def vault_leaf_from_parts(chain_hash: bytes, vault_id: str, static: dict, state: str, fraud: bool,
                          slots_root_: bytes) -> bytes:
    return _leaf(chain_hash + bytes.fromhex(vault_id) + sha256(canonical_json(static))
                 + bytes([STATE_CODES[state], 1 if fraud else 0]) + slots_root_)


def vault_leaf(chain_hash: bytes, vault) -> bytes:
    return vault_leaf_from_parts(chain_hash, vault.vault_id, static_fields(vault), vault.state,
                                 vault.fraud, slots_root(vault.slots))


def vault_state_root(chain_hash: bytes, vaults_sorted: list) -> str:
    leaves = [vault_leaf(chain_hash, v) for v in vaults_sorted]
    return bind(_VAULT_TAG, len(leaves), merkle_top(leaves)).hex()


EMPTY_VAULT_ROOT = bind(_VAULT_TAG, 0, _EMPTY_TOP).hex()


def registry_root(chain_id: str, registry) -> str:
    return vault_state_root(chain_id_hash(chain_id), registry.values_sorted())


class StateRootCache:
    """Incremental `state_root` for one vault registry. Same bytes as `registry_root` (format and consensus unchanged).

    Full recomputation costs O(vaults x slots) hashes on every call (every block built or validated). Here:
      * a vault's leaf (which hashes all its slots) is recomputed only when that Vault object is new or replaced
        (`put` / `revert` swap the object; consensus never mutates a registered vault in place);
      * the Merkle tree levels are kept, and when the set of vault ids is unchanged only the paths of the changed
        leaves are rehashed: O(changed x (slots + log vaults));
      * if the registry did not change at all (same `generation`), the previous root is returned: O(1).
    An insertion or removal of a vault (new `vault_open`, or a revert of one) rebuilds the tree from the cached leaves
    (O(vaults) node hashes, no slot hashing for unchanged vaults).
    """

    def __init__(self, chain_id: str):
        self.chain_hash = chain_id_hash(chain_id)
        self._reset()

    def _reset(self) -> None:
        self._registry = None
        self._gen = -1
        self._root = None
        self._leaf: dict = {}        # vault_id -> (Vault object the leaf was computed from, leaf hash)
        self._ids: list = []
        self._levels: list | None = None

    def root(self, registry) -> str:
        if registry is not self._registry:
            self._reset()
            self._registry = registry
        if registry.generation == self._gen and self._root is not None:
            return self._root
        ids = registry.sorted_ids()
        changed = []
        for i, vid in enumerate(ids):
            v = registry.get(vid)
            ent = self._leaf.get(vid)
            if ent is None or ent[0] is not v:
                self._leaf[vid] = (v, vault_leaf(self.chain_hash, v))
                changed.append(i)
        if len(self._leaf) > len(ids):                       # vaults that left the registry (reverted opens)
            live = set(ids)
            self._leaf = {k: e for k, e in self._leaf.items() if k in live}
        n = len(ids)
        if n == 0:
            top, self._levels = _EMPTY_TOP, None
        elif ids == self._ids and self._levels is not None:  # same vault set: patch the changed paths only
            self._patch(changed)
            top = self._levels[-1][0]
        else:                                                # vault set changed: rebuild from the cached leaves
            self._build([self._leaf[vid][1] for vid in ids])
            top = self._levels[-1][0]
        self._ids = ids
        self._gen = registry.generation
        self._root = bind(_VAULT_TAG, n, top).hex()
        return self._root

    def _build(self, leaves: list) -> None:
        n = len(leaves)
        level = list(leaves) + [_PAD] * ((1 << depth_for(n)) - n)
        levels = [level]
        while len(level) > 1:
            level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
            levels.append(level)
        self._levels = levels

    def _patch(self, changed: list) -> None:
        levels = self._levels
        for i in changed:
            levels[0][i] = self._leaf[self._ids[i]][1]
        dirty = {i >> 1 for i in changed}
        for L in range(1, len(levels)):
            for p in dirty:
                levels[L][p] = _node(levels[L - 1][2 * p], levels[L - 1][2 * p + 1])
            dirty = {p >> 1 for p in dirty}
