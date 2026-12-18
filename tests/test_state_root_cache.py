"""Incremental state_root: same bytes as the full computation, and much less work."""
import copy
import random

from auleon.blockchain import state_root as SR
from auleon.blockchain import vaults as V
from auleon.blockchain.ledger import Ledger
from auleon.blockchain.state_root import StateRootCache, registry_root

from .conftest import kp, make_params

CHAIN = "auln-testnet-1"


def mk_vault(i: int, n_slots: int = 3) -> V.Vault:
    vid = f"{i:064x}"
    return V.Vault(vid, "auln3" + "a" * 20, "00" * 1312, "mldsa44", 10, 1000,
                   V.build_slots([1000 + 10 * j for j in range(n_slots)], 100))


def claimed(vault: V.Vault, slot: int, tag: str) -> V.Vault:
    new = copy.deepcopy(vault)                                   # what apply_claim does
    s = new.slots[slot]
    s.paid, s.claimed_by = s.cap, tag * 64
    return new


def test_cache_equals_full_computation_over_random_history():
    rnd = random.Random(7)
    reg, cache = V.VaultRegistry(), StateRootCache(CHAIN)
    assert cache.root(reg) == registry_root(CHAIN, reg) == SR.EMPTY_VAULT_ROOT
    undos, nxt = [], 0
    for step in range(400):
        op = rnd.choice(["open", "open", "claim", "claim", "revert", "read"])
        if op == "open":
            undos.append(reg.put(mk_vault(rnd.randrange(10_000_000) if rnd.random() < .5 else nxt, rnd.randint(1, 5))))
            nxt += 1
        elif op == "claim" and len(reg):
            v = reg.get(rnd.choice(reg.sorted_ids()))
            undos.append(reg.put(claimed(v, rnd.randrange(len(v.slots)), rnd.choice("abcdef"))))
        elif op == "revert" and undos:
            reg.revert(undos.pop())
        assert cache.root(reg) == registry_root(CHAIN, reg), f"diverged at step {step} ({op})"


def test_unchanged_registry_is_free_and_one_change_touches_one_path(monkeypatch):
    reg, cache = V.VaultRegistry(), StateRootCache(CHAIN)
    for i in range(300):
        reg.put(mk_vault(i, 8))
    cache.root(reg)
    counts = {"leaf": 0, "node": 0}
    real_leaf, real_node = SR.vault_leaf, SR._node
    monkeypatch.setattr(SR, "vault_leaf", lambda *a: (counts.__setitem__("leaf", counts["leaf"] + 1), real_leaf(*a))[1])
    monkeypatch.setattr(SR, "_node", lambda *a: (counts.__setitem__("node", counts["node"] + 1), real_node(*a))[1])
    cache.root(reg)
    assert counts == {"leaf": 0, "node": 0}                      # nothing changed: O(1)
    reg.put(claimed(reg.get(f"{150:064x}"), 3, "c"))
    cache.root(reg)
    assert counts["leaf"] == 1                                    # one vault re-hashed, not 300
    assert counts["node"] <= 9 + 7                                # one Merkle path (depth 9) + that vault's 8-slot tree (7 nodes)
    counts.update(leaf=0, node=0)
    reg.put(mk_vault(9999, 2))                                    # a new vault: rebuild from cached leaves
    root = cache.root(reg)
    assert counts["leaf"] == 1
    monkeypatch.setattr(SR, "vault_leaf", real_leaf)
    monkeypatch.setattr(SR, "_node", real_node)
    assert root == registry_root(CHAIN, reg)


def test_revert_restores_the_previous_root():
    reg, cache = V.VaultRegistry(), StateRootCache(CHAIN)
    reg.put(mk_vault(1)); reg.put(mk_vault(2))
    before = cache.root(reg)
    u = reg.put(claimed(reg.get(f"{1:064x}"), 0, "d"))
    assert cache.root(reg) != before
    reg.revert(u)
    assert cache.root(reg) == before == registry_root(CHAIN, reg)


def test_ledger_state_root_matches_full_and_is_checked_by_the_env_switch(monkeypatch):
    led = Ledger(make_params(kp(1)))
    led.vaults.put(mk_vault(5))
    assert led.state_root() == led.state_root_full()
    monkeypatch.setenv("AULEON_VERIFY_STATE_ROOT", "1")
    assert led.state_root() == led.state_root_full()
    led._root_cache._root = "00" * 32                             # a corrupted cache must be caught by the self-check
    led._root_cache._gen = led.vaults.generation
    try:
        led.state_root()
    except AssertionError:
        pass
    else:
        raise AssertionError("the self-check did not detect a corrupted cache")
