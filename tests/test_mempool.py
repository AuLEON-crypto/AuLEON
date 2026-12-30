import pytest

from auleon.errors import ValidationError
from auleon.node.mempool import Mempool, MempoolError
from auleon.wallet.transaction_builder import build_transfer

from .conftest import AULN, T0, kp
from .test_pow_reorg import make_pow_chain, mine_on


def _tx(chain, to, amount, fee=2000, who=2):
    return build_transfer(kp(who), chain.utxo.utxos_for(kp(who).address), kp(to).address, amount, fee,
                          chain.params.chain_id)


def _chain():
    return make_pow_chain(alloc=((kp(2).address, 1000 * AULN),))


def test_accepts_valid_rejects_duplicate_and_conflict():
    c = _chain(); m = Mempool(c)
    t1 = _tx(c, 3, 5 * AULN)
    assert m.add(t1) == 2000 and t1.txid in m
    with pytest.raises(MempoolError, match="already"):
        m.add(t1)
    with pytest.raises(MempoolError, match="conflict"):
        m.add(_tx(c, 4, 7 * AULN, fee=9000))        # spends the same output (no RBF)
    assert len(m) == 1


def test_rejects_invalid_and_low_fee():
    c = _chain(); m = Mempool(c)
    with pytest.raises(ValidationError):
        m.add(_tx(c, 3, 5 * AULN, fee=1))
    assert len(m) == 0


def test_block_inclusion_clears_and_candidates_by_feerate():
    c = _chain(); m = Mempool(c)
    c.add_block(mine_on(c, kp(9).address))
    # two distinct outputs so two independent transactions can be sent
    split = build_transfer(kp(2), c.utxo.utxos_for(kp(2).address), kp(5).address, 100 * AULN, 2000, c.params.chain_id)
    c.add_block(mine_on(c, kp(9).address, [split]))
    a = _tx(c, 3, AULN, fee=2000, who=2)
    b = _tx(c, 3, AULN, fee=50_000, who=5)
    m.add(a); m.add(b)
    assert m.candidates()[0].txid == b.txid
    blk = mine_on(c, kp(9).address, m.candidates())
    r = c.add_block(blk)
    m.on_chain_update(r)
    assert len(m) == 0


def test_reorg_returns_transactions_and_drops_double_spends():
    alloc = ((kp(2).address, 1000 * AULN),)
    a, b = make_pow_chain(alloc=alloc), make_pow_chain(alloc=alloc)
    m = Mempool(a)
    tx = _tx(a, 3, 5 * AULN)
    a.add_block(mine_on(a, kp(4).address, [tx]))
    # branch B spends the SAME output to another destination and is heavier
    rival = _tx(b, 6, 9 * AULN, fee=3000)
    b.add_block(mine_on(b, kp(5).address, [rival], ts=T0 + 50))
    b.add_block(mine_on(b, kp(5).address, ts=T0 + 60))
    a.add_block(b.blocks[1])
    res = a.add_block(b.blocks[2])
    m.on_chain_update(res)
    assert tx.txid not in m                      # became a double spend: discarded
    assert a.balance(kp(6).address) == 9 * AULN


def test_eviction_of_lowest_rate_when_full():
    c = _chain(); m = Mempool(c, max_txs=1)
    low = _tx(c, 3, AULN, fee=2000)
    m.add(low)
    # another output for a second sender
    c.add_block(mine_on(c, kp(9).address))
    split = build_transfer(kp(2), c.utxo.utxos_for(kp(2).address), kp(5).address, 100 * AULN, 2000, c.params.chain_id)
    m2 = Mempool(c, max_txs=1)
    c.add_block(mine_on(c, kp(9).address, [split]))
    lo = _tx(c, 3, AULN, fee=2000, who=2); hi = _tx(c, 3, AULN, fee=90_000, who=5)
    m2.add(lo); m2.add(hi)
    assert hi.txid in m2 and lo.txid not in m2
    with pytest.raises(MempoolError, match="full"):
        m2.add(_tx(c, 4, AULN, fee=2001, who=2))
