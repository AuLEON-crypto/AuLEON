"""Phase 0: fee per byte, bytes-per-block limit, index of seen addresses."""
import pytest

from auleon.blockchain.block import Block
from auleon.blockchain.validation import required_fee
from auleon.errors import ValidationError
from auleon.wallet.transaction_builder import build_transfer

from .conftest import AULN, T0, make_chain, mine


def many_utxo_chain(keys, n=40, **over):
    over = {"min_fee_per_byte": 1, **over}   # the shared conftest chain disables the per-byte fee; these tests exercise it
    return make_chain(keys, alloc=tuple((keys["alice"].address, 100 * AULN) for _ in range(n)), **over)


def big_tx(chain, keys, fee, n_inputs=36):
    # value high enough to force the use of ~n_inputs inputs
    return build_transfer(keys["alice"], chain.utxo.utxos_for(keys["alice"].address),
                          keys["bob"].address, (n_inputs - 1) * 100 * AULN + 50 * AULN, fee,
                          chain.params.chain_id)


def test_small_tx_still_pays_flat_minimum(keys):
    # an ML-DSA-44 transaction is ~7.7 KB, so the flat minimum only binds when it is set above the per-byte price
    chain = make_chain(keys, min_fee=20_000, min_fee_per_byte=1)
    tx = build_transfer(keys["alice"], chain.utxo.utxos_for(keys["alice"].address),
                        keys["bob"].address, AULN, 20_000, chain.params.chain_id)
    assert tx.size() < 20_000
    assert required_fee(tx, chain.params) == chain.params.min_fee
    assert chain.check_transaction(tx) == 20_000


def test_big_tx_must_pay_per_byte(keys):
    chain = many_utxo_chain(keys)
    tx = big_tx(chain, keys, fee=1000)
    need = required_fee(tx, chain.params)
    assert need > 10_000 and tx.size() > 10_000
    with pytest.raises(ValidationError, match="fee"):
        chain.check_transaction(tx)


def test_big_tx_accepted_with_enough_fee(keys):
    chain = many_utxo_chain(keys)
    need = required_fee(big_tx(chain, keys, fee=1000), chain.params)
    tx = big_tx(chain, keys, fee=need + 5000)  # a higher fee does not change the size meaningfully
    assert chain.check_transaction(tx) >= required_fee(tx, chain.params)


def test_fee_per_byte_can_be_disabled_by_params(keys):
    chain = many_utxo_chain(keys, min_fee_per_byte=0)
    assert chain.check_transaction(big_tx(chain, keys, fee=1000)) == 1000


def test_block_over_byte_limit_rejected(keys):
    chain = many_utxo_chain(keys, max_block_bytes=40_000, min_fee_per_byte=0)
    txs = []
    # each tx spends a distinct input (~7.7 KB): 20 of them exceed 40,000 B
    for u in chain.utxo.utxos_for(keys["alice"].address)[:20]:
        txs.append(build_transfer(keys["alice"], [u], keys["bob"].address, AULN, 1000, chain.params.chain_id))
    blk = chain.create_block(keys["producer"].public_hex, keys["producer"].address, [])
    forged = Block.build(1, blk.prev_hash, blk.timestamp, blk.producer, [blk.transactions[0], *txs])
    chain.consensus.seal(forged, keys["producer"])
    with pytest.raises(ValidationError, match="maximum size"):
        chain.add_block(forged)
    assert chain.height == 0


def test_template_respects_byte_budget(keys):
    chain = many_utxo_chain(keys, max_block_bytes=40_000, min_fee_per_byte=0)
    txs = [build_transfer(keys["alice"], [u], keys["bob"].address, AULN, 1000, chain.params.chain_id)
           for u in chain.utxo.utxos_for(keys["alice"].address)[:20]]
    blk = mine(chain, keys, txs)  # cannot overflow: the generator cuts it off
    assert 1 < len(blk.transactions) < 21
    assert sum(t.size() for t in blk.transactions) <= 40_000


def test_params_reject_tiny_block_limit(keys):
    with pytest.raises(ValidationError):
        make_chain(keys, max_block_bytes=100)


def test_address_seen_index(chain, keys):
    assert chain.address_seen(keys["alice"].address)       # genesis allocation
    assert not chain.address_seen(keys["bob"].address)
    tx = build_transfer(keys["alice"], chain.utxo.utxos_for(keys["alice"].address),
                        keys["bob"].address, AULN, 1000, chain.params.chain_id)
    mine(chain, keys, [tx])
    assert chain.address_seen(keys["bob"].address)
    assert chain.address_seen(keys["producer"].address)    # reward
