import pytest

from auleon.blockchain.chain import Chain
from auleon.blockchain.genesis import GenesisConfig
from auleon.blockchain.params import ChainParams
from auleon.consensus.poa import ProofOfAuthority
from auleon.crypto.keys import KeyPair

AULN = 10**8
T0 = 1_700_000_000
NOW = T0 + 10_000
KDF_N = 2**10  # cheap for tests


def kp(n: int) -> KeyPair:
    return KeyPair(bytes([n]) * 32)


@pytest.fixture
def keys():
    return {"producer": kp(1), "alice": kp(2), "bob": kp(3), "carol": kp(4), "mallory": kp(5)}


def make_params(producer, **over) -> ChainParams:
    base = dict(chain_id="auln-testnet-1", name="AuLEØN", symbol="AULN", decimals=8,
                max_supply=100_000_000 * AULN, block_reward=50 * AULN,
                halving_interval=210_000, min_fee=1000, min_fee_per_byte=0,   # per-byte fee is covered in test_fees_blocks.py; ML-DSA txs are ~8 KB
                authorities=(producer.public_hex,))
    base.update(over)
    return ChainParams(**base)


def make_chain(keys, storage=None, alloc=None, **over) -> Chain:
    alloc = alloc if alloc is not None else ((keys["alice"].address, 5_000_000 * AULN),)
    cfg = GenesisConfig(make_params(keys["producer"], **over), T0, tuple(alloc))
    return Chain(cfg, ProofOfAuthority(), storage=storage, clock=lambda: NOW)


def mine(chain: Chain, keys, txs=(), reward_to=None):
    reward_to = reward_to or keys["producer"].address
    block = chain.create_block(keys["producer"].public_hex, reward_to, list(txs))
    chain.consensus.seal(block, keys["producer"])
    chain.add_block(block)
    return block


@pytest.fixture
def chain(keys):
    return make_chain(keys)
