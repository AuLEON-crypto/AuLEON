"""End-to-end local demo (1 process): genesis -> transfer -> blocks."""
import os
import tempfile

from auleon.blockchain.chain import Chain
from auleon.blockchain.genesis import GenesisConfig
from auleon.blockchain.params import ChainParams
from auleon.consensus.poa import ProofOfAuthority
from auleon.crypto.keys import KeyPair
from auleon.node.storage import BlockStorage
from auleon.units import format_units, to_units
from auleon.wallet.transaction_builder import build_transfer

producer, alice, bob = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
params = ChainParams("auleon-demo", "AuLEØN", "AULN", 8, to_units("100000000"), to_units("50"),
                     210_000, 1000, (producer.public_hex,))
cfg = GenesisConfig(params, 1_700_000_000, ((alice.address, to_units("5000000")),))
db = os.path.join(tempfile.mkdtemp(), "chain.db")
chain = Chain(cfg, ProofOfAuthority(), BlockStorage(db))


def show(title):
    print(f"\n== {title} (height {chain.height}) ==")
    for name, k in (("alice", alice), ("bob", bob), ("producer", producer)):
        print(f"  {name:9s} {k.address}  {format_units(chain.balance(k.address))} AULN")
    print(f"  total supply: {format_units(chain.total_supply())} AULN (max {format_units(params.max_supply)})")


def mine(txs=()):
    b = chain.create_block(producer.public_hex, producer.address, list(txs))
    chain.consensus.seal(b, producer)
    chain.add_block(b)
    return b


show("genesis")
tx = build_transfer(alice, chain.utxo.utxos_for(alice.address), bob.address,
                    to_units("1250.5"), 10_000, params.chain_id)   # ML-DSA tx ~8 KB: the per-byte minimum is ~8,100 units
print(f"\ntransaction {tx.txid}\n  inputs={len(tx.inputs)} outputs={len(tx.outputs)} "
      f"fee={format_units(chain.check_transaction(tx))} AULN (validated against the UTXO set)")
blk = mine([tx])
show("after block 1")
print(f"\nblock 1 hash={blk.hash[:16]}... tx confirmations: {chain.confirmations(tx.txid)}")
mine(); mine()
print(f"after 2 more blocks, confirmations: {chain.confirmations(tx.txid)}")
