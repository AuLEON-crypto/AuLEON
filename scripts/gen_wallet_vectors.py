"""Generates cross-language test vectors from the Python reference code (hd.py, transaction_builder.py).

    PYTHONPATH=. python scripts/gen_wallet_vectors.py web-wallet/test/vectors.json

The web wallet (and the Android wallet) must reproduce these values byte for byte.
"""
import json
import sys

from auleon.blockchain.params import ChainParams
from auleon.blockchain.transaction import TxOutput
from auleon.crypto.address import is_valid_address
from auleon.crypto.hashing import canonical_json
from auleon.wallet.hd import HDWallet
from auleon.wallet.transaction_builder import build_payment

MASTER = bytes([7]) * 32
DEST = HDWallet(bytes([9]) * 32).address(0)
CHAIN = "auln-testnet-1"


def params(per_byte):
    return ChainParams(chain_id=CHAIN, name="t", symbol="AULN", decimals=8, max_supply=10**16, block_reward=5 * 10**8,
                       halving_interval=0, min_fee=1000, authorities=(), min_fee_per_byte=per_byte)


def main(out):
    hd = HDWallet(MASTER)
    keys = [{"pub": hd.keypair(i).public_hex, "addr": hd.address(i)} for i in range(8)]
    assert is_valid_address(DEST)
    utxo_defs = [("11" * 32, 0, 500_000_000, 0), ("22" * 32, 1, 300_000_000, 1), ("33" * 32, 0, 100_000_000, 0)]
    utxos = [((t, i), TxOutput(v, hd.address(a))) for t, i, v, a in utxo_defs]
    signers = {hd.address(i): hd.keypair(i) for i in range(5)}
    txs = {}
    for name, per_byte in (("default", 1), ("per_byte3", 3)):
        p = params(per_byte)
        tx = build_payment(signers, utxos, DEST, 600_000_000, hd.address(2), CHAIN, None, p)
        fee = sum(o.value for _, o in utxos if any(i.txid == _[0] and i.index == _[1] for i in tx.inputs)) \
            - sum(o.value for o in tx.outputs)
        # ML-DSA signing is randomized (hedged), so signatures are NOT reproducible byte for byte: the vector stores the
        # unsigned JSON (reproducible) and, separately, signatures that a client must VERIFY, not regenerate.
        unsigned = {**tx.to_dict(), "inputs": [{**i, "signature": ""} for i in tx.to_dict()["inputs"]]}
        txs[name] = {"per_byte": per_byte, "json_unsigned": canonical_json(unsigned).decode(), "txid": tx.txid, "fee": fee,
                     "size": tx.size(), "signing_message": tx.signing_message().hex(),
                     "signatures": [{"pubkey": i.pubkey, "signature": i.signature} for i in tx.inputs]}
    esc = {"b": [1, None, True], "a": "x\"\\\n\t\u00e9\u007f\U0001F600\u0001"}
    addr = keys[0]["addr"]
    legacy = "auln2" + addr[5:45]          # previous protocol versions are never valid
    bad_addrs = [addr.upper(), addr + "a", addr[:-1], "x" + addr[1:], "", "auln3", legacy, "auln1" + addr[5:]]
    for pos in range(5, len(addr)):
        bad_addrs.append(addr[:pos] + ("b" if addr[pos] == "a" else "a") + addr[pos + 1:])
    data = {
        "master": MASTER.hex(), "recovery": hd.recovery_key(), "dest": DEST, "chain_id": CHAIN, "keys": keys,
        "utxos": [{"txid": t, "index": i, "value": v, "addr_index": a} for t, i, v, a in utxo_defs],
        "send_amount": 600_000_000, "change_index": 2, "txs": txs,
        "escape": {"input": esc, "expected": canonical_json(esc).decode()},
        "bad_addresses": bad_addrs,
    }
    with open(out, "w") as f:
        json.dump(data, f, indent=1)
    print(f"vectors written to {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "vectors.json")
