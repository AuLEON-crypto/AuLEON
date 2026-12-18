"""The web and Android wallets must stay byte-compatible with the Python reference (addresses, HD, recovery key, txid, signatures, fee).

If one of these fails you changed the tx / address / HD format: regenerate the web vectors
(`PYTHONPATH=. python scripts/gen_wallet_vectors.py web-wallet/test/vectors.json`), (the Android tests read that same file)
and run both client test suites.
"""
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fresh(tmp_path):
    spec = importlib.util.spec_from_file_location("gen_wallet_vectors", os.path.join(ROOT, "scripts", "gen_wallet_vectors.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = tmp_path / "v.json"
    mod.main(str(out))
    return json.loads(out.read_text())


def _strip_signatures(v):
    v = json.loads(json.dumps(v))
    for t in v["txs"].values():
        t.pop("signatures")
    return v


def test_web_wallet_vectors_are_current(tmp_path):
    """Everything reproducible must match. ML-DSA signatures are randomized, so they are checked by verification instead."""
    committed = json.load(open(os.path.join(ROOT, "web-wallet", "test", "vectors.json")))
    assert _strip_signatures(committed) == _strip_signatures(_fresh(tmp_path))


def test_committed_vector_signatures_verify_under_the_reference():
    from auleon.crypto.keys import verify_signature
    committed = json.load(open(os.path.join(ROOT, "web-wallet", "test", "vectors.json")))
    for t in committed["txs"].values():
        msg = bytes.fromhex(t["signing_message"])
        assert t["signatures"]
        for s in t["signatures"]:
            assert verify_signature(bytes.fromhex(s["pubkey"]), bytes.fromhex(s["signature"]), msg)
            assert not verify_signature(bytes.fromhex(s["pubkey"]), bytes.fromhex(s["signature"]), msg + b"x")


def test_android_tests_use_the_web_vectors():
    """The Android unit tests load web-wallet/test/vectors.json directly (no second copy that could drift)."""
    base = os.path.join(ROOT, "android-wallet", "app")
    assert 'resources.srcDir("../../web-wallet/test")' in open(os.path.join(base, "build.gradle.kts")).read()
    assert '"/vectors.json"' in open(os.path.join(base, "src", "test", "java", "br", "auleon", "wallet", "Vectors.kt")).read()
