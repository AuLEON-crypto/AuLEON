"""GET /api/vault/<id>/proof/<slot> serves verifiable offline vault proofs (PoA and PoW)."""
import asyncio
import json
from types import SimpleNamespace

from auleon.api.server import ApiServer
from auleon.consensus.poa import ProofOfAuthority
from auleon.consensus.pow import ProofOfWork
from auleon.offline import proofs as P

from .conftest import AULN, make_chain, mine
from .test_pow_vaults import advance, open_vault as pow_open_vault, pchain
from .test_vaults import devs, open_vault as poa_open_vault, vchain

POA = ProofOfAuthority()


async def route(chain, path):
    api = ApiServer(SimpleNamespace(chain=chain))
    return await api._route("GET", path, b"")


def get(chain, path):
    return asyncio.run(route(chain, path))


# ------------------------------------------------------------------ PoA
def test_api_serves_poa_proof_verifiable_and_matches_builder(keys):
    chain = vchain(keys)
    dev = devs()["mldsa44"]
    vid = poa_open_vault(chain, keys, dev, caps=(10 * AULN, 12 * AULN), ttl=7)
    code, proof = get(chain, f"/api/vault/{vid}/proof/1")
    assert code == 200
    expected = json.loads(json.dumps(P.build_vault_proof(chain, vid, 1)))
    assert proof == expected
    vs = P.verify_vault_proof(proof, chain.params, POA)
    assert (vs.vault_id, vs.slot, vs.cap, vs.state) == (vid, 1, 12 * AULN, "OPEN")
    assert vs.refund_address == keys["alice"].address and vs.checkpoint_height == chain.height


def test_api_vaults_accepts_path_and_query_parameter(keys):
    chain = vchain(keys)
    dev = devs()["mldsa44"]
    vid = poa_open_vault(chain, keys, dev)
    for path in (f"/api/vaults/{keys['alice'].address}",
                 f"/api/vaults?refund_address={keys['alice'].address}"):
        code, body = get(chain, path)
        assert code == 200 and body["address"] == keys["alice"].address
        assert [v["vault_id"] for v in body["vaults"]] == [vid]
    code, body = get(chain, "/api/vaults")
    assert code == 400 and "refund_address" in body["error"]
    code, _ = get(chain, "/api/vaults?refund_address=garbage")
    assert code == 400


# ------------------------------------------------------------------ PoW
def test_api_serves_pow_proof_default_and_custom_confirmations():
    chain = pchain()
    vid = pow_open_vault(chain)
    advance(chain, 6)
    # default confirmations = POW_MIN_CONFIRMATIONS (6)
    code, proof = get(chain, f"/api/vault/{vid}/proof/1")
    assert code == 200
    expected = json.loads(json.dumps(P.build_vault_proof(chain, vid, 1)))
    assert proof == expected
    vs = P.verify_vault_proof(proof, chain.params, ProofOfWork(), pow_max_target=chain.next_target(),
                              anchor=(chain.height, chain.tip.hash))
    assert (vs.vault_id, vs.slot, vs.cap, vs.state) == (vid, 1, 10 * AULN, "OPEN")
    assert vs.confirmations == P.POW_MIN_CONFIRMATIONS
    assert vs.tip_height == chain.height and vs.checkpoint_height == chain.height - P.POW_MIN_CONFIRMATIONS

    # explicit confirmations
    code, proof3 = get(chain, f"/api/vault/{vid}/proof/1?confirmations=3")
    assert code == 200
    assert proof3 == json.loads(json.dumps(P.build_vault_proof(chain, vid, 1, 3)))
    vs3 = P.verify_vault_proof(proof3, chain.params, ProofOfWork(), pow_confirmations=3,
                               pow_max_target=chain.next_target(), anchor=(chain.height, chain.tip.hash))
    assert vs3.vault_id == vid and vs3.confirmations == 3


# ------------------------------------------------------------------ errors / validation
def test_api_proof_errors_and_validation(keys):
    chain = vchain(keys)
    dev = devs()["mldsa44"]
    vid = poa_open_vault(chain, keys, dev)

    code, body = get(chain, f"/api/vault/{'0' * 64}/proof/0")
    assert code == 404 and "nonexistent vault" in body["error"]
    code, body = get(chain, f"/api/vault/{vid}/proof/99")
    assert code == 404 and "nonexistent slot" in body["error"]
    for path in ("/api/vault/xyz/proof/0", f"/api/vault/{vid.upper()}/proof/0",
                 f"/api/vault/{vid}/proof/x", f"/api/vault/{vid}/proof/-1",
                 f"/api/vault/{vid}/proof/01", f"/api/vault/{vid}/proof/0?confirmations=0",
                 f"/api/vault/{vid}/proof/0?confirmations={P.POW_MAX_HEADERS}",
                 f"/api/vault/{vid}/proof/0?confirmations=abc"):
        code, _ = get(chain, path)
        assert code == 400, path


def test_api_pow_shallow_vault_and_short_chain_return_400():
    chain = pchain()
    vid = pow_open_vault(chain)
    advance(chain, 2)                                       # height 3: too short for k=6, not deep enough for k=3
    code, body = get(chain, f"/api/vault/{vid}/proof/0")
    assert code == 400 and "too short" in body["error"]
    code, body = get(chain, f"/api/vault/{vid}/proof/0?confirmations=3")
    assert code == 400 and "not yet confirmed deep enough" in body["error"]
