"""Public-testnet tooling: release bundle (genesis + manifest), monitor, faucet."""
import asyncio
import json
import os

import pytest

from auleon.api.server import ApiServer
from auleon.blockchain.genesis import GenesisConfig
from auleon.errors import ValidationError
from auleon.tools import monitor as M
from auleon.tools.faucet import Faucet, FaucetError
from auleon.tools.publish_genesis import create_bundle, main as pg_main, verify_bundle
from auleon.units import to_units
from auleon.wallet.hd import HDWallet

from .conftest import T0, AULN, kp
from .test_network import run, start
from .test_pow_reorg import pow_params


# ------------------------------------------------------------------ release bundle
def test_bundle_create_verify_and_tamper_detection(tmp_path):
    out = str(tmp_path / "rel")
    m = create_bundle(out, "t", seeds=["seed1.example.org:8333", "1.2.3.4"], block_time=30)
    assert m["premine"] == 0 and m["seeds"] == ["seed1.example.org:8333", "1.2.3.4:8333"]
    assert verify_bundle(out, m["genesis_block_hash"], m["chain_id"])["chain_id"] == m["chain_id"]
    with pytest.raises(ValidationError, match="differs"):
        verify_bundle(out, "00" * 32)
    with pytest.raises(ValidationError, match="already exists"):
        create_bundle(out, "t")                                      # never overwrite a published genesis
    g = os.path.join(out, "genesis.json")
    d = json.load(open(g)); d["params"]["block_reward"] += 1
    json.dump(d, open(g, "w"))
    with pytest.raises(ValidationError, match="checksum"):
        verify_bundle(out)
    # a consistent-looking but forged bundle (premine to the attacker) is rejected even with fixed checksums
    out2 = str(tmp_path / "rel2")
    create_bundle(out2, "t")
    d = json.load(open(os.path.join(out2, "genesis.json")))
    d["allocations"] = [{"address": kp(2).address, "amount": 5}]
    json.dump(d, open(os.path.join(out2, "genesis.json"), "w"))
    import hashlib
    sums = "".join("%s  %s\n" % (hashlib.sha256(open(os.path.join(out2, n), "rb").read()).hexdigest(), n)
                   for n in ("genesis.json", "testnet.json", "seeds.txt"))
    open(os.path.join(out2, "SHA256SUMS"), "w").write(sums)
    with pytest.raises(ValidationError):
        verify_bundle(out2)
    assert pg_main(["verify", out2]) == 1


def test_bundle_rejects_bad_seeds(tmp_path):
    with pytest.raises(ValidationError):
        create_bundle(str(tmp_path / "x"), "t", seeds=["not a host"])


# ------------------------------------------------------------------ monitor
def rep(url, height, tip, chain="c1", genesis="g1", peers=3, ok=True):
    r = M.NodeReport(url, ok=ok, genesis=genesis, error="" if ok else "boom")
    if ok:
        r.status = {"chain_id": chain, "height": height, "tip": tip, "peers": peers, "mempool": 0}
    return r


def msgs(alerts):
    return [(s, n) for s, n, _ in alerts]


def test_monitor_flags_each_failure_mode():
    assert M.analyze([rep("a", 10, "x"), rep("b", 10, "x")]) == []
    assert ("critical", "b") in msgs(M.analyze([rep("a", 10, "x"), rep("b", 0, "", ok=False)]))
    assert ("warning", "b") in msgs(M.analyze([rep("a", 20, "x"), rep("b", 10, "y")], max_lag=3))
    assert ("warning", "*") in msgs(M.analyze([rep("a", 10, "x"), rep("b", 10, "y")]))          # same height, two tips
    assert ("critical", "b") in msgs(M.analyze([rep("a", 10, "x"), rep("b", 10, "x", chain="evil")], expect_chain_id="c1"))
    assert ("critical", "b") in msgs(M.analyze([rep("a", 10, "x"), rep("b", 10, "x", genesis="g2")], expect_genesis="g1"))
    assert ("critical", "*") in msgs(M.analyze([rep("a", 10, "x"), rep("b", 10, "x", genesis="g2")]))
    assert ("warning", "a") in msgs(M.analyze([rep("a", 10, "x", peers=0)]))
    assert M.analyze([rep("a", 10, "x")], stalled_for=60, last_best=(10, 0), now=100)[0][0] == "critical"
    assert M.analyze([rep("a", 11, "x")], stalled_for=60, last_best=(10, 0), now=100) == []
    assert M.analyze([rep("a", 0, "", ok=False)])[0][0] == "critical"


def test_monitor_poll_against_a_real_node(capsys):
    async def go():
        a = await start(GenesisConfig(pow_params(), T0, ()))
        api = ApiServer(a, "127.0.0.1", 0)
        await api.start()
        url = f"http://127.0.0.1:{api.port}"
        reps = await asyncio.to_thread(M.poll, [url, "http://127.0.0.1:9"], 2)
        assert reps[0].ok and reps[0].genesis == a.chain.genesis_block.hash and not reps[1].ok
        al = M.analyze(reps, expect_chain_id=a.chain.params.chain_id, min_peers=0)
        assert [x[1] for x in al] == ["http://127.0.0.1:9"]
        code = await asyncio.to_thread(M.main, ["--node", url, "--min-peers", "0", "--json"])
        assert code == 0 and json.loads(capsys.readouterr().out)["nodes"][0]["ok"]
        assert await asyncio.to_thread(M.main, ["--node", "http://127.0.0.1:9"]) == 2
        await api.stop(); await a.stop()
    run(go())


# ------------------------------------------------------------------ faucet
def test_faucet_limits_reservation_and_state(tmp_path):
    hd = HDWallet(bytes([5]) * 32)
    cfg = GenesisConfig(pow_params(pow_retarget_interval=1000, coinbase_maturity=2), T0, ((hd.address(0), 1000 * AULN),))
    state = str(tmp_path / "s.json")

    async def go():
        a = await start(cfg)
        api = ApiServer(a, "127.0.0.1", 0, rate_per_min=1_000_000)   # a drip scans ~25 addresses: give the faucet its own node
        await api.start()
        url = f"http://127.0.0.1:{api.port}"
        now = [1000.0]
        f = Faucet(url, hd, to_units("10"), cooldown=3600, per_ip_per_day=2, state_path=state, clock=lambda: now[0])
        call = lambda *x, **k: asyncio.to_thread(f.drip, *x, **k)
        info = await asyncio.to_thread(f.info)
        assert info["balance"] == 1000 * AULN and info["chain_id"] == cfg.params.chain_id
        r = await call(kp(3).address, "1.1.1.1")
        assert r["amount"] == 10 * AULN and len(r["txid"]) == 64
        for bad in ("nope", "", "auln3abc"):
            with pytest.raises(FaucetError) as e:
                await call(bad, "1.1.1.1")
            assert e.value.code == 400
        with pytest.raises(FaucetError) as e:
            await call(kp(3).address, "2.2.2.2")                       # same address: cooldown
        assert e.value.code == 429
        with pytest.raises(FaucetError) as e:
            await call(kp(4).address, "3.3.3.3")                       # the only coin is reserved until the next block
        assert e.value.code == 503
        await a.mine_one(kp(9).address)
        assert (await call(kp(4).address, "1.1.1.1"))["amount"] == 10 * AULN       # change coin is spendable now
        await a.mine_one(kp(9).address)
        with pytest.raises(FaucetError) as e:
            await call(kp(5).address, "1.1.1.1")                       # third drip for the same IP in a day
        assert e.value.code == 429
        now[0] += 3601                                                 # cooldown over
        f2 = Faucet(url, hd, to_units("10"), cooldown=3600, per_ip_per_day=2, state_path=state, clock=lambda: now[0])
        assert kp(3).address in f2.by_address                          # state survives a restart
        await asyncio.to_thread(f2.drip, kp(3).address, "9.9.9.9")
        await a.mine_one(kp(9).address)
        assert a.chain.balance(kp(3).address) == 20 * AULN
        await api.stop(); await a.stop()
    run(go())
