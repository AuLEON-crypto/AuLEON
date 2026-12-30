# AuLEØN Audit — Test Results

**Audit date:** 25–26 December 2026  
**Target:** `uploads/auleon-chain-auln-offline_459f1388.zip` (AuLEØN 0.3.1, protocol v3), extracted to `work/audit/auleon-chain`  
**Retest date:** 26 December 2026  
**Retest target:** corrected release built from `uploads/auleon-chain-auln-offline-corrigido_5f1e2a67.zip`, extracted to `work/fix/auleon-chain`; published as `auleon-chain-auln-offline-corrigido.zip` (SHA-256 `98b41e317b25e166a5a589cc9a007ac594bdf5c59482db92d475d7887dc135eb`). See §7.  
**Test environment:** Debian 12 (bookworm), Linux 6.1.190+ x86_64, Python 3.11.2, pytest 9.2.0, `cryptography` 50.0.2, Node.js v24.22.3, npm 11.19.1, WeasyPrint 70.0; Java/Android SDK unavailable.  
**Note:** All test commands below were actually executed. No production code was modified. The extracted tree had no `.git`; see `AuLEON_Audit_Methodology.md` for hashes.

---

## 1. Summary of executed suites

| # | Suite / command | Result | Log |
|---|---|---|---|
| 1 | `python3 -m pytest -q` in `work/audit/auleon-chain` | **546 passed, 1 skipped**, 1 warning, 109.21 s | `work/audit/existing_tests.log` |
| 2 | `AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py` | **1 passed**, 1 warning, 103.15 s | `work/audit/smoke_test.log` |
| 3 | `node --test test/*.test.mjs` in `/tmp/ww` (copy of `web-wallet` after `npm ci`) | **53 passed, 0 failed**, 5.7 s | `work/audit/web_tests.log` |
| 4 | `PYTHONPATH=work/audit/auleon-chain python3 -m pytest -q work/audit/test_security_audit.py` | **20 passed, 0 failed**, 1 warning, 33.84 s | `work/audit/security_tests.log` |
| 5 | Android unit tests / Gradle build | **Not run** — `java: command not found`; no Android SDK | — |

The only warning in the Python runs is a pytest cache warning caused by the network-backed workspace filesystem (`Function not implemented` when creating `.pytest_cache`); it does not affect test results.

The skipped test in run 1 is `tests/test_localnet_smoke.py` (skipped unless `AULEON_SMOKE=1`). It was run separately in run 2 and passed (`5/5 steps OK` asserted by the test).

---

## 2. Existing Python suite — commands and output

### 2.1 Full suite

```bash
cd /home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5/work/audit/auleon-chain
python3 -m pip install -q -r requirements.txt pytest
python3 -m pytest -q
```

Relevant output:

```
........................................................................ [ 13%]
........................................................................ [ 26%]
...................................s.................................... [ 39%]
........................................................................ [ 52%]
........................................................................ [ 65%]
........................................................................ [ 78%]
........................................................................ [ 92%]
...........................................                              [100%]
=============================== warnings summary ===============================
...
546 passed, 1 skipped, 1 warning in 109.21s (0:01:49)
```

### 2.2 Localnet smoke test (5 real processes)

```bash
AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py
```

Relevant output:

```
.                                                                        [100%]
...
1 passed, 1 warning in 103.15s (0:01:43)
```

---

## 3. Web-wallet suite — command and output

The extracted `web-wallet/` had no `node_modules`. To avoid modifying the audit tree, the source was copied to `/tmp/ww`, dependencies were installed from the locked `package-lock.json`, and the tests were run there:

```bash
rm -rf /tmp/ww
cp -r /home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5/work/audit/auleon-chain/web-wallet /tmp/ww
cd /tmp/ww
npm ci --no-audit --no-fund
node --test test/*.test.mjs
```

Relevant output:

```
✔ claim/refund builders and consensus plans match the Python rules (41.001447ms)
✔ journal and reconciliation flags match consensus states (15.567545ms)
✔ storage persists offline vaults, receipts, seen memory, journal, policy, checkpoints; wipe clears (0.830084ms)
✔ receipt state machine: pending never becomes confirmed before the claim confirms; reorg returns to pending (0.402136ms)
✔ chain replay rejects a block whose state_root does not match the replayed registry (1.489966ms)
✔ QR codes of addresses and payment links decode back (what the camera scanner reads) (111.868501ms)
✔ keystore round trip, wrong password, tampering (1230.730434ms)
✔ every encryption uses a fresh salt and iv (615.207836ms)
✔ store persists and wipes (1.597829ms)
✔ payment URIs (1.561663ms)
✔ API client retries on 429 and gives a clear error when it never recovers (1.958621ms)
✔ API client: node errors, bad JSON, big integers (2106.42092ms)
ℹ tests 53
ℹ suites 0
ℹ pass 53
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 5708.740154
```

---

## 4. New independent security tests

Source: `work/audit/test_security_audit.py` (outside the production tree; imports the extracted `auleon` package). Command:

```bash
cd /home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5
PYTHONPATH=work/audit/auleon-chain python3 -m pytest -q work/audit/test_security_audit.py
```

Result:

```
....................                                                     [100%]
...
20 passed, 1 warning in 33.84s
```

### 4.1 Test-by-test results

| # | Test | What it exercises | Result | Related finding / control |
|---|---|---|---|---|
| 1 | `test_malformed_transactions_and_invalid_inputs_are_rejected` | Extra fields, wrong chain/kind, zero/negative/bool outputs, bad address, unknown input, duplicate input, bad signature, malformed top-level objects, empty tx | Pass | Control: strict parsing/validation rejects |
| 2 | `test_online_double_spend_and_replay_are_rejected_by_mempool_and_chain` | Same outpoint in mempool, after confirmation, replay of confirmed tx | Pass | Control: online double-spend/replay rejected |
| 3 | `test_block_validation_rejects_mutations` | Bad Merkle root, wrong producer/signature, future timestamp, non-increasing timestamp, duplicate txids | Pass | Control: block validation |
| 4 | `test_pow_difficulty_responds_to_miner_chosen_timestamps` | Fast vs slow timestamp windows; 4× target easing; future timestamp accepted | Pass | Confirms AULN-003 (timestamp manipulation) |
| 5 | `test_pow_reorg_prefers_most_work_and_undoes_state` | Side branch vs heavier branch; reorg/disconnect | Pass | Control: heaviest-work reorg |
| 6 | `test_vault_claim_compensation_rules_and_refund_burn` | Normal voucher, duplicate voucher, conflicting vouchers, R1/R2 exhaustion, deadline boundary, refund/fraud | Pass | Control: vault accounting/R1–R3/deadline; also illustrates R2 slot-cap ceiling |
| 7 | `test_voucher_from_another_network_is_rejected` | Voucher issued for another `chain_id` | Pass | Control: cross-network replay rejected |
| 8 | `test_voucher_claim_accepts_negative_output_when_min_voucher_below_min_fee` | `min_voucher=1`, `min_fee=1000`, 1-unit voucher → output `-999` accepted by `check_transaction` | Pass | Confirms AULN-007 |
| 9 | `test_note_claim_conflict_compensation_and_replay` | Note chain settlement, conflicting branch compensation, fraud flag, settled-leaf replay | Pass | Control: note conflict/replay; R1–R4 |
| 10 | `test_offline_verifier_accepts_payment_and_detects_local_double_spend` | Offline verification, `accept()`, `SeenNotes` local double-spend detection | Pass | Control: offline verifier / local seen-note memory |
| 11 | `test_forged_pow_checkpoint_is_accepted_at_default_pow_limit` | Fabricated vault state + 7 linked headers, `nonce=0`, default `pow_limit="f"*64`; accepted; rejected with `pow_max_target=1` | Pass | Confirms AULN-001 |
| 12 | `test_public_peer_can_make_node_dial_private_hostname` | `may_learn(("localhost",8080), "8.8.8.8") == True`; `AddrBook.add` accepts; `_pick_candidates` includes it; literal `127.0.0.1` rejected | Pass | Confirms AULN-002 |
| 13 | `test_create_block_reward_disagrees_with_validation_at_supply_cap` | Genesis allocation = `max_supply`; block with fee-paying tx; coinbase claims `2*fee`; validation rejects | Pass | Confirms AULN-004 |
| 14 | `test_orphan_pool_accepts_oversized_block` | Unknown-parent block with txs exceeding `max_block_bytes=4000`; stored in `_orphans` | Pass | Confirms AULN-006 |
| 15 | `test_peer_known_set_grows_without_cap_on_inv` | 60 × 1,000 hashes via `_on_inv`; 60,000 entries with no cap | Pass | Confirms AULN-005 |
| 16 | `test_coinbase_can_exceed_max_tx_outputs` | Coinbase with 300 outputs accepted (> `max_tx_outputs=256`) | Pass | Confirms AULN-011 |
| 17 | `test_txcodec_roundtrip_and_hostile_inputs` | Round-trip; empty/truncated/trailing/wrong magic/version; overlong varint; deep payload nesting | Pass | Control: canonical binary codec rejects hostile input |
| 18 | `test_api_input_validation_and_cors_headers` | `GET /api/status` CORS `*`; invalid address/block/txid; malformed JSON; invalid JSON object; bad binary; `Content-Length > MAX_BODY` → 413 | Pass | Confirms AULN-009 (CORS); controls: API validation/body limit |
| 19 | `test_note_compensation_r9_limit` | One settled leaf + 16 conflicting branches compensated; 17th rejected by R9 | Pass | Control: R9 compensation limit |
| 20 | `test_note_chain_from_another_network_and_duplicate_slot_keys_rejected` | Note hop with wrong chain hash; vault_open with duplicate slot key commitments | Pass | Control: cross-network note replay and slot-key collision rejected |

### 4.2 Notes on tests that assert defects

Tests 4, 8, 11, 12, 13, 14, 15, 16 and 18 assert current behaviour that constitutes a finding (AULN-001/002/003/004/005/006/007/009/011). They pass because the defect is reproducible in the original code; they are intended as regression tests for proposed fixes. Tests 1–3, 5–7, 9–10, 17, 19–20 are control tests confirming that the corresponding security property holds.

### 4.3 Test-authoring errors encountered

During development of the new tests, four initial test runs failed because of mistakes in the test assumptions, not because of new product defects:

- A malformed-field test expected `Transaction.from_dict` to succeed and fail later; it correctly raises at parse time. The test was adjusted to accept either parse or validation rejection.
- A difficulty test stopped one block before the retarget height and compared the wrong target; the loop was extended to the retarget height.
- A reorg helper asked the chain for a side block's target before indexing it; the helper was changed to use the network limit (no retarget in that test).
- A vault test assumed a third conflicting voucher would be refused; R2 uses `slot.cap` (not `cap - paid`) as the ceiling, so a third 5-AULN voucher is still compensated and a fourth is refused by R1. The test was adjusted to assert the actual R1/R2 behaviour.

All final runs reported above are from the corrected tests. No production code was changed at any point.

---

## 5. Tests not executed / limitations

| Item | Status | Reason |
|---|---|---|
| Android unit tests (`./gradlew test`) | **Not run** | No Java/Android SDK (`java: command not found`); `android-wallet` not compiled |
| Android debug/release build, lint, R8 | **Not run** | Same |
| Real device / emulator UI, biometrics, StrongBox, NFC/BLE/QR camera | **Not run** | No device/emulator; Android runtime unavailable |
| Web browser/PWA runtime, service worker, camera QR scanning | **Not run** | Tests ran under Node in a temporary copy; no real browser camera/PWA install test |
| Live public-network attack/eclipse/partition tests | **Not run** | Audit was local/offline; no public node attacked |
| Hardware side-channel/fault injection | **Not run** | No hardware/lab |
| Formal verification of consensus/offline arithmetic | **Not run** | Out of scope for this AI-assisted code audit |
| `files/auleon-chain-auln-offline-corrigido.zip` tests | **Not run as audit target** | Not the original target; post-hoc diff only (Android UI/QR files) |
| LaTeX build | **Not run** | Not needed; PDF generated with WeasyPrint |

---

## 6. Full log excerpts (tails)

`work/audit/existing_tests.log`:

```
546 passed, 1 skipped, 1 warning in 109.21s (0:01:49)
```

`work/audit/smoke_test.log`:

```
1 passed, 1 warning in 103.15s (0:01:43)
```

`work/audit/security_tests.log`:

```
20 passed, 1 warning in 33.84s
```

`work/audit/web_tests.log`:

```
ℹ tests 53
ℹ pass 53
ℹ fail 0
ℹ duration_ms 5708.740154
```

The complete pytest output (including progress dots and the FUSE cache warning) is preserved in the four log files under `work/audit/`.


---

## 7. Retest after fixes (corrected release)

All commands below were executed on the corrected tree (`work/fix/auleon-chain`) or on a fresh extraction of the published zip. No production file of the original audited archive was modified.

### 7.1 Full Python suite (corrected tree)

```bash
cd /home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5/work/fix/auleon-chain
python3 -m pytest -q -p no:cacheprovider
```

Result:

```
558 passed, 1 skipped in 109.15s (0:01:49)
```

The 12 new regression tests are in `tests/test_audit_regressions.py` (one or more per fixed finding AULN-001..011, plus AULN-010 static CSP check). The skipped test is the opt-in localnet smoke test.

### 7.2 Localnet smoke test (corrected tree)

```bash
AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py -p no:cacheprovider
```

Result:

```
1 passed in 93.71s (0:01:33)
```

### 7.3 Web-wallet suite and rebuild

The web source was copied to `/tmp/ww2` (to avoid modifying the audit tree with `node_modules`), dependencies installed with `npm ci`, tests run and `dist/` rebuilt:

```bash
rm -rf /tmp/ww2 && cp -r work/fix/auleon-chain/web-wallet /tmp/ww2
cd /tmp/ww2 && npm ci --no-audit --no-fund
node --test test/*.test.mjs
npm run build
```

Results:

```
ℹ tests 53
ℹ pass 53
ℹ fail 0
ℹ skipped 0
ℹ duration_ms 5751.43484
built dist/ (build 6e2e30f84d21, app.js 318 KB)
```

`dist/index.html` contains `frame-ancestors 'none'`; `dist/app.js` contains the new PoW anchor/target checks. `dist/` was copied back into the corrected tree. PoW vectors (`web-wallet/test/offline_vectors.json`) were regenerated with `PYTHONPATH=. python3 web-wallet/test/gen_offline_vectors.py web-wallet/test/offline_vectors.json` (adds the `anchor` field and verifies with target + anchor).

### 7.4 Updated independent audit tests

`work/audit/test_security_audit.py` was copied to `work/fix/test_security_audit.py` and updated where a fix changed the expected behaviour (AULN-001, 002, 004, 005, 006, 007, 009, 011 now assert rejection/bounded behaviour; controls unchanged).

```bash
cd /home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5/work/fix
PYTHONPATH=auleon-chain python3 -m pytest -q test_security_audit.py -p no:cacheprovider
```

Result:

```
20 passed in 31.42s
```

### 7.5 Fresh-extraction verification of the published zip

```bash
rm -rf /tmp/verify && mkdir -p /tmp/verify && cd /tmp/verify
unzip -q /tmp/creao-artifacts/auleon-chain-auln-offline-corrigido.zip
cd auleon-chain
python3 -m pytest -q -p no:cacheprovider
```

Result:

```
558 passed, 1 skipped in 26.81s
```

### 7.6 Retest matrix per finding

| Finding | Status | Regression test / evidence |
|---|---|---|
| AULN-001 | Fixed and retested | `tests/test_audit_regressions.py::test_auln001_pow_checkpoint_requires_target_or_anchor`, `::test_auln001_checkpoint_store_anchor_and_verifier_use_it`; updated `tests/test_pow_vaults.py`, `tests/test_vault_proof_api.py`; updated audit test `test_forged_pow_checkpoint_is_accepted_at_default_pow_limit` (now expects rejection); web tests 53/53 with updated PoW vectors |
| AULN-002 | Fixed and retested | `test_auln002_hostnames_are_not_learned_from_peers`; updated audit test `test_public_peer_cannot_make_node_dial_private_hostname` |
| AULN-003 | Fixed and retested | `test_auln003_median_time_past_rejects_old_timestamp`; full suite passes |
| AULN-004 | Fixed and retested | `test_auln004_supply_cap_reward_matches_validation`; updated audit test `test_create_block_reward_matches_validation_at_supply_cap` |
| AULN-005 | Fixed and retested | `test_auln005_peer_known_bounded_and_hex_only`; updated audit test `test_peer_known_set_is_bounded_and_hex_only` |
| AULN-006 | Fixed and retested | `test_auln006_oversized_orphan_is_rejected`; updated audit test `test_orphan_pool_rejects_oversized_block` |
| AULN-007 | Fixed and retested | `test_auln007_voucher_claim_requires_positive_output`; updated audit test `test_voucher_claim_rejects_negative_output_when_min_voucher_below_min_fee` |
| AULN-008 | Fixed and retested | `test_auln008_cli_recover_from_environment` (env var and legacy argv with warning) |
| AULN-009 | Fixed and retested | `test_auln009_cors_is_local_only_by_default`; updated audit API test |
| AULN-010 | Fixed and retested | `test_auln010_csp_has_frame_ancestors`; rebuilt `dist/index.html` checked |
| AULN-011 | Fixed and retested | `test_auln011_coinbase_respects_tx_output_limit`; updated audit test `test_coinbase_cannot_exceed_max_tx_outputs` |
| AULN-012 | Not fixed — documented limitation | No Android SDK/device; Keystore remains non-exportable but not per-use user-auth-bound; documented in `docs/security-assumptions.md` and `CHANGELOG.md` |
| AULN-013 | Documented (no code change) | Limitations restated in `docs/security-assumptions.md` |

### 7.7 Not executed during retest

- Android Gradle build/unit tests and device/emulator runtime: **not run** (`java: command not found`; no Android SDK). Kotlin changes (`Proofs.kt`, `Verifier.kt`, `OfflineEngine.kt`, `OfflineStore.kt`, `NodeApi.kt`, `Engine.kt`, `OfflineTest.kt`) were reviewed statically only.
- Real browser/PWA camera/QR and service-worker runtime: **not run** (Node-based tests only).
- Live public-network tests and hardware side-channel tests: **not run**.


---

## 8. Final verification run (26 December 2026)

All commands were executed on the final corrected tree (`work/fix/auleon-chain`) unless stated. Results are exact; no failures were
omitted. The final ZIP was built afterwards and re-tested from a fresh extraction (see §8.7).

### 8.1 Python full suite (final tree)

```bash
cd /home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5/work/fix/auleon-chain
python3 -m pytest -q -p no:cacheprovider
```

```
565 passed, 1 skipped in 116.62s (0:01:56)
```

(The skipped test is the opt-in `tests/test_localnet_smoke.py`; run separately in §8.2.)

### 8.2 Localnet smoke test

```bash
AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py -p no:cacheprovider
```

```
1 passed in 98.99s (0:01:38)
```

### 8.3 Regression + adversarial tests (targeted)

```bash
python3 -m pytest -q tests/test_audit_regressions.py tests/test_audit_adversarial_auln003.py -p no:cacheprovider
```

```
19 passed in 23.86s
```

- `tests/test_audit_regressions.py`: 12 tests (AULN-001..011 + AULN-010 CSP).
- `tests/test_audit_adversarial_auln003.py`: 7 adversarial timestamp/difficulty tests (see §8.8).

### 8.4 Independent audit tests (updated)

```bash
cd /home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5/work/fix
PYTHONPATH=auleon-chain python3 -m pytest -q test_security_audit.py -p no:cacheprovider
```

```
20 passed in 33.28s
```

### 8.5 Web wallet

```bash
rm -rf /tmp/ww3 && cp -r work/fix/auleon-chain/web-wallet /tmp/ww3
cd /tmp/ww3 && npm ci --no-audit --no-fund && npm test && npm run build
```

```
ℹ tests 53
ℹ pass 53
ℹ fail 0
ℹ skipped 0
ℹ duration_ms 5787.367639
built dist/ (build 6e2e30f84d21, app.js 318 KB)
```

`dist/` in the final tree was confirmed identical to the rebuilt output (`diff -rq` empty).

### 8.6 Pre-launch check

```bash
python3 scripts/prelaunch_check.py
```

```
OK: nothing blocks publication from this check.
exit=0
```

(The earlier version of this script only checked SECURITY placeholders, `[project.urls]`, authors and version; it was expanded in
this pass and does not report publication as clear while `.invalid` domains, placeholders, missing docs/metadata, stale statements
or missing rebuilt web assets exist.)

### 8.7 Final ZIP: fresh-extraction verification

See `AuLEON_Final_Audit_Report.md` §2 for the final SHA-256. After building the ZIP it was extracted to `/tmp/final_verify` and
the Python suite repeated there (result recorded in the final report and in the delivery summary).

### 8.8 AULN-003 adversarial test results (expected vs observed)

File: `tests/test_audit_adversarial_auln003.py` (7 tests, all passed). Parameters: `pow_retarget_interval=4`,
`target_block_time=10`, `pow_limit="0000"+"f"*60`, `max_future_drift=7200`.

| Test | Scenario | Expected | Observed |
|---|---|---|---|
| `test_old_and_manipulated_timestamps_are_rejected` | timestamp at/below MTP or <= parent | rejected | rejected (`ValidationError`); next valid timestamp accepted |
| `test_future_timestamps_beyond_drift_and_repeated_future_are_rejected` | timestamp at `now+drift`, repeated, `now+drift+1` | first accepted, repeated rejected, over-drift rejected | exactly as expected; chain tip stays at bound |
| `test_fast_timestamps_only_tighten_or_keep_target_never_ease` | 1 s blocks | target tightens by clamped ratio (7/30 of previous), never eases | `new_target == prev_target * 7 // 30`; further fast block keeps or tightens |
| `test_future_timestamps_cannot_ease_beyond_the_4x_clamp_or_pow_limit` | slow/future window after hard target | ease capped at 4x and at `pow_limit` | `eased == min(pow_limit, 4*hard)` (observed 4x clamp) |
| `test_attempt_to_warp_time_backwards_is_rejected` | lower next timestamp by 10,000 s or below MTP | rejected | rejected by monotonic/MTP check |
| `test_target_bounds_hold_under_adversarial_timestamp_patterns` | mixed 1..7200 s steps over retargets | target always in [1, pow_limit], each block meets its required target | invariant held for every block |
| `test_pow_checkpoint_headers_must_be_strictly_increasing` | valid PoW headers with two equal timestamps (last re-mined) | rejected by checkpoint rule | rejected ("do not form a chain") |

**Residual (documented):** a miner who controls timestamps within `max_future_drift` can still bias one retarget window toward
the 4x-easier clamp (and up to `pow_limit`); this is the protocol's bounded adjustment, not unbounded time-warp. MTP + strict
monotonicity prevent moving timestamps backwards or repeating them; fast timestamps only make mining harder. Tightening
`max_future_drift` or using MTP endpoints in the retarget remains a future consensus-policy decision.

### 8.9 Not executed in the final run

- Android Gradle build, APK/R8 build and Android unit tests: **not run** (`java`/`javac` absent, `ANDROID_HOME`/`ANDROID_SDK_ROOT` unset).
- Android device/emulator runtime (Keystore/StrongBox, biometrics, camera QR, NFC, BLE): **not run**.
- Real browser/PWA camera and service-worker runtime: **not run** (Node tests only).
- Live public-network, eclipse/partition at scale, hardware side-channel tests: **not run**.
