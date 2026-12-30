# AuLEØN — Final Audit and Release Verification Report

**Report date:** 26 December 2026  
**Audit type:** AI-assisted security testing and release verification (CREAO worker) — **not** a formal independent security certification  
**Project version:** AuLEØN 0.3.1 (protocol v3), testnet software  
**Corrected base archive:** `uploads/auleon-chain-auln-offline-corrigido_5f1e2a67.zip` (SHA-256 `05df4fdebd7f41a66881f91296e0a762aa40faf274db3ea139f9517ba22f28f2`)  
**Verified tree:** `work/fix/auleon-chain` (built from that base archive plus the audit fixes)  
**Final ZIP SHA-256:** `recorded in the delivered companion copy of this report (a file inside the ZIP cannot contain the ZIP's own SHA-256)`

> A file inside a ZIP archive cannot contain the SHA-256 of that same archive (cryptographic self-reference). The delivered copy of this report records the final hash above; the copy archived inside the ZIP states that the authoritative hash is the delivered one. See §10.

---

## 1. Scope and exact source version

This final pass verified the corrections made after the original security audit of AuLEØN (`uploads/auleon-chain-auln-offline_459f1388.zip`, SHA-256 `7bff387cde526fbec880b1040ef14cd7b245f97bdcef19111b9156b4f905c8fe`) and checked whether the corrected tree is consistent, reproducible and ready for **public testnet testing** (not mainnet / real-value use).

In scope:

- Re-validation of all 13 original findings (AULN-001..AULN-013) against the corrected source code, not merely against test results.
- Additional adversarial testing of AULN-003 (timestamp manipulation and difficulty adjustment).
- Documentation consistency review and placeholder/URL cleanup in public metadata.
- Improvement of `scripts/prelaunch_check.py` and execution of the check.
- Complete Python test suite, regression/adversarial tests, independent audit tests, web-wallet tests/build, local-testnet smoke test.
- Clean final ZIP creation, fresh extraction, repeated tests and SHA-256 verification.
- Android build/test feasibility check.

Out of scope / not performed: new protocol features; mainnet readiness; formal cryptographic proofs; independent human external audit; Android APK build/device testing (no Java/Android SDK in the environment); real hardware/NFC/BLE/camera testing; live public-network attacks.

The corrected code keeps protocol v3, transaction/offline formats and consensus architecture unchanged, with one small AULN-003 hardening: block timestamps must now be **strictly greater than the parent's timestamp** in addition to median-time-past (previously only the median was checked). This was documented in `docs/protocol.md`, `docs/security-assumptions.md` and `CHANGELOG.md`.

---

## 2. Final artifact and SHA-256

| Item | Value |
|---|---|
| Final ZIP | `auleon-chain-auln-offline-corrigido.zip` |
| SHA-256 | `recorded in the delivered companion copy of this report (a file inside the ZIP cannot contain the ZIP's own SHA-256)` |
| Contents | `auleon-chain/` (full corrected project) + `auleon-chain/audit/` (audit documents) |
| Excluded | `__pycache__`, `.pytest_cache`, `pytest-cache-files-*`, `.gradle`, `node_modules`, virtualenvs, temporary files |

The final hash was calculated on the delivered file after all edits, including copying the updated audit documents into `audit/` inside the archive. It is **not** reused from any earlier package.

---

## 3. Original findings AULN-001..AULN-013 and verified status

| ID | Original severity | Original finding | Status in final tree | Verified in code (file:function) | Regression test(s) |
|---|---|---|---|---|---|
| AULN-001 | High | PoW offline proofs unanchored; default target `pow_limit`; clients never call `observe_target` | **Fixed and verified** | `auleon/offline/proofs.py:verify_pow_checkpoint` requires explicit `max_target` or `anchor`; rejects target == `pow_limit` without anchor; anchor must be inside chain or directly before it. `CheckpointStore.observe_anchor`; `verify_vault_proof` passes anchor. JS `offline_proofs.js:verifyPowCheckpoint/verifyVaultProof`, Android `Proofs.kt:verifyPowCheckpoint` mirror it; clients record anchor/target from node status. | `tests/test_audit_regressions.py::test_auln001_pow_checkpoint_requires_target_or_anchor`, `::test_auln001_checkpoint_store_anchor_and_verifier_use_it`; updated `tests/test_pow_vaults.py`, `tests/test_vault_proof_api.py`; independent `test_security_audit.py::test_forged_pow_checkpoint_is_accepted_at_default_pow_limit` (now asserts rejection); web suite with updated PoW vectors |
| AULN-002 | Medium | Public peer could make node dial a private hostname (SSRF) | **Fixed and verified** | `auleon/network/addrbook.py:may_learn` returns `False` for hostnames (only IP literals learnable; explicit seeds/config still may be hostnames); `sample_for_relay` no longer relays hostnames to public peers. | `test_auln002_hostnames_are_not_learned_from_peers`; `test_security_audit.py::test_public_peer_cannot_make_node_dial_private_hostname` |
| AULN-003 | Medium | Difficulty/timestamps only checked against parent; no median-time-past or lower bound | **Fixed and verified (+ hardening)** | `auleon/blockchain/chain.py:median_time_past` (median of up to 11 blocks); `_accept_stateless` rejects `timestamp <= parent.timestamp` and `timestamp <= median_time_past(parent)`; future bound `max_future_drift` retained. Retarget still clamps elapsed time to expected/4..expected*4 and caps at `pow_limit`. | `test_auln003_median_time_past_rejects_old_timestamp`; **7 new adversarial tests** in `tests/test_audit_adversarial_auln003.py` (§6) |
| AULN-004 | Medium | `create_block` reward diverged from validation at supply cap | **Fixed and verified** | `auleon/blockchain/chain.py:create_block` computes reward from `supply_before` with the same formula as `_connect_active`: `min(reward_at(height), max_supply - supply_before) + fees`. | `test_auln004_supply_cap_reward_matches_validation`; `test_security_audit.py::test_create_block_reward_matches_validation_at_supply_cap` |
| AULN-005 | Medium | Unbounded `peer.known` memory via `inv` | **Fixed and verified** | `auleon/network/p2p.py:Peer.remember` accepts only 64-hex hashes and caps the set at `MAX_PEER_KNOWN = 50_000` (clears when full); used by `_on_inv`, block/tx handlers and `broadcast_inv`. | `test_auln005_peer_known_bounded_and_hex_only`; `test_security_audit.py::test_peer_known_set_is_bounded_and_hex_only` |
| AULN-006 | Medium | Orphan pool had no byte/size bound and accepted oversized blocks | **Fixed and verified** | `auleon/blockchain/chain.py:check_orphan_stateless` validates tx count/size/Merkle/coinbase before storage; `auleon/node/node.py:accept_block` caps total orphan bytes at `MAX_ORPHAN_BYTES = 8 MiB`, evicts oldest and rejects oversized orphans. | `test_auln006_oversized_orphan_is_rejected`; `test_security_audit.py::test_orphan_pool_rejects_oversized_block` |
| AULN-007 | Low | `voucher_claim` skipped `_check_outputs`; negative output possible when `min_voucher < min_fee` | **Fixed and verified** | `auleon/blockchain/validation.py:validate_voucher_claim` calls `_check_outputs(tx.outputs, params)` and requires `plan.payout > params.min_fee`. | `test_auln007_voucher_claim_requires_positive_output`; `test_security_audit.py::test_voucher_claim_rejects_negative_output_when_min_voucher_below_min_fee` |
| AULN-008 | Medium | Recovery key passed as CLI argument | **Fixed and verified** | `auleon/cli.py:main` reads `AULEON_RECOVERY_KEY` or prompts via `getpass`; positional key kept for compatibility with a warning on stderr. | `test_auln008_cli_recover_from_environment` (env var path + legacy argv path warning) |
| AULN-009 | Low | API CORS `*` and no authentication | **Fixed and verified** | `auleon/api/server.py:ApiServer._cors_origin` allows only localhost/127.0.0.1/[::1] origins by default, echoes the origin with `Vary: Origin`; extra origins via `cors_origins` / `--api-cors-origin` (`*` opt-in). | `test_auln009_cors_is_local_only_by_default`; updated `test_security_audit.py::test_api_input_validation_and_cors_headers` |
| AULN-010 | Low | Web-wallet CSP lacked `frame-ancestors` (clickjacking) | **Fixed and verified** | `web-wallet/src/index.html` CSP includes `frame-ancestors 'none'`; `web-wallet/dist/index.html` rebuilt and identical to fresh build (`build 6e2e30f84d21`). | `test_auln010_csp_has_frame_ancestors` (checks `src` and `dist`); web suite 53/53 |
| AULN-011 | Low | Coinbase bypassed `max_tx_outputs` | **Fixed and verified** | `auleon/blockchain/validation.py:validate_coinbase` enforces `len(tx.outputs) <= max_tx_outputs` and `tx.size() <= max_tx_size`. | `test_auln011_coinbase_respects_tx_output_limit`; `test_security_audit.py::test_coinbase_cannot_exceed_max_tx_outputs` |
| AULN-012 | Informational | Android Keystore key not bound to per-use user authentication; app-level gate skipped without lock screen | **Not fixed — documented limitation** | `android-wallet/.../store/SecureStore.kt` still uses `KeyGenParameterSpec` without `setUserAuthenticationRequired(true)`; app-level biometric/credential gate remains. No Java/Android SDK was available to implement/test a CryptoObject-based change safely. Documented in `docs/security-assumptions.md`, `docs/release-checklist.md`, `CHANGELOG.md`. | Static review only; Android tests not run |
| AULN-013 | Informational | Documented assumptions confirmed (simulated hardware attestation, offline double-spend only bounded/compensated, R2 slot-cap ceiling, PoW SPV cost, no P2P encryption) | **Documented, no code change** | `docs/security-assumptions.md`, `docs/offline-chained-payments.md`, `docs/pq-migration.md` restate these limits; no code claims to remove them. | Documentation review |

**Summary:** AULN-001..AULN-011 are fixed in code and covered by passing regression tests. AULN-012 is correctly left as an open,
documented limitation. AULN-013 remains a documentation/assumption item.

---

## 4. Corrections verified in code (beyond tests)

The verification did not rely only on test outcomes: each function listed in §3 was inspected in the corrected tree.

- **AULN-001:** `verify_pow_checkpoint` raises `untrusted PoW checkpoint` when neither `max_target` nor `anchor` is given; raises when `max_target >= pow_limit` and no anchor; checks `inside`/`continues` anchor condition; `CheckpointStore.observe_anchor` stores monotonic anchor and optional target; `OfflineVerifier.verify`/`verify_voucher` pass `checkpoints.anchor()`. Web (`verifyPowCheckpoint`) and Android (`Proofs.verifyPowCheckpoint`) implement the same rules; Python/JS/Android record anchor and target from node status (`tip`, `height`, `next_target`).
- **AULN-002:** `may_learn` returns `False` when `_ip(addr[0]) is None`; `AddrBook.add` therefore rejects hostnames from peers; explicit seeds (`force=True`) remain possible.
- **AULN-003:** `_accept_stateless` checks both `block.timestamp <= parent.timestamp` and `<= median_time_past(parent)`; `median_time_past` collects up to 11 timestamps along the block's branch.
- **AULN-004:** `create_block` captures `supply_before` before applying candidate transactions and computes `max(0, min(reward_at(height), max_supply - supply_before)) + fees`, matching `_connect_active`.
- **AULN-005:** `Peer.remember` validates `len == 64` and hex chars, clears at `MAX_PEER_KNOWN`; all call sites use it.
- **AULN-006:** `Node.accept_block` calls `chain.check_orphan_stateless(block)` in the `OrphanBlock` path, enforces `MAX_ORPHAN_BYTES`, and updates byte accounting on eviction/resolution.
- **AULN-007:** `_check_outputs` and `plan.payout > min_fee` added before comparing the fixed output.
- **AULN-008:** CLI reads env var/prompt; legacy positional key warns on stderr.
- **AULN-009:** `_cors_origin` regex matches only `http://localhost`, `http://127.0.0.1`, `http://[::1]` (optional port); no header when no `Origin` or non-matching; `--api-cors-origin` documented.
- **AULN-010:** CSP meta tag in source and built `dist/index.html` includes `frame-ancestors 'none'`.
- **AULN-011:** `validate_coinbase` rejects coinbase over `max_tx_outputs` or `max_tx_size`.

---

## 5. Regression tests and exact results

**Final tree: `work/fix/auleon-chain`.**

| Suite / command | Result |
|---|---|
| `python3 -m pytest -q -p no:cacheprovider` | **565 passed, 1 skipped** in 116.62 s |
| `AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py -p no:cacheprovider` | **1 passed** in 98.99 s |
| `python3 -m pytest -q tests/test_audit_regressions.py tests/test_audit_adversarial_auln003.py` | **19 passed** in 23.86 s (12 regression + 7 adversarial) |
| Independent audit tests (`work/fix/test_security_audit.py`, updated) | **20 passed** in 33.28 s |
| Web wallet (`npm ci && npm test` in temp copy) | **53 passed, 0 failed** in 5.79 s |
| Web wallet build (`npm run build`) | `built dist/ (build 6e2e30f84d21, app.js 318 KB)`; identical to tree `dist/` |
| `python3 scripts/prelaunch_check.py` | `OK: nothing blocks publication from this check.` exit 0 |
| Android Gradle build / unit tests | **Not executed** — no `java`/`javac`, `ANDROID_HOME`/`ANDROID_SDK_ROOT` unset |

The 1 skipped Python test is the opt-in local-testnet smoke test, which was executed separately and passed. No failures were omitted.

**Regression test inventory (`tests/test_audit_regressions.py`):**

- `test_auln001_pow_checkpoint_requires_target_or_anchor`
- `test_auln001_checkpoint_store_anchor_and_verifier_use_it`
- `test_auln002_hostnames_are_not_learned_from_peers`
- `test_auln003_median_time_past_rejects_old_timestamp`
- `test_auln004_supply_cap_reward_matches_validation`
- `test_auln005_peer_known_bounded_and_hex_only`
- `test_auln006_oversized_orphan_is_rejected`
- `test_auln007_voucher_claim_requires_positive_output`
- `test_auln008_cli_recover_from_environment`
- `test_auln009_cors_is_local_only_by_default`
- `test_auln010_csp_has_frame_ancestors`
- `test_auln011_coinbase_respects_tx_output_limit`

---

## 6. Additional adversarial testing for AULN-003

**File:** `tests/test_audit_adversarial_auln003.py` (7 tests, all passed). Parameters used: `pow_retarget_interval=4`,
`target_block_time=10`, `pow_limit="0000"+"f"*60`, `max_future_drift=7200`, `clock=NOW+10^6` except where noted.

| Test | Scenario | Expected | Observed |
|---|---|---|---|
| `test_old_and_manipulated_timestamps_are_rejected` | timestamp at/below MTP, <= parent, then valid next | rejected; valid accepted | rejected (`ValidationError`); `parent+1` accepted |
| `test_future_timestamps_beyond_drift_and_repeated_future_are_rejected` | block at `now+drift`, repeat same, `now+drift+1` | first accepted, repeat rejected, over-drift rejected | exactly as expected; tip stays at bound |
| `test_fast_timestamps_only_tighten_or_keep_target_never_ease` | 1 s blocks across retarget | target tightens by clamped ratio 7/30, never eases | `new_target == prev_target * 7 // 30`; further fast block keeps or tightens |
| `test_future_timestamps_cannot_ease_beyond_the_4x_clamp_or_pow_limit` | hard target then slow/future window | ease <= 4x and <= `pow_limit` | `eased == min(pow_limit, 4*hard)` |
| `test_attempt_to_warp_time_backwards_is_rejected` | lower timestamp by 10,000 s / below MTP | rejected | rejected |
| `test_target_bounds_hold_under_adversarial_timestamp_patterns` | mixed 1..7200 s steps | target in [1, `pow_limit`]; each block meets required target | invariant held for all blocks |
| `test_pow_checkpoint_headers_must_be_strictly_increasing` | valid-work headers with two equal timestamps | rejected | rejected (`do not form a chain`) |

**Conclusion (bounded):** old/backward and repeated timestamps are rejected; fast timestamps can only tighten (or keep) the target;
future timestamps cannot push the target above `pow_limit` or ease it by more than the 4x per-interval clamp. **Residual:** a miner
controlling timestamps within `max_future_drift` can still bias one retarget toward the 4x-easier clamp (bounded by `pow_limit`).
This is a documented protocol bound, not an unbounded time-warp. A future consensus-policy change could tighten
`max_future_drift` or use median-time-past endpoints in the retarget; that was not done in this verification to avoid an unnecessary
protocol change.

---

## 7. Android verification status

- **Environment:** no Java runtime/JDK (`java`, `javac` not found) and no Android SDK (`ANDROID_HOME`/`ANDROID_SDK_ROOT` unset). Gradle
  build, APK/R8 build and Android unit tests **could not be executed**.
- **Not verified:** APK compilation with the project Gradle config, on-device/emulator execution, Android Keystore/StrongBox
  behaviour, biometric gate, camera QR scanning, NFC/BLE transports, ML-DSA-44 via BouncyCastle on a real device.
- **Verified only by static review:** the Kotlin changes for AULN-001 (anchor/target handling in `Proofs.kt`, `Verifier.kt`,
  `OfflineEngine.kt`, `OfflineStore.kt`, `NodeApi.kt`, `Engine.kt`, `OfflineTest.kt`) and the existing Android offline UI/transports
  present in the tree. The project's `android-wallet/README.md` reports JVM tests (54 tests, no APK) from its development environment;
  those were **not** re-run here.
- **AULN-012 remains open:** the Android Keystore key is non-exportable and protected by the device lock, but is not bound to
  per-use user authentication (`setUserAuthenticationRequired` not set). The app-level biometric/credential gate remains and is
  skipped when no secure lock screen is available. This is documented, not claimed fixed.

---

## 8. Documentation and metadata corrections

- **`SECURITY.md`:** removed `.invalid` placeholders and maintainer-action block; now points to GitHub private vulnerability
  reporting (`https://github.com/AuLEON-crypto/AuLEON/security/advisories/new`) and notes the AI-assisted audit/no independent
  external audit.
- **`pyproject.toml`:** replaced `.invalid` URLs with the public repository (`https://github.com/AuLEON-crypto/AuLEON` and
  `/issues`, `/blob/main/SECURITY.md`); authors/license/version already present and consistent.
- **`README.md`:** updated current status (audit fixes, web wallet offline screens, Android implementation vs. unverified APK,
  AI-assisted audit not external audit); removed "no vault/offline screens yet"; updated stage table; replaced shell placeholder
  tokens in example commands with environment variables.
- **`docs/release-checklist.md`:** updated disclosure-channel items to the configured GitHub channel; marked web wallet build/tests,
  security fixes, smoke test and prelaunch check as verified; kept Android build/device and public-run items open; removed obsolete
  "vault/offline screens are not implemented" and "dist was not rebuilt".
- **`docs/testnet.md`, `docs/architecture.md`, `docs/pq-migration.md`:** updated obsolete statements about web-wallet offline
  screens, Android build status, NFC/BLE transports (implemented in Android source, not exercised on hardware) and PoW anchor
  requirement.
- **`docs/protocol.md`, `docs/security-assumptions.md`:** documented strict monotonic timestamps + median-time-past and the
  AULN-001 anchor requirement.
- **`CHANGELOG.md`:** added a final verification entry; clarified the historical contact-placeholder note.
- **`scripts/prelaunch_check.py`:** expanded to detect `.invalid`/placeholder URLs, unfilled `<PLACEHOLDER>` metadata, missing
  required files/docs, missing `[project.urls]`/authors/license, version mismatch between `auleon/__init__.py`, `pyproject.toml`
  and `CHANGELOG.md`, missing rebuilt web wallet/CSP, stale contradictory statements and suspicious key files. It exits 1 on any
  blocker and does not report publication as clear while blockers remain.

---

## 9. Remaining limitations and residual risks

1. **No independent external audit.** The original audit, fixes and this verification are AI-assisted and reproducible, but not a
   formal human expert certification or guarantee of absence of vulnerabilities.
2. **Android app unverified in this environment.** No SDK/JDK; APK build, device runtime, Keystore/StrongBox, biometrics, camera
   QR, NFC/BLE remain untested here. AULN-012 (Keystore not user-auth-bound) remains open.
3. **AULN-003 residual:** timestamps within `max_future_drift` can still bias one retarget window up to the 4x clamp / `pow_limit`.
4. **Documented protocol limits remain:** offline double-spend is bounded/compensated (not prevented); hardware attestation and
   single-use keys are simulated; R2 uses the slot cap as ceiling; PoW SPV proofs depend on the receiver refreshing anchor/target
   while online (stale target, reorgs deeper than k); no P2P transport encryption; ML-DSA-44 is NIST category 2; old-checkpoint
   replay for a first-time receiver; public keys revealed on first spend.
5. **Real-world testing still required:** public testnet with independent seeds, NAT/IPv6, hostile-peer/eclipse/flood at scale,
   long-running chain/state growth, browser/PWA camera and service-worker runtime, Android devices, hardware side channels.
6. **Not mainnet-ready / not for real funds.** Passing automated tests does not establish economic, cryptographic or operational
   safety for real value.

---

## 10. Complete test summary

| Area | Executed? | Result |
|---|---|---|
| Python full suite (final tree) | Yes | 565 passed, 1 skipped (116.62 s) |
| Localnet smoke (5 processes) | Yes | 1 passed (98.99 s) |
| Regression tests `test_audit_regressions.py` | Yes | included in 565; 12 passed standalone |
| Adversarial AULN-003 tests | Yes | 7 passed |
| Independent audit tests (`work/fix/test_security_audit.py`) | Yes | 20 passed (33.28 s) |
| Web wallet `npm ci && npm test` | Yes (temp copy) | 53 passed, 0 failed |
| Web wallet build | Yes (temp copy) | build `6e2e30f84d21`, dist identical |
| `scripts/prelaunch_check.py` | Yes | OK, exit 0 |
| Fresh extraction of final ZIP + Python suite | Yes | see delivery summary / §2 hash; 565 passed, 1 skipped |
| Android Gradle build / unit tests / device | **No** | no Java/Android SDK |
| Browser/PWA camera/service worker | **No** | Node tests only |
| Live public network / hardware side channels | **No** | out of scope |

---

## 11. Reproduction instructions

```bash
# 1. Extract the delivered ZIP into a clean directory
mkdir -p /tmp/final_verify && cd /tmp/final_verify
unzip -q auleon-chain-auln-offline-corrigido.zip
cd auleon-chain

# 2. Python environment
python3 -m pip install -q -r requirements.txt pytest
python3 -m pytest -q -p no:cacheprovider
# expected: 565 passed, 1 skipped

# 3. Opt-in local testnet smoke test (5 real processes)
AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py -p no:cacheprovider
# expected: 1 passed

# 4. Targeted regression and adversarial tests
python3 -m pytest -q tests/test_audit_regressions.py tests/test_audit_adversarial_auln003.py -p no:cacheprovider
# expected: 19 passed

# 5. Pre-launch check
python3 scripts/prelaunch_check.py
# expected: OK: nothing blocks publication from this check. (exit 0)

# 6. Web wallet (copy to avoid writing node_modules into the tree)
cp -r web-wallet /tmp/ww_final && cd /tmp/ww_final
npm ci --no-audit --no-fund && npm test && npm run build
# expected: 53 passed; build id 6e2e30f84d21

# 7. Verify the artifact hash
sha256sum auleon-chain-auln-offline-corrigido.zip
# expected: recorded in the delivered companion copy of this report (a file inside the ZIP cannot contain the ZIP's own SHA-256)
```

Independent audit tests are in `work/fix/test_security_audit.py` in the audit workspace (not part of the project tree); they require
`PYTHONPATH` pointing at the extracted `auleon-chain` and produce 20 passed.

---

## 12. AI-assisted verification vs formal certification

This report and the associated tests were produced by an **AI-assisted security testing workflow (CREAO worker)**. They are
reproducible and evidence-based, but they are **not** a formal independent security certification, not a human expert code audit,
and do not guarantee that no vulnerabilities exist. No external cryptographer, auditor or certification body has reviewed this
release. The project remains **testnet software** and should not be used with real funds or described as mainnet-ready.

*AI-assisted final audit and release verification — CREAO worker, 26 December 2026.*
