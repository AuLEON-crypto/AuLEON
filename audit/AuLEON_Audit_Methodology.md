# AuLEØN Audit Methodology

**Audit:** Independent, reproducible, AI-assisted security audit of AuLEØN  
**Audit date:** 25–26 December 2026  
**Worker:** CREAO worker (AI-assisted audit; exact model identifier not exposed to the worker and not guessed)  
**Target:** `uploads/auleon-chain-auln-offline_459f1388.zip` (AuLEØN 0.3.1, protocol v3)  
**Audit workspace:** `/home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5`

---

## 1. Target identification and provenance

### 1.1 Original archive

The audit target was the original upload:

- Path: `uploads/auleon-chain-auln-offline_459f1388.zip`
- SHA-256: `7bff387cde526fbec880b1040ef14cd7b245f97bdcef19111b9156b4f905c8fe`
- Extracted to: `work/audit/auleon-chain` (clean directory; not `work/auleon/auleon-chain`)
- The archive contains **no `.git` directory**; `git rev-parse HEAD` and `git remote -v` both report “not a git repository”. No commit hash is therefore available for the archive itself.
- The extracted tree reports version `0.3.1` (`auleon/__init__.py`).

### 1.2 Public repository check

The user-cited repository `https://github.com/AuLEON-crypto/AuLEON` was reachable during the audit (HTTP 200; GitHub API accessible).

- Default branch: `main`
- HEAD at audit time: `d7d92969efa85b2683ef4403738e2c147c39a324` (2026-12-25T12:22:24Z, “Atualiza arquivos principais e whitepaper”)
- Sampled raw files from `main` had the same SHA-256 as the extracted original:
  - `auleon/blockchain/vaults.py` → `35c36f98ddfda9f2b420b59cad3ea97dc31651f9c78367778588e0240d4c8b11`
  - `auleon/offline/proofs.py` → `d446cbf397d47b28b4856e3ec19c21a69debc4738fee8246689d1ad59e6d2e0c`
  - `auleon/network/addrbook.py` → `98c6ae8495ca6ab2d62108e55a85355fda8d2ee65cceb8c36dc207047d142b80`
- This confirms the repository was reachable and the sampled code matches the original archive; it does **not** prove every archive file is identical to HEAD.

### 1.3 Key file hashes (SHA-256)

| File | SHA-256 |
|---|---|
| `uploads/auleon-chain-auln-offline_459f1388.zip` | `7bff387cde526fbec880b1040ef14cd7b245f97bdcef19111b9156b4f905c8fe` |
| `auleon/blockchain/chain.py` | `1d8430ed13fdadf84fa6e0d6f036fdc5c02ac20631c395a74ef88d5e38917587` |
| `auleon/blockchain/vaults.py` | `35c36f98ddfda9f2b420b59cad3ea97dc31651f9c78367778588e0240d4c8b11` |
| `auleon/blockchain/validation.py` | `1398dcd9297751ec88983a259bd96f46d7effdf0d07e9e7e7e0db4e75220298e` |
| `auleon/blockchain/txcodec.py` | `ae229f93dd4c6b3e2aba6b87e3ac338e86db5ccad3a7430951a1ad858cf7bb9e` |
| `auleon/blockchain/params.py` | `6ec3762a80323dab7d31302ebe605c9c436c6a1cbf1da2e4a4a694fad4e17b49` |
| `auleon/blockchain/transaction.py` | `1f41c73a7d9d7b9240c6078df14d7e85046d5c59b3341474c6a4914f648e8c0f` |
| `auleon/blockchain/ledger.py` | `ec52b2ba0bc7a131ffae89bf414faed458504d6efefb274243c4f90123cae6b2` |
| `auleon/blockchain/exposure.py` | `64de4e728a063a32fda5dd7e2fc8536a7652ec5caafc97da4b7d1bd7683bef3b` |
| `auleon/blockchain/state_root.py` | `c983f5b4146c05e4f71ec672019946fdd10d52975dc8d4c1cbae1b9683bc48c8` |
| `auleon/consensus/pow.py` | `49c9b3a1fe8341ac641906117f06dbcce3def4ba3882b97758aacc5155f3e916` |
| `auleon/consensus/poa.py` | `b56bd217db921a704c0eaea7966672ce1c4ed0e9219146613e3252dec5bc7eb0` |
| `auleon/offline/proofs.py` | `d446cbf397d47b28b4856e3ec19c21a69debc4738fee8246689d1ad59e6d2e0c` |
| `auleon/offline/verifier.py` | `01f82611349246a8b79ab4c1d3fe39f126627b6341cea881bdf88e993b247996` |
| `auleon/offline/voucher.py` | `347a7117a5c0627a4f964b5ecebf7f12d46ed5c58d988cbac1c570ae859dfe15` |
| `auleon/offline/note.py` | `35d9664226eebac294be8bd7451b083d626bff419eed7ec43f737f8ced3e712e` |
| `auleon/offline/attestation.py` | `dfcdfdd1cbe04c3bbb058ce626172e8a7131b31f4b26dacbbe3a9eca5913a585` |
| `auleon/offline/hardware_sim.py` | `38a4fba428a60a2dac34e9367518aaed844c1b405077a473e190520489c43d44` |
| `auleon/crypto/keys.py` | `4b70dad392b2e7a7130b461a7dc7a7a50e90cc5ea2cde2bad9e8784b5280fbf0` |
| `auleon/network/p2p.py` | `0f9f83565a212368470249257edb729d5654453c8322e2f77cc992693dac3199` |
| `auleon/network/addrbook.py` | `98c6ae8495ca6ab2d62108e55a85355fda8d2ee65cceb8c36dc207047d142b80` |
| `auleon/api/server.py` | `7d398381a42d455a48398103566f7076edff24ba4903af63537662fdcd97e744` |
| `auleon/node/node.py` | `d0217a852de05f7af5316f1e67e309f147ac5634932a64dee198e88a4762dc9a` |
| `auleon/node/mempool.py` | `bfc409719ff0eae5ea15d088f397b31729488103f896e297a012ec1014a789da` |
| `auleon/node/storage.py` | `f952b96d3d569a604af3e3fe77a82c1bf7f4de4b05334fc579457cfa25f7dde9` |
| `auleon/wallet/hd.py` | `d710d67bed72d703c1b81dae9621ae9d04c1693e1e1660143373f73f609fc7bc` |
| `auleon/wallet/wallet.py` | `3d616418b8f1fc0994559e020bd3718cca2ad3e821286f330fc29f62d720dd0a` |
| `auleon/cli.py` | `e8c4a47c778c498c05ce69fbcb02609dc9f63af8eeda025e176d996cf097d8c6` |
| `web-wallet/src/index.html` | `26a663300aa73221173605f81e6998e2283a49fe793ef2bf799e9f07a14b4ee2` |
| `web-wallet/src/keystore.js` | `71b20399ee5cb8635b606d51f8485579a88f7c4ecd8a185fa95ffea62f3ab7c6` |
| `web-wallet/src/storage.js` | `599273d004f785bf5588925d962b3df0843eb934e0bcc1c234873a4c19bd2da5` |
| `web-wallet/src/core/offline_proofs.js` | `aeaead97b757f1601367b7fb47ddd8eb795a541f4dd3e853325b4102f18b4b0d` |
| `web-wallet/src/ui/offline.js` | `5d4113fe3b74dfafa7eeee8a76d22af76d716349c6626fe2d06047c62882bdfd` |
| `android-wallet/.../store/SecureStore.kt` | `84945cf03d7dd775665521881544f0e1fc497ed1844f4f390208ff5e6274a9d9` |
| `android-wallet/.../core/BcMlDsa.kt` | `413f3aed9bfe4dab0ff95ec4118bce53221ab295a52d908e97b5c036465bf395` |
| `android-wallet/app/src/main/AndroidManifest.xml` | `aa91b172b31b489f9bb8bdf0aac93e1b62e230e84814f64db21543751653109a` |

### 1.4 Reference documents

Existing reference material reviewed for context (not trusted as proof of code behaviour): `files/auleon-whitepaper-v3.0.tex`, `files/README.md`, `uploads/README_74c5a32b.md`, and project docs under `work/audit/auleon-chain/docs/` (`protocol.md`, `offline-payments.md`, `offline-chained-payments.md`, `security-assumptions.md`, `audit-phase0.md`, `red-team-report.md`, `pq-migration.md`).

A corrected archive `files/auleon-chain-auln-offline-corrigido.zip` exists in the workspace. It was **not** used as the audit target. A post-hoc file comparison showed differences only in Android UI/QR files (`AndroidManifest.xml` camera permission, `MainActivity.kt` scanner re-lock, `OfflineEngine.kt` quick send, `FrameScanActivity.kt`, `OfflineUi.kt`, `WalletViewModel.kt`), not in the Python consensus/offline/API code. All findings were reproduced against the original archive.

---

## 2. Environment

Recorded from the audit sandbox:

- OS: `Linux e2b.local 6.1.190+ #1 SMP PREEMPT_DYNAMIC Mon Nov 16 07:57:19 UTC 2026 x86_64 GNU/Linux`
- Distribution: Debian GNU/Linux 12 (bookworm)
- CPU: 2 cores; RAM: 1.9 GiB total (1.2 GiB free at check)
- Python: 3.11.2
- pytest: 9.2.0
- `cryptography`: 50.0.2 (required `cryptography>=50.0.2`; installed from `requirements.txt`)
- Node.js: v24.22.3; npm: 11.19.1
- `weasyprint`: 70.0; `reportlab`: 5.1.2; `markdown`: 3.11.5
- Java/Android SDK: **not available** (`java: command not found`); Android build/unit tests not run
- LaTeX: not available/needed (PDF generated with WeasyPrint)
- Network: GitHub accessible; pip/npm package installation succeeded
- Filesystem: network-backed workspace; `unzip` emitted “Operation not permitted” warnings when restoring timestamps/permissions, but all files were extracted; pytest cache warnings are due to the mount and did not affect test results

---

## 3. Scope and analysis checklist

The audit covered the 12 areas required by the brief:

1. Blockchain architecture and PoA/PoW consensus (`blockchain/chain.py`, `block.py`, `consensus/`).
2. PoW implementation and mining (`consensus/pow.py`, `node/node.py` mining loop).
3. UTXO model and transaction validation (`blockchain/utxo.py`, `transaction.py`, `validation.py`, `ledger.py`).
4. Block validation, difficulty adjustment, reward issuance (`chain.py`, `params.py`, `consensus/pow.py`).
5. Double-spend prevention online and offline (`mempool.py`, `vaults.py`, `exposure.py`, `offline/verifier.py`).
6. ML-DSA-44 implementation and use (`crypto/keys.py`, `crypto/address.py`, `offline/*`, web `pq.js`, Android `BcMlDsa.kt`).
7. Offline payments: vaults, vouchers, notes, QR/frames (`offline/*`, `wallet/vault_builder.py`, `web-wallet/src/core/*`, Android offline).
8. Reconciliation and settlement (`wallet/reconcile.py`, `vaults.py`, `exposure.py`, `api/server.py`).
9. Web and Android wallet security (`web-wallet/src`, `android-wallet/app/src/main`).
10. Key generation/storage/backup/recovery (`crypto/keys.py`, `wallet/hd.py`, `wallet/wallet.py`, `keystore.js`, `SecureStore.kt`, `cli.py`).
11. P2P and synchronization (`network/p2p.py`, `addrbook.py`, `limits.py`, `node/node.py`).
12. HTTP API and input validation (`api/server.py`, `blockchain/txcodec.py`).

**Out of scope / not tested:** Android compilation/runtime; real hardware attestation/StrongBox; side-channel/fault attacks; formal proofs; live public-network attacks; third-party library internals; exhaustive review of every JS/Kotlin line; long-duration chain/state growth.

---

## 4. Prompts and analysis methodology

### 4.1 Audit prompt (condensed)

The task brief asked for an **independent, reproducible, comprehensive security audit** of the original AuLEØN project, using the **real code** (not documentation) and not modifying production code. It required: extraction of the original zip to a clean directory; attempts to run the existing test suite and record commands/results; additional security tests in separate files under `work/audit/` covering invalid transactions, double-spend online/offline, vault/voucher/note/claim limits (R1–R9, deadlines, fraud, collisions, cross-network replay), block validation, difficulty, sync/reorg, API and binary codec; classification of findings (Critical/High/Medium/Low/Informational) with ID, evidence, impact, reproduction, fix and retest; explicit distinction between confirmed vulnerabilities, theoretical concerns and unverified hypotheses; honest recording of limitations; and four deliverables in English with reproducibility data (hashes, environment, AI-assisted audit statement, model if known).

### 4.2 Analysis procedure

1. **Provenance:** hashed the zip and key files; checked for `.git`; checked the public GitHub repository and compared sampled raw files; recorded environment.
2. **Baseline execution:** installed `requirements.txt` + `pytest`; ran the full Python suite; ran the skipped localnet smoke test separately with `AULEON_SMOKE=1`; ran the web-wallet tests in a temporary copy after `npm ci` (because the extracted tree had no `node_modules`); recorded exact commands and outputs.
3. **Static review:** read consensus-critical Python modules line by line (chain, block, params, validation, ledger, UTXO, exposure, state root, PoW/PoA, txcodec, vaults, note, voucher, proofs, verifier, attestation, hardware sim, node/mempool/storage, P2P/addrbook/limits, API, wallet/HD/keystore, CLI); reviewed web-wallet crypto/storage/API/verifier/proofs/frames/UI; reviewed Android manifest, SecureStore, BcMlDsa, NodeApi, offline verifier/proofs/engine/store/UI.
4. **Threat modelling:** identified trust boundaries and adversarial goals: chain split/reorg, coin creation, double-spend, replay across networks, forged offline proof, vault/note accounting abuse, key theft, remote DoS, SSRF, API abuse, wallet XSS/clickjacking.
5. **Dynamic confirmation:** wrote 20 independent tests in `work/audit/test_security_audit.py`; each suspected defect was tested against the original code. Controls were also tested to avoid reporting only negatives. Tests that assert a defect were labelled as such in the report; tests for controls assert rejection/acceptance.
6. **Cross-checking documentation:** compared claims in `docs/security-assumptions.md`, `docs/offline-chained-payments.md`, `docs/audit-phase0.md`, `docs/red-team-report.md`, `web-wallet/README.md` with code. Documented limitations were classified as informational rather than new vulnerabilities; contradictions (e.g., “public peers cannot make us dial private addresses” vs hostname bypass) were reported as findings.
7. **Reporting:** assigned severity based on exploitability, impact and prerequisites; wrote reproduction commands and proposed fixes; explicitly marked retest as not performed because production code was not modified.

### 4.3 Severity rubric used

- **High:** direct loss of funds or bypass of a core security property with realistic preconditions (e.g., forged offline proof accepted by default).
- **Medium:** significant availability, privacy, key-handling or consensus-rule weakness; may require a malicious peer/miner or non-default conditions.
- **Low:** limited-impact validation/policy gaps, clickjacking/CORS exposure, or issues needing unusual configuration/user interaction.
- **Informational:** documented assumptions, defence-in-depth observations, or items requiring further investigation without a demonstrated exploit.

---

## 5. Reproducibility commands

All commands were run from the audit workspace unless noted.

```bash
# 1. Extract the ORIGINAL archive into a clean audit directory
cd /home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5
mkdir -p work/audit
unzip -q -o uploads/auleon-chain-auln-offline_459f1388.zip -d work/audit
cd work/audit/auleon-chain

# 2. Dependencies and existing Python suite
python3 -m pip install -q -r requirements.txt pytest
python3 -m pytest -q
# -> 546 passed, 1 skipped, 1 warning in 109.21s

# 3. The skipped localnet smoke test (5 processes)
AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py
# -> 1 passed, 1 warning in 103.15s

# 4. New independent security tests (outside production tree)
cd /home/user/workspaces/0dc0cdf5-acce-4b67-a7d4-5b2b5c7ff5d5
PYTHONPATH=work/audit/auleon-chain python3 -m pytest -q work/audit/test_security_audit.py
# -> 20 passed, 1 warning in 33.84s

# 5. Web-wallet tests (node_modules absent in the extracted tree; run in a temp copy)
rm -rf /tmp/ww && cp -r work/audit/auleon-chain/web-wallet /tmp/ww
cd /tmp/ww && npm ci --no-audit --no-fund && node --test test/*.test.mjs
# -> 53 pass, 0 fail, 5.7s

# 6. Android (not possible here)
java -version   # -> command not found
```

Hashes:

```bash
sha256sum uploads/auleon-chain-auln-offline_459f1388.zip
cd work/audit/auleon-chain
sha256sum auleon/blockchain/*.py auleon/consensus/*.py auleon/offline/*.py \
          auleon/network/*.py auleon/api/*.py auleon/crypto/*.py \
          auleon/wallet/*.py auleon/node/*.py auleon/cli.py
```

Logs saved in the workspace: `work/audit/existing_tests.log`, `work/audit/smoke_test.log`, `work/audit/security_tests.log`, `work/audit/web_tests.log`, and the test source `work/audit/test_security_audit.py`.

---

## 6. Limitations of this audit

- **AI-assisted, not formal:** the audit was performed by a CREAO AI worker; it is not a formal certification, not a substitute for a human expert external audit, and does not guarantee absence of vulnerabilities. The exact model identifier was not exposed to the worker and is not invented here.
- **Android not executed:** no Java/Android SDK; Android findings are static-review only. The original manifest’s missing `CAMERA` permission (fixed in the corrected archive) is a functional issue not counted as a security finding.
- **Web runtime not exercised in a browser:** tests ran under Node with a temporary `node_modules`; no real camera/QR scan, PWA install, service-worker update, or browser storage/quota testing.
- **No live network attacks:** no attacks against public nodes, no long-running eclipse/partition tests, no large-scale chain or mempool stress beyond the targeted tests.
- **No hardware/side-channel testing:** simulated attestation only; no fault injection, timing, power or memory-zeroisation verification.
- **No formal verification:** offline exposure arithmetic and consensus invariants were tested empirically, not proved.
- **Archive/GitHub:** the zip has no `.git`; GitHub `main` was reachable and sampled files matched, but full-file equality with HEAD was not exhaustively checked.
- **Corrected archive:** `files/auleon-chain-auln-offline-corrigido.zip` was not the audit target; post-hoc comparison showed Android UI/QR differences only. The original archive remains the subject of all findings.
- **Third-party dependencies:** `cryptography`, `@noble/post-quantum`, `@noble/hashes`, BouncyCastle, `jsqr`, `qrcode-generator`, esbuild were not independently audited.
- **PDF generation:** WeasyPrint 70.0 was used; no LaTeX was available/needed. Page-count constraints of the host plan may affect PDF delivery; the Markdown report is the complete content.

---

## 7. Reproducibility summary

| Item | Value |
|---|---|
| Target archive SHA-256 | `7bff387cde526fbec880b1040ef14cd7b245f97bdcef19111b9156b4f905c8fe` |
| Archive `.git` commit | not available (no `.git`) |
| GitHub repo HEAD checked | `d7d92969efa85b2683ef4403738e2c147c39a324` (`main`) |
| Python | 3.11.2 |
| Node.js | v24.22.3 |
| `cryptography` | 50.0.2 |
| OS | Debian 12, Linux 6.1.190+, x86_64 |
| Existing Python tests | 546 passed, 1 skipped; smoke separately 1 passed |
| Web tests | 53 passed |
| New security tests | 20 passed |
| Android tests | not run (no Java/Android SDK) |
| Production code modified | no |
| Audit type | AI-assisted by CREAO worker; not formal certification |


---

## 8. Retest addendum (26 December 2026)

**Corrected base archive:** `uploads/auleon-chain-auln-offline-corrigido_5f1e2a67.zip` (SHA-256 `05df4fdebd7f41a66881f91296e0a762aa40faf274db3ea139f9517ba22f28f2`), which already contained functional Android fixes (CAMERA permission, `launchOp/onOk`, quick offline send, scanner lock handling). It was extracted to `work/fix/auleon-chain`; the original audited tree `work/audit/auleon-chain` was not modified.

**Published corrected archive:** `auleon-chain-auln-offline-corrigido.zip`, SHA-256 `98b41e317b25e166a5a589cc9a007ac594bdf5c59482db92d475d7887dc135eb` (324 files, no `__pycache__`, no `pytest-cache-files-*`, no `node_modules`).

**Method for the fixes:** each finding AULN-001..011 was fixed in the corrected tree with a regression test in `tests/test_audit_regressions.py`; PoW proof vectors and affected existing tests were updated where the trust rule changed (proof format itself unchanged; PoW vectors gained an `anchor` field and tests pass target/anchor). Documentation (`docs/protocol.md`, `docs/offline-payments.md`, `docs/security-assumptions.md`, `CHANGELOG.md`) was updated for consensus/policy changes. AULN-012 was left as a documented limitation because no Java/Android SDK was available to build or test a Keystore authentication change.

**Retest commands executed:**

```bash
# corrected tree
cd work/fix/auleon-chain
python3 -m pytest -q -p no:cacheprovider          # 558 passed, 1 skipped in 109.15s
AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py -p no:cacheprovider   # 1 passed in 93.71s

# web wallet (temporary copy)
rm -rf /tmp/ww2 && cp -r work/fix/auleon-chain/web-wallet /tmp/ww2
cd /tmp/ww2 && npm ci --no-audit --no-fund && node --test test/*.test.mjs   # 53 passed, 0 failed
npm run build                                      # dist rebuilt, build 6e2e30f84d21

# updated independent audit tests
cd work/fix && PYTHONPATH=auleon-chain python3 -m pytest -q test_security_audit.py -p no:cacheprovider   # 20 passed

# fresh extraction of the published zip
rm -rf /tmp/verify && mkdir -p /tmp/verify && cd /tmp/verify
unzip -q /tmp/creao-artifacts/auleon-chain-auln-offline-corrigido.zip
cd auleon-chain && python3 -m pytest -q -p no:cacheprovider   # 558 passed, 1 skipped in 26.81s
```

**Not tested in the retest:** Android Gradle build/unit tests and device runtime (no Java/Android SDK; Kotlin changes reviewed statically), real browser/PWA camera and service-worker runtime, live public-network and hardware side-channel tests.

**Files changed for the audit fixes (beyond the functional fixes already in the base archive):** `auleon/offline/proofs.py`, `auleon/offline/verifier.py`, `auleon/blockchain/chain.py`, `auleon/blockchain/validation.py`, `auleon/network/addrbook.py`, `auleon/network/p2p.py`, `auleon/node/node.py`, `auleon/node/main.py`, `auleon/api/server.py`, `auleon/cli.py`; web `src/core/offline_proofs.js`, `src/core/offline_verifier.js`, `src/storage.js`, `src/ui/offline.js`, `src/ui/app.js`, `src/index.html`, rebuilt `dist/`, vectors/tests; Android `core/Engine.kt`, `net/NodeApi.kt`, `core/offline/Proofs.kt`, `core/offline/Verifier.kt`, `core/offline/OfflineEngine.kt`, `core/offline/OfflineStore.kt`, `OfflineTest.kt`; docs and CHANGELOG; tests `test_audit_regressions.py`, `test_pow_vaults.py`, `test_vault_proof_api.py`.


---

## 9. Final verification addendum (26 December 2026)

**Scope:** final release-candidate verification of the corrected tree `work/fix/auleon-chain`, built from
`uploads/auleon-chain-auln-offline-corrigido_5f1e2a67.zip` plus the audit fixes. No new features were added; protocol changes were
limited to the AULN-003 hardening (timestamps must now be strictly greater than the parent's timestamp in addition to median-time-past).

**What was done:**
1. Re-inspected the corrected code for AULN-001..013, confirmed the fixes in the actual functions, and ran the corresponding
   regression tests (see `AuLEON_Audit_Test_Results.md` §8 and `AuLEON_Final_Audit_Report.md`).
2. Added `tests/test_audit_adversarial_auln003.py` (7 adversarial tests) covering old/backward timestamps, repeated future
   timestamps, future timestamps beyond `max_future_drift`, acceleration attempts and attempts to ease the target through
   timestamps; verified the actual retarget formula/clamps (4x per interval, capped at `pow_limit`).
3. Hardened `Chain._accept_stateless`: `block.timestamp <= parent.timestamp` is rejected in addition to the median-time-past check.
4. Documentation cleanup: replaced `.invalid` contacts/URLs in `SECURITY.md` and `pyproject.toml` with the public GitHub repository
   and GitHub private vulnerability reporting; updated README, CHANGELOG, release-checklist, testnet, architecture, pq-migration,
   protocol and security-assumptions to remove obsolete statements (web wallet offline screens, rebuilt `dist/`, Android build status,
   transport status).
5. Expanded `scripts/prelaunch_check.py` to detect `.invalid`/placeholder URLs, unfilled metadata placeholders, missing required
   documentation, missing/inconsistent release metadata (version vs CHANGELOG, authors, license, project.urls), missing rebuilt
   web-wallet artifacts/CSP, stale contradictory statements and suspicious key files. It exits 1 on any blocker. On the final tree it
   exits 0.
6. Ran the full Python suite, localnet smoke test, web-wallet tests/build and the independent audit tests; rebuilt the final ZIP
   with an `audit/` folder containing the audit documents; extracted it to a fresh directory and repeated the Python suite; computed
   the final SHA-256.

**Environment:** same sandbox as before (Debian 12, Python 3.11.2, Node.js v24.22.3, no Java/Android SDK: `java`/`javac` not found,
`ANDROID_HOME`/`ANDROID_SDK_ROOT` unset). Android build/tests were therefore **not run**.

**Note on the archive hash:** a file inside a ZIP cannot contain that ZIP's own SHA-256. The copy of
`AuLEON_Final_Audit_Report.md` inside the archive states this explicitly; the standalone delivered report contains the final hash.

**Not verified:** Android Gradle/APK build, Android unit tests on a device/emulator, real NFC/BLE/camera hardware, browser/PWA
camera and service-worker runtime, live public-network attacks, hardware side-channels, independent external audit.
