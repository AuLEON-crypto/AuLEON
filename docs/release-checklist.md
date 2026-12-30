# Release checklist — AuLEØN 1.0.0

1.0.0 is a **release-preparation / stabilisation** release (protocol v3, consensus rules, issuance, the 100,000,000 AULN cap,
transaction validation and ML-DSA-44 unchanged from 0.3.1). It is **not** a mainnet activation and **not** for real value.
Items below state what was verified in this release and what remains between it and a mainnet carrying real money.

## Verified for 1.0.0 (release-preparation environment)
- [x] Version 1.0.0 single-sourced across Python (`auleon/__init__.py`, `pyproject.toml`, `CHANGELOG.md`), web wallet
      (`package.json`/`package-lock.json`) and Android (`versionName`/`versionCode`); `scripts/prelaunch_check.py` checks them.
- [x] Public-testnet field validation recorded (whitepaper v1.0.1, Section 3.2): two independent Linux nodes on different Internet networks (mobile hotspot + home Internet) via TCP relay; PC2 mining, PC1 syncing; CLI and Web Wallet sends/receipts; 10 AULN transfer in block 4586 with 20 confirmations (`ab0927efbe6cd1058936f4bea91e895fed6bb341f80747e17f94f4221b262829`); offline transfers between Android devices in airplane mode.
- [ ] Mainnet configuration and publication (genesis bundle published, public seeds/DNS seeds/bootstrap/relays, external audit, real hardware attestation, name clearance, explicit authorization).
- [ ] Software distribution and onboarding (reproducible release artifacts, CI results published, operator and user instructions, broader Android/NFC/BLE field coverage).
- [x] Python suite green: **691 passed, 1 skipped** (`python3 -m pytest -q`; the skip is the opt-in local-testnet smoke test / unavailable IPv6 loopback).
- [x] Local-testnet smoke test with real processes: **1 passed** (`AULEON_SMOKE=1 pytest tests/test_localnet_smoke.py`).
- [x] Web wallet: `npm ci && npm test` — **53 passed**; `npm run build` reproduces `dist/`.
- [x] `python3 scripts/prelaunch_check.py` exits 0 on the release tree.
- [x] Security-audit fixes AULN-001..011 present and covered by regression tests; AULN-012 remains a documented Android limitation.
- [x] Stray temporary files removed from the tree; pre-launch check rejects leftovers.
- [x] Documentation (README, whitepaper `docs/whitepaper.tex`, testnet/web/Android notes) aligned with the code.
- [x] Mainnet genesis **draft** bundle prepared under `release/mainnet-genesis-draft/` (genesis, manifest, empty seeds file,
      genesis hash, SHA-256 checksums, verification/startup instructions). **Not published, not activated.**
- [x] CI workflows defined: Python (`.github/workflows/python.yml`), web wallet (`.github/workflows/web-wallet.yml`),
      Android (`.github/workflows/android.yml`, preserved).

## Not verified in the 1.0.0 release environment
- [ ] **Android Gradle/APK build and device tests**: not run here (no JDK/Android SDK). The maintainer reports a successful
      APK build and real-device offline payment test between two phones in airplane mode; that result was not independently
      reproduced. `.github/workflows/android.yml` builds and tests it on a runner with the Android SDK.
- [ ] **GitHub Actions workflows have not been executed here**: they are defined in the repository; their first CI run results
      still need to be observed and published.
- [ ] **Public testnet run**: 2+ seeds from independent operators, the genesis bundle published and its hash announced on a
      second channel, faucet and monitor deployed behind TLS (`testnet.md`). The 1.0.0 bundle is a draft only.
- [ ] Real browser/PWA camera and service-worker field testing.

## Blockers for mainnet / real money
- [ ] External cryptographic and consensus audit (none exists; the current audit is AI-assisted, not independent certification).
- [ ] Real hardware attestation for offline payments (currently simulated) and NFC/BLE field testing.
- [ ] A post-quantum story for real device attestation (`pq-migration.md`, limit 1).
- [ ] Fix AULN-012: Android Keystore key not bound to per-use user authentication.
- [ ] Calibration of PoW checkpoint policy (`k`, receiver value caps, target refresh) with real hash-rate data
      (`security-assumptions.md`).
- [ ] Name/ticker clearance (INPI, WIPO, USPTO, domains, exchanges, lawyer review): `naming.md`.
- [ ] Long-running multi-machine tests, NAT/IPv6, hostile-peer testing of the eclipse/flood defenses.
- [ ] Explicit owner authorization to publish the genesis and activate the network.
