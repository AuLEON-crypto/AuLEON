# Release checklist — AuLEØN 0.3.1

0.3.1 is a **testnet** release (protocol v3, unchanged consensus rules). Items below are what stands between it and anything involving real value.

## Verified in this release
- [x] Python suite green, including the new PoW-vault, binary-codec, public-network and testnet-tooling tests; `scripts/smoke_test.py` 5/5 on a local testnet of real processes.
- [x] Version single-sourced (`auleon/__init__.py`, `pyproject.toml`, `CHANGELOG.md`; `tests/test_release.py`).
- [x] Documentation lists the known limits (`testnet.md`, `security-assumptions.md`, `architecture.md` "Real vs simulated").
- [x] Offline vault proofs work on PoW networks (header-chain checkpoints), not only on PoA.
- [x] Compact binary transaction format (API, P2P `txb`, block storage) alongside the canonical JSON.
- [x] Public-testnet tooling: genesis bundle + verification, faucet, monitor, remote-capable smoke test.

## Disclosure channel (BLOCKS publication)
Run `python scripts/prelaunch_check.py`: it lists exactly what is still unfilled and exits 0 only when nothing blocks publication.

- [ ] `SECURITY.md` still contains the placeholders `<SECURITY_CONTACT_EMAIL>`, `<PGP_KEY_ID_OR_URL>` and `<REPOSITORY_URL>`. Replace them with real, monitored channels and send a test report. Do not publish before this.
- [ ] `pyproject.toml`: add `[project.urls]` (homepage, source, issues, security) and authors/maintainers with the real values.
- [x] `LICENSE` (Apache-2.0) and `NOTICE` present; `license = "Apache-2.0"` in `pyproject.toml`. Confirm the choice with the copyright holder(s) and, if there are several contributors, that they agree to it.

## Not verified in this review (run before publishing)
- [ ] **Web wallet**: `npm install && npm test && npm run build` (needs network; the port to v3 is in the tree, `dist/` was not rebuilt in this release). Vault/offline screens are **not** implemented.
- [ ] **Android app**: build debug and release (R8) with the Android SDK and test create / restore / send / scan / biometrics on a device. The core is ported to v3 and tested on the JVM (`android-wallet/README.md`).
- [ ] `AULEON_SMOKE=1 python -m pytest tests/test_localnet_smoke.py` with real processes, on the release machine, with real `pytest`.
- [ ] A public run: 2+ seeds from independent operators, the genesis bundle published and the genesis block hash announced on a second channel, the faucet and monitor deployed behind TLS (`testnet.md`).

## Blockers for mainnet / real money
- [ ] External cryptographic and consensus audit (none exists).
- [ ] Real hardware attestation for offline payments (currently simulated) and NFC/BLE transports.
- [ ] A post-quantum story for real device attestation (`pq-migration.md`, limit 1).
- [ ] Calibration of PoW checkpoint policy (`k`, receiver value caps, target refresh) with real hash-rate data (`security-assumptions.md`).
- [ ] Name/ticker clearance (INPI, WIPO, USPTO, domains, exchanges, lawyer review): `naming.md`.
- [ ] Long-running multi-machine tests, NAT/IPv6, hostile-peer testing of the new eclipse/flood defenses.
