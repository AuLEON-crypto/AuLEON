# AuLEØN 1.0.0 — release notes

Release date: 2026-12-26. Protocol v3. **Not a mainnet activation and not for real value.**
Consensus rules, issuance/rewards, the 100,000,000 AULN cap, transaction validation and ML-DSA-44 are unchanged from 0.3.1.

## Changes
- `vault_max_value` default raised from 10,000 AULN to **100,000,000 AULN (= max supply)**, removing the smaller per-vault value cap. This is a consensus parameter change: it changes the genesis parameters/`chain_id` for new networks; existing 0.3.1 networks are unaffected. Client fallbacks, docs and the draft genesis bundle were updated/regenerated.
- Version 1.0.0 across Python (`auleon/__init__.py`, `pyproject.toml`), web wallet (`package.json`/`package-lock.json`, `v1.0.0`) and
  Android wallet (`versionName = "1.0.0"`, `versionCode = 4`). Historical release notes and protocol identifiers preserved.
- Removed stray temporary files: `android-wallet/app/src/main/java/br/auleon/wallet/transport/sedRJfm1Y`,
  `web-wallet/sedK4R6Yi`, `android-wallet/app/src/test/java/br/auleon/wallet/sede08MYd`, plus
  `android-wallet/tools/sedMoNH5W` found during the cleanup.
- Added `docs/whitepaper.tex` aligned with the code and release status; `docs/whitepaper-consistency.md` records the corrections.
- Prepared the **draft** mainnet genesis bundle in `release/mainnet-genesis-draft/` (not published, not activated, no invented seeds).
- Added GitHub Actions workflows for Python (`.github/workflows/python.yml`) and web wallet (`.github/workflows/web-wallet.yml`);
  the Android workflow is preserved.
- Expanded `scripts/prelaunch_check.py` to check cross-project versions, temporary files, required release files, mainnet genesis
  draft checksums/hash, and stale documentation statements.
- Updated README, release checklist, testnet/Android/web-wallet/pq-migration/test-plan docs to match the code.

## Verification run for 1.0.0
- `python3 -m pytest -q`: **565 passed, 1 skipped** (skip = opt-in localnet smoke).
- `AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py`: **1 passed**.
- Web wallet `npm ci && npm test`: **53 passed**; `npm run build`: build `6e2e30f84d21`, `dist/` identical.
- `python3 scripts/prelaunch_check.py`: **OK** (static checks only).
- Android Gradle/APK/device tests: **not run** in this environment (no JDK/Android SDK). Maintainer reports a real-device
  offline payment test; not independently reproduced here.
- GitHub Actions workflows: defined, **not executed** here.


## Whitepaper v1.0.1 (28 December 2026)

The whitepaper was updated to the Release 1.0 Edition reflecting operational validation on the
public testnet: two independent Linux nodes on different Internet networks connected through the
TCP relay, block mining and synchronization, CLI/Web Wallet use, a 10 AULN on-chain transfer
confirmed in block 4586 (20 confirmations), and offline transfers between Android devices in
airplane mode. Mainnet remains unlaunched and externally unaudited. See
`docs/whitepaper-changelog.md` and `docs/whitepaper-consistency.md`.
