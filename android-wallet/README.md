# AuLEØN Wallet (Android) — v1.0.0 (protocol v3)

> **Status:** the wallet core is ported to protocol v3 (ML-DSA-44, `auln3`, tx version 3) and tested on the JVM, including against a real
> Python testnet. The offline UI/transports compile with `kotlinc` against Android 34. The maintainer reports that the APK was built and
> tested on real Android devices, including an offline payment between two phones in airplane mode followed by on-chain settlement; this
> release-preparation environment had no JDK/Android SDK and did not rebuild the APK or rerun device tests. See the table below before
> using it.

**Online** wallet for the testnet: create / restore (recovery key `aulnk1-…`, compatible with `auleon/wallet/hd.py` and the web wallet),
balance, receive (QR with optional amount request, a new address on every receipt), send (value / fee review before confirming),
**QR scanning with the camera**, **fingerprint / face / screen-lock** before sending and before showing the recovery key (and when
re-opening after 60 s in the background), **activity** of payments sent from this device with live confirmations, coins list,
auto-refresh, network (chain_id) change detection, `auleon:` payment links, node selection.
Kotlin + Jetpack Compose. The seed is encrypted by a non-exportable Android Keystore key (StrongBox if available), no cloud backup,
screen protected against capture (`FLAG_SECURE` in release builds; debug/test builds leave it off so `uiautomator dump` and screenshots can inspect the Compose UI).

**Offline module (core + UI + transports):** `core/offline` implements the protocol-v3 offline primitives (voucher v2,
transferable note / offline transaction v2, PoA and PoW vault proofs, ML-DSA-44 signatures, simulated attestation, the
recipient's verifier, local anti-double-spend memory, `vault_open` with `slot_keys`, voucher/note construction and
`voucher_claim` / `note_claim` payloads). On top of it the app now has:
* **Offline UI (Compose):** *Vaults & Offline* screen with open vault (UTXO selection, slots/cap/collateral/ttl, `slot_keys`),
  receive offline (new key/commitment + `request_id`, displayed as QR / AULN1 frames), send offline (pick vault/note, amount,
  animated QR at 500 ms/frame with cycle counter,
  destination, change, explicit confirmation, write-ahead of journal/slot before showing anything), scan QR (continuous
  camera for frames and single QR) or paste frames/JSON/clipboard/file; after a scan the receive/import dialog closes and an
  explicit **Offline payment received** dialog shows amount, vault/slot, request_id, depth/level, RECEIVED_OFFLINE (pending)
  and **Settle on-chain** / **Close**, while verification failures show **Payment not accepted** with the exact reason
  (policy-cap failures explain how to review Receiver policy without changing the default automatically); receipt list with states
  (`RECEIVED_OFFLINE`/`SETTLING`/`CONFIRMED`/`FINAL`/`CONFLICT_REJECTED`/`COMPENSATED`/`LOSS`/`EXPIRED`) and risk notices,
  on-chain settlement (`voucher_claim` / `note_claim` via `POST /api/tx`), reconcile/refund and receiver policy editing.
  Offline value is never shown as confirmed balance.
* **Persistence (`store/OfflinePrefsStore.kt`):** SharedPreferences-backed local state (no secrets): opened vaults with cached
  proofs and used slots, pending requests, receipts, seen notes/vouchers memory, owner journal, receiver policy and cached
  checkpoints/params. Offline keys are derived from the seed with the same domain separation as `offline_keys.js`.
* **Transports:** animated QR using numbered ASCII AULN1 frames with CRC32 (compatible with `web-wallet/src/core/frames.js`;
  `core/offline/Frames.kt`; default QR chunk 320 chars, legacy WFX1 still accepted on read), continuous-camera frame scanner
  (`ui/FrameScanActivity.kt`) with live `Frames x/y` progress, last frame, duplicate/rejected counts, last rejection/CRC
  reason, reset button and a 30 s inactivity timeout that reports an incomplete batch; bad frames (invalid text, foreign
  batch, conflicting copy, inconsistent chunk size, CRC mismatch) are rejected WITHOUT clearing the frames already
  collected (only the explicit Reset button clears the batch), structured logs tagged `AulnOffline`, clipboard paste and
  `.txt` save/load for frames/JSON, NFC NDEF read/write
  (`transport/NfcTransport.kt`, chunked; large proofs fall back to QR/BLE), BLE GATT peripheral/central with AULN1 chunking
  and CRC (`transport/BleTransport.kt`), Android 12+ `BLUETOOTH_SCAN`/`CONNECT`/`ADVERTISE` permissions and fallbacks.
* **Proofs:** `prepareProofs` reads vault metadata via `node.vault(id)` and each unused slot proof from the node endpoint
  (`GET /api/vault/<id>/proof/<slot>?confirmations=<k>` via `NodeApi.vaultProof`), verifies it locally with
  `verifyVaultProof` before caching, and falls back to block replay (`OfflineChain.kt`) only for chains ≤ 5,000 blocks
  when the endpoint fails. `openVault` persists `offlineKeyIndex` only after `node.submit` accepts the `vault_open`.
**Does NOT yet include**: real Android hardware attestation (still the simulated JSON attestation), history of
*received* payments (needs a per-address index on the node: incoming funds appear in the balance and in “Coins”), TLS
pinning. Testnet only.

## Verification status (honest)
| Layer | State |
|---|---|
| `core/` (addresses, HD, recovery key, canonical JSON, txid, ML-DSA-44, coin selection, fee, engine, payment URIs) | **Tested** on the JVM (Kotlin 2.0.20, BouncyCastle 1.87 built from the `r1rv87` source tag, not the Maven jar) against `web-wallet/test/vectors.json`; Python signatures verify in Kotlin |
| `net/NodeApi` | **Tested** against a local HTTP server |
| `core/offline` (voucher/note binary formats, PoA/PoW checkpoints and vault proofs, attestation, verifier, local memory, `vault_open` with `slot_keys`, claim payloads) | **Tested** on the JVM against `android-wallet/app/src/test/resources/offline_core_vectors.json` (generated by the Python reference); 8 offline tests cover round-trips, signatures, proofs, double spend, depth/cap, deadline and fraudulent vault |
| core + `NodeApi` vs a **real Python testnet** (`E2eTest`) | **Passed** (28 JVM tests in total, including this one): the node accepts Kotlin signatures |
| `core/offline` wallet layer (keys, state model, vault model, reconcile, persistence serialization, chain replay, offline engine) | **Tested** on the JVM (`OfflineWalletTest`, against `offline_*_vectors.json`), including `verifyIncoming` success/cap/request_id mismatch and 63-frame reassembly |
| `store/`, `transport/` (NFC/BLE/AULN1 framing) | **Compiled** with `kotlinc` against Android platform `android.jar` 34 and AndroidX jars; pure logic tested on the JVM (frames/chunking/CRC, state/persistence) |
| `ui/` (Compose: `OfflineUi`, `WalletApp`, `WalletViewModel`, `FrameScanActivity`, etc.) | **Compiled** with `kotlinc` 2.0.20 + Compose compiler plugin 2.0.20 against Android platform 34 and Compose/AndroidX/ZXing jars |
| Gradle build / debug APK / R8 release build | **NOT run in this release environment** (no JDK/Android SDK). The maintainer reports a successful APK build; `.github/workflows/android.yml` builds and tests it in CI |
| On a device / emulator | Maintainer reports a real-device test of the online wallet, QR scanner, offline receive/verify and an offline transfer in airplane mode with on-chain settlement (not independently reproduced in this release environment). NFC/BLE hardware field testing and broader device coverage remain pending; AULN-012 (Keystore not bound to per-use user auth) remains an open limitation |

The recovery key is the same as in protocol v1, but addresses are new (`auln3`): balances from old networks do not carry over.

Defects found and fixed while reviewing the v0.1 code: wallet creation would have crashed on phones **without StrongBox**
(`StrongBoxUnavailableException` was thrown outside the `try`); `setIsStrongBoxBacked` does not exist on API 26–27; an unreadable
keystore crashed the ViewModel at start-up; the HTTP client had no rate-limit handling (address discovery makes ~25 calls and the
API allows a burst of ~100 per IP); coins already spent by a transaction in the mempool were selected again after a restart;
mixed Portuguese / English UI text.

## Quick start on a testnet (emulator or phone)
0. **Automatic node discovery (1.0.0):** when the saved node does not answer, the wallet sends a UDP discovery request on port 8334 (broadcast and loopback) and probes the emulator/local defaults; it connects to the first AuLEØN node with the stored `chain_id`. The home screen and Settings show the real connection/sync state. A node only announces its API over the LAN when started with a LAN-reachable `--api` (e.g. `--api 0.0.0.0:8080 --api-advertise 192.168.0.10:8080`).
1. **Local testnet** on your PC (3 nodes + 1 miner; the APIs listen on `127.0.0.1:18080–18083`):
   `PYTHONPATH=. python scripts/run_local_testnet.py --dir local-testnet --block-time 4`
2. **Wallet → node address.** Emulator: `http://10.0.2.2:18080` (10.0.2.2 is the PC's loopback). Real phone: start a node whose API is reachable on the
   Wi-Fi (`--api 0.0.0.0:8081`, see the root README) and use `http://<PC-IP>:8081`. Public testnet: the operators' `https://…` API URL.
   Type it in the *Node (API)* box and press *Use this node*; the app shows `symbol · chain_id · height · peers` once it is connected.
3. **Create the wallet**, write the recovery key down, open *Receive* and copy the `auln3…` address.
4. **Get coins.** Public testnet: the faucet (`docs/testnet.md`). Local testnet, from the miner wallet (password `devnet-only-password`, local only):
   `AULEON_WALLET_PASSWORD=devnet-only-password python -m auleon.cli --node http://127.0.0.1:18080 --wallet local-testnet/miner.wallet.json send <address> 10`
   (mined rewards need 100 blocks to mature; the app shows “matures at block N” under *Coins*).
5. **Test list:** balance appears; send to the CLI wallet's address and watch the confirmations in *Activity*; scan a `auleon:` QR made by the web wallet;
   restore the same recovery key on a second install and check the balance; kill the app while a payment is pending and re-open it; switch to a node of
   another network and check the warning; lock screen off → the app must still work with the gate skipped.

## Building
There is no Android SDK in the environment where this code was written, so **the first compile happens on your side or in CI**.
* **CI (no Android Studio needed):** push the repository to GitHub; `.github/workflows/android.yml` runs the unit tests, builds the debug APK (download it
  from the run's *Artifacts*) and compiles the R8 release build. Whatever the compiler reports in that first run is the real to-do list.
* **Locally:** Android Studio (Koala or newer) → *Open* this folder → sync → Run, or `./gradlew :app:assembleDebug` (JDK 17; APK in `app/build/outputs/apk/debug/`).
  Install it with `adb install -r app-debug.apk`, or copy it to the phone ("install unknown apps" must be allowed).
* The release build is **unsigned**; a testnet needs only the debug APK. Do not publish a debug APK as if it were a production wallet.

## Running
1. Start a node with the API: `python -m auleon.node.main --genesis genesis.json --api 0.0.0.0:8081 …` (see the root README). On the phone use the PC's IP on the
   Wi-Fi (`http://192.168.x.x:8081`); on the emulator, `http://10.0.2.2:8081` (default). `http` is only accepted for private IPs; otherwise `https`.
2. Build and run: see *Building* above (the wrapper pins Gradle 8.9; AGP 8.5.2, Kotlin 2.0.20, Compose BOM 2024.09.00).
3. Core + offline tests: `./gradlew :app:testDebugUnitTest`. The protocol-v3 tests read `web-wallet/test/vectors.json`; the
   offline tests (`OfflineTest.kt`) read `android-wallet/app/src/test/resources/offline_core_vectors.json`. The e2e test is skipped
   unless you export `AULN_E2E_NODE`, `AULN_E2E_MINER` (the miner wallet file from `scripts/run_local_testnet.py`) and
   `AULN_E2E_REPO`.
4. Without Gradle, the sources can be compiled with `kotlinc` (JDK 17, Kotlin 2.0.20) and the JVM tests run with JUnit 4.13.2:
   * stage 1: `core/` + `core/offline/` + `net/` + tests against BouncyCastle 1.87 and org.json;
   * stage 2: `store/` + `transport/` against `android.jar` (API 34) and `androidx.core`;
   * stage 3: `ui/` with `-Xplugin=kotlin-compose-compiler-plugin-2.0.20.jar` against Compose BOM 2024.09.00,
     activity-compose, lifecycle-viewmodel-compose, zxing-android-embedded, biometric, fragment-ktx.
   Then run `org.junit.runner.JUnitCore br.auleon.wallet.CoreTest br.auleon.wallet.OfflineTest br.auleon.wallet.PaymentUriTest
   br.auleon.wallet.NodeApiTest br.auleon.wallet.E2eTest br.auleon.wallet.OfflineWalletTest` with the test resources
   (`app/src/test/resources/*.json` and `web-wallet/test/vectors.json`) on the classpath — 54 tests pass (including the
   62/63-frame corrupted/out-of-order reassembly, verifyIncoming success/cap/request_id tests and frame round-trip/verify/claim-payload tests). This is how the
   code was verified in the development environment (no APK was built).

## Offline module (`br.auleon.wallet.core.offline`)
* **Formats:** `Voucher` (2543-byte v2: 123 B body + 2420 B ML-DSA-44 signature, body-only hash), `OfflineTx` / `Hop` /
  `OfflinePayment` (v2 binary transaction, 106 + 41·n + 16 bytes, n ≤ 4, up to 8 hops), strict JSON parsing for proofs and
  attestations, `chainIdHash`, `rootNoteId`, `childNoteId`, `ownerCommitment`, `addressOwner`.
* **Proofs / checkpoints:** `StateRoot` (two-level Merkle tree over the vault registry), `Proofs.verifyCheckpoint` (PoA:
  authority of that height + block signature), `Proofs.verifyPowCheckpoint` (PoW header chain: `max_target`, links,
  strictly increasing timestamps, minimum confirmations, future drift), `verifyVaultProof` (slot record + both Merkle
  paths against `state_root`), `CheckpointStore` (monotonic memory / conflict detection / `powMaxTarget`), deadline helpers.
* **Attestation:** `verifyAttestation` verifies the simulated root → device → key ML-DSA-44 chain, validity, revocation,
  level, single-use, expected key/challenge; `SimulatedRoot` / `SimulatedHardware` / `KeyHandle` are the test simulator
  (non-exportable, single-use, `breakSingleUse()` adversary). Never consensus.
* **Recipient verifier:** `OfflineVerifier` + `ReceiverPolicy` + `SeenNotes`: vault/slot policy, slot key / owner
  commitment chain, exact conservation, signatures, leaf ownership (note key or address), request_id, effective level
  (worst hop), depth/value caps, margin to the claim deadline using the receiver's clock only, local double-spend memory
  and `accept()` write-ahead. Result is always `RECEIVED_OFFLINE` (pending).
* **Construction:** `Vaults.buildVaultOpen` (with optional `slot_keys` and PoP), `Voucher.issue`, `spendRoot` /
  `spendOutput` / `makeHop`, `Vaults.voucherClaimPayload`, `Vaults.noteClaimPayload`, `Vaults.buildClaimTx`.
* **Accessibility / automation:** Compose test tags are exposed as resource-ids (`testTagsAsResourceId`), offline controls
  have `testTag`s (`offline_send`, `import_paste_clipboard`, `import_load_file`, `frames_copy_frames`, `frames_save_file`,
  `send_paste_request`, etc.) and the scanner views set content descriptions.
* **Node API:** `NodeApi` now reads all `/api/params` fields needed offline and adds `vault(id)` (GET `/api/vault/<id>`),
  `vaultProof(vaultId, slot, confirmations)` (GET `/api/vault/<id>/proof/<slot>?confirmations=<k>`) and `vaults(address)`
  (GET `/api/vaults/<address>`); `WalletEngine` exposes `offlineParams()`, `vault(id)` and `vaultsFor(address)`. Claims are
  submitted through the existing `POST /api/tx` (`submit`). Query vaults by the local record's stored refund address,
  not by the wallet's current receive address.
* **Limitations:** real Android KeyStore/X.509 hardware attestation is not implemented (the simulated JSON attestation is
  the only format), NFC/BLE/QR transports have not been tested on physical hardware (NFC NDEF payloads are size-limited and
  large vault proofs must use animated QR or BLE). Vault proofs are now served by `auleon/api/server.py` at
  `GET /api/vault/<id>/proof/<slot>?confirmations=<k>` and verified locally before caching; block replay remains only as a
  fallback for chains ≤ 5,000 blocks when that endpoint fails.

## Regenerating test vectors
There is no Android copy of the protocol-v3 vectors: the tests load `web-wallet/test/vectors.json`. If the tx / address / HD
format changes on the node, regenerate it (`scripts/gen_wallet_vectors.py`) and run the tests.
The offline vectors are generated by `android-wallet/tools/gen_offline_vectors.py`:

```bash
PYTHONPATH=. python android-wallet/tools/gen_offline_vectors.py \
  android-wallet/app/src/test/resources/offline_core_vectors.json
```

## Security notes
* The biometric gate is a **UI gate**: it stops someone who picks up an unlocked phone; the seed itself is protected by the Keystore key.
  If the device has no secure lock screen the gate is skipped (and the Settings switch has no effect).
* `usesCleartextTraffic` is on only so a test node on your LAN works; the app refuses `http://` to anything but private IPs.
* The camera scanner is `zxing-android-embedded` (no Google Play services needed).

## Next steps
Per-address history (needs a node index), TLS pinning, hardware testing of NFC/BLE/animated-QR, a Gradle/CI APK build, and a
real Android KeyStore/attestation verifier behind the existing offline interfaces.
