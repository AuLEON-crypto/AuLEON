# AuLEØN Web Wallet (PWA) — v1.0.0 (protocol v3)

> **Protocol v3 client (post-quantum).** Keys and signatures are ML-DSA-44 (FIPS 204), addresses are `auln3…` (full 256-bit hash),
> transactions are version 3. It talks to protocol-v3 nodes (1.0.0 and 0.3.x); v1/v2 wallets, keystores and addresses do not interoperate.
> A transfer is ~7.9 KB (ML-DSA public key 1312 B + signature 2420 B, hex-encoded), so the size-based fee is ~0.00008 AULN
> instead of the old fixed minimum. The `localStorage` keystore (own JSON format, scrypt + AES-256-GCM) is unchanged and does not
> hold the key: only the 32-byte seed, from which the ML-DSA key is derived exactly as in `auleon/crypto/keys.py`.

Self-custody **online** wallet that runs entirely in the browser (phone or PC, installable as an app, opens offline).
The keys are generated and used **only in the page**; the node never sees a secret (it only receives the signed transaction).

**Does:** create / restore (recovery key `aulnk1-…`, same as the CLI and the Android app), password-encrypted keystore,
balance, receive (QR + a new address every time, optional amount request), send (review of amount / fee / total before
confirming), QR scanning with the camera, activity of payments sent from this device with live confirmations, coins list,
node selection, network (chain_id) change detection, auto-lock after 5 min, show recovery key / change password / delete.

**Offline payments / vaults (phase C):** open vaults (`vault_open` with per-slot key commitments or voucher slots),
receive offline requests (fresh note key commitment + `request_id`), send signed vouchers and transferable notes
(binary v2 formats byte-identical to Python), animated-QR frames (`frames.js`) + camera/paste import, the recipient's
complete offline verifier (PoA/PoW vault proofs, ML-DSA-44 signatures, conservation, depth/value/level policy, simulated
attestation, deadline/margin, local anti-double-spend memory), on-chain settlement (`voucher_claim` / `note_claim`),
receipt state machine (`RECEIVED_OFFLINE → SETTLING → CONFIRMED → FINAL`, failure states), owner reconciliation/journal
and vault refund projection. **Offline value is never shown as confirmed balance; it stays pending until the claim is mined.**

**Does NOT (yet):** real hardware attestation (the simulated format exists and the verifier supports it, but no trusted
roots are configured by default, so all keys are software level: default policy depth 1 / no fixed value cap), NFC/BLE radio
transports (Web NFC is not available for peer-to-peer; animated QR/paste is the transport), history of *received*
online payments (the node has no per-address index; incoming funds appear in the balance and in “Coins”), hardware
wallets. **Not for real value: the software has not been externally audited; test-network coins have no value.**

## Run it
```bash
cd web-wallet
npm install            # dev dependencies only (esbuild) + the pinned crypto libs that get bundled
npm run build          # -> dist/  (one 200 KB bundle, no CDN, no runtime requests except to YOUR node)
npm run serve          # http://127.0.0.1:8099
```
Open `http://127.0.0.1:8099`, create a wallet, write down the recovery key, and point it at a node with the API enabled
(`python -m auleon.node.main … --api 127.0.0.1:8080`, see the root README). The default node is `http://127.0.0.1:8080`.

* **Secure context:** the wallet needs WebCrypto and (for scanning) the camera, so serve it from `localhost` or **https**.
* **Mixed content:** a page served over https cannot call an `http://` node (the browser blocks it). Use an https node (reverse
  proxy with TLS) or serve the wallet over `http://localhost`. On a LAN the wallet accepts `http://` only for private IPs.
* The API CORS is restricted to localhost/127.0.0.1/[::1] origins by default (AULN-009); a public node must opt in to the wallet's origin with `--api-cors-origin`.
* If you host it publicly, also send these **headers** (a `<meta>` CSP is already in the page, but headers can do more):
  `Content-Security-Policy` (same policy), `X-Frame-Options: DENY` / `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-cache` for `index.html` and `sw.js`. Users should be able to verify the bundle: build it yourself.

## Security model (read before trusting it)
* Seed → encrypted with **scrypt (N=2^16) + AES-256-GCM** under your password, stored in `localStorage`. It is decrypted into memory
  only while unlocked; the wallet locks itself after 5 minutes idle. The recovery key is never stored in the clear.
* All amounts are `BigInt` (the supply cap, 10^16 units, exceeds JavaScript's 2^53); the API client keeps big integers exact.
* Every piece of text from a node or from storage is rendered as **text** (no `innerHTML`), the CSP forbids inline scripts and
  `eval`, and only `'self'` scripts run. A hostile node can lie about balances but cannot run code in the wallet.
* The cryptography is `@noble/post-quantum` 0.7.1 (ML-DSA-44) and `@noble/hashes` (SHA-256, HKDF, scrypt), pinned to exact versions
  and bundled locally. Everything reproducible (addresses, HD keys, recovery key, txid, signing message, size, fee) is **byte-identical**
  to the Python reference; ML-DSA signatures are randomized, so they are verified against the reference instead (see Tests).
  Not independently audited: `@noble/post-quantum` is a young library.
* Limits: a browser is a weaker place for keys than a hardware wallet or the Android Keystore. Malicious extensions, a
  compromised device or an attacker who gets your password **and** the browser profile can take the funds. Keep small amounts.
  `localStorage` also keeps the (non-secret) history of what you sent.

## Tests
```bash
npm test                                   # 53 tests: byte-for-byte vs Python (addresses, HD, recovery key, canonical JSON,
                                           # unsigned tx / txid / size / fee; ML-DSA signatures verified both ways), engine, keystore, URIs, 429 retry, QR round-trip
node test/e2e.mjs <node-api> <miner-wallet.json> <repo-root>   # core vs a REAL local testnet (funding, send, change, double spend,
                                                               # mempool-pending, restore/discovery, multi-address inputs)
python test/ui_e2e.py <node-api> <miner-wallet.json> <repo-root> [shots-dir]   # the real UI in headless Chromium vs a real testnet
```
Start the network with `PYTHONPATH=. python scripts/run_local_testnet.py --dir /tmp/lt --block-time 2` (the miner wallet is
`/tmp/lt/miner.wallet.json`). `ui_e2e.py` needs `pip install playwright` + a Chromium. The vectors in `test/vectors.json` come from
`scripts/gen_wallet_vectors.py`; `tests/test_wallet_vectors.py` fails if they (or the Android ones) drift from the Python code.

## Payment links
`auleon:<address>?amount=<AULN>` — what the Receive QR contains. A bare address also works. A link with a malformed amount is
rejected, never guessed.


## 1.0.0 notes

- Version bumped to 1.0.0; no protocol change from 0.3.1. `dist/` rebuilt from the current source.
- **Automatic node discovery** (`src/core/discover.js`): at startup and when the current node stops answering, the wallet probes the stored URL, the page origin, local ports (`127.0.0.1`/`localhost` 8080/8081, or the current private host) and an optional same-origin `nodes.json`, and connects to the first AuLEØN node with a compatible `chain_id`. The header shows the real connection state (connecting / online·synced / syncing / isolated / offline / wrong network).
- Tests: 59 passed, build reproducible.

## 0.3.1 additions
- `src/core/frames.js`: framing for payloads that do not fit in one QR code (animated QR, BLE/NFC chunks): numbered ASCII AULN1 frames (legacy WFX1 accepted on read), any order, duplicates counted, non-destructive reassembly (bad/foreign/conflicting frames and invalid chunk sizes are rejected with a reason while collected frames are kept; only explicit reset clears the batch), clear progress/missing/CRC diagnostics, default QR chunk 320 chars (denser 480-char QRs scan poorly from phone screens; readers accept any chunk). Transport only; nothing is trusted until the offline verifier checks it.
- `src/core/api.js`: errors carry a `kind` (`network`, `timeout`, `rate_limit`, `invalid`, `http`); GETs retry on network failure, a submission is never retried blindly, clear messages for offline, https-page → http-node (mixed content) and non-AuLEØN URLs. `params()` now returns the full network parameters; `vault(id)` / `vaults(address)` expose the existing vault API routes, and `vaultProof(vaultId, slot, confirmations)` fetches `GET /api/vault/<id>/proof/<slot>?confirmations=<k>` keeping large integers exact.
- A permanent "test network" banner.
- Tests: `test/frames_api.test.mjs` (8 tests, including frame diagnostics and legacy WFX1 acceptance).

## Phase C — offline transfer in the web wallet

### Core modules (`src/core/`)
- `offline_common.js`, `offline_params.js`: strict field validation, big-endian u16/u64 codecs, BigInt-safe JSON (for > 2^53 values), parameter normalization.
- `offline_voucher.js`: voucher v2 fixed binary layout (123 B body + 2420 B ML-DSA-44 signature), issuance and strict parsing; `chain_id_hash` and voucher hash.
- `offline_note.js`: offline transaction v2 (1–4 outputs, exact conservation), note ids/owner commitments, `Hop`, `OfflinePayment`, `spend_root`/`spend_output`, chain verification used by consensus.
- `offline_proofs.js`: state-root Merkle tree, slot/vault leaves, PoA signed-header checkpoints, PoW header-chain checkpoints (target/links/timestamps/future check), vault proof verification, `CheckpointStore` and `build_vault_proof` (online side).
- `offline_attestation.js`: simulated ML-DSA-44 attestation chain verifier (root → device → key, validity, revocation, level, challenge).
- `offline_verifier.js`: recipient's offline verifier with every rule (network/vault binding, proof against checkpoint, free/keyed slot, hop chain, signatures, conservation, leaf ownership/request_id, worst-hop level, depth/value caps, simulated attestation downgrade, deadline margin, local `SeenNotes`/`SeenVouchers`). Also verifies voucher payments under the same rules.
- `offline_vault.js`, `offline_tx.js`: consensus vault registry rules (open/claim/note_claim/refund), R1–R9 compensation, `Vault.fromDict`, and transaction builders for `vault_open` (with `slot_keys` and proof of possession), `voucher_claim`, `note_claim`, `vault_refund`.
- `offline_reconcile.js`: owner journal and reconciliation report (UNUSED/OUTSTANDING/PARTIAL/SETTLED/LAPSED, DIVERGENT/CONFLICT/DOUBLE_ISSUED, refund projection).
- `offline_chain.js`: replays blocks from `GET /api/block/<height>` to rebuild the vault registry and verifies every block's `state_root`; now only a fallback for short chains (≤ 5,000 blocks) when the node proof endpoint fails. `prepareProofs` reads vault metadata via `GET /api/vault/<id>`, fetches each unused slot proof from `GET /api/vault/<id>/proof/<slot>`, verifies it locally with `verifyVaultProof` (same checkpoint/Merkle rules as the receiver verifier) before caching, and never consumes offline key indices when `vault_open` is rejected. Vault lists come from the local records and use each record's stored `refundAddress`.
- `offline_keys.js`: deterministic offline keys derived from the wallet seed (device key, slot keys, note keys) in a separate namespace from online HD addresses; recoverable from the recovery key.
- `offline_transport.js`, `offline_state.js`: request/payment JSON transport, frame encode/decode, and the receipt state machine (`RECEIVED_OFFLINE → SETTLING → CONFIRMED → FINAL`, `CONFLICT_REJECTED`/`COMPENSATED`/`LOSS`/`EXPIRED`).

### Storage (`src/storage.js`)
Local (non-secret) records: opened vaults with cached proofs/used slots, pending receive requests, received receipts and their
states, seen-note/seen-voucher memory, owner journal, receiver policy, offline key index, checkpoint memory and cached
network parameters (so offline verification still works after a reload with no network). `wipe()` clears everything.

### UI (`src/ui/offline.js`, `app.js`, `qr.js`, `style.css`)
The home screen now has **Vaults & Offline**. Screens/modals: open vault (slots, cap, collateral %, TTL, note/voucher mode,
refund address from UTXOs), receive offline (new key commitment + `request_id` in QR/frames), send offline (vault slot or
received note, destination request/address, amount, change, write-ahead journal/slot marking, animated QR frames + copy),
scan animated QR (continuous camera frames with live progress, last error, reset and 30 s inactivity timeout), paste JSON/frames from clipboard or `.txt` file, copy/download frames as AULN1, settle on-chain, update receipt states, reconcile/refund,
and edit the receiver policy. No `innerHTML`; all text is rendered through `dom.js`.

### Tests
```bash
npm install
npm test                       # 53 unit tests (including 15 offline tests + adversarial verifier + state flow + storage)
npm run vectors:offline        # regenerate test/offline_vectors.json from the Python reference (needs PYTHONPATH=..)
npm run build                  # -> dist/
node test/offline_e2e.mjs <node-api> <miner-wallet.json> <repo-root>   # real local testnet: open vault, proof, offline note (62 AULN1 frames, out-of-order/corrupted/duplicate/foreign) and voucher serialized and reassembled without camera, verify, claim + balances
```
`test/offline_vectors.json` is generated by `test/gen_offline_vectors.py` from the Python reference and covers binary
voucher/note formats, PoA and PoW proofs, chain replay/proof construction, verifier results (software/hardware/voucher) and
attestation. `test/offline_e2e.mjs` was executed against `scripts/run_local_testnet.py` (PoW) successfully.

### Honest limits / notes for the CHANGELOG
- **No real hardware attestation.** Simulated attestation verification is ported and tested, but the UI configures no
trusted roots by default, so every hop is software level (depth 1 / no fixed value cap: bounded by the vault slot's value). Receiver policy still allows an explicit value cap; raising limits increases risk.
- **No NFC/BLE**; transport is animated QR frames, camera, clipboard or `.txt` file. The camera scanner logs structured events with tag `[AulnOffline]` in the browser console and in the scan dialog (progress, duplicates, rejection/CRC reason, timeout).
- **Proof construction needs online preparation.** The wallet asks the node for each slot proof
(`GET /api/vault/<id>/proof/<slot>?confirmations=<k>`) and verifies it locally before caching; block replay
(`/api/block/<height>`) remains only as a fallback for chains up to 5,000 blocks when that endpoint fails. After a vault
state change, refresh proofs while online. The node returns `400` for a vault not yet deep enough and `404` for an
unknown vault/slot; neither is cached.
- **PoW checkpoint trust (AULN-001).** PoW proofs require an explicit target from a trusted node or a trusted anchor; a target equal to `pow_limit` without an anchor is rejected. The wallet records the anchor/target from the node status while online (`observeAnchor`/`observeTarget`) and persists them; a first-time receiver with neither still rejects the proof. This matches the backend's documented SPV assumption.
- Offline keys are derived from the wallet seed (no separate secure hardware); `localStorage` stores only non-secret
records (vault ids, proofs, receipts, journal, seen memory, policy), never private keys. If localStorage is wiped,
receipts/journal are lost, though vaults can be rediscovered from the chain and refunded with the wallet address.
- Claim rejection classification (`EXPIRED`, `CONFLICT_REJECTED`, `LOSS`, `COMPENSATED`) is heuristic based on the node
error/state; on-chain settlement remains the source of truth.
- Offline receipts never count toward confirmed balance; confirmed claims appear in the normal on-chain balance after Refresh.
- `dist/` was rebuilt with the offline bundle (53 tests pass; offline e2e against local PoW testnet passes).
