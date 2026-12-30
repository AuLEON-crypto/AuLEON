# AuLEØN Security Audit Report

**Target:** `auleon-chain-auln-offline_459f1388.zip` (AuLEØN 0.3.1, protocol v3)  
**Audit date:** 25–26 December 2026  
**Audit type:** Independent, reproducible, AI-assisted source audit (CREAO worker)  
**Classification:** Public testnet software; no production funds should be at risk. This is **not** a formal certification and provides **no guarantee** that vulnerabilities are absent.

---

## Executive Summary

This audit examined the original AuLEØN archive (not the later `work/auleon` tree) across the Python node/consensus/offline/API code, the JavaScript/PWA web wallet, and the Kotlin Android wallet source. The existing Python test suite passes (**546 passed, 1 skipped**; the skipped localnet smoke test passes separately: **1 passed**), the web-wallet test suite passes (**53/53**), and the 20 new security tests written for this audit pass. No production code was modified.

The audit found **13 findings**: **1 High, 6 Medium, 4 Low, 2 Informational**. **Retest update (2026-12-26):** the 11 code-fixable findings (AULN-001..011) were fixed in the corrected release and retested; AULN-012 was documented as an accepted Android limitation (no SDK available to build/test a change); AULN-013 is documentation-only. See §Retest Results (Post-Fix). The High finding is the PoW offline-proof trust model: a receiver that has not recorded a real difficulty target accepts any internally linked PoW header chain whose hashes meet the network's easiest `pow_limit`; the shipped Python/JS/Android clients never call `observe_target`, and the checkpoint is not anchored to genesis or a previously trusted block hash. A forged vault state can therefore be presented offline. Several Medium findings affect node availability and key handling (P2P hostname SSRF, unbounded `peer.known`/orphan storage, timestamp-only difficulty adjustment, a supply-cap reward inconsistency, and a recovery key passed on the CLI). Most core controls held: UTXO double-spend and replay rejection, strict transaction/block parsing, canonical binary codec, ML-DSA-44 signature checks, vault/note conservation and R1–R9 compensation limits, deadline handling, reorg undo, and API input bounds.

Several weaknesses are already documented by the project (simulated hardware attestation, offline double-spend not preventable, R2 using the slot cap rather than per-note value, no P2P transport encryption, SPV cost of PoW proofs). They are reported as informational/limitations, not as newly discovered vulnerabilities. **No fixes were applied or retested during this audit**; remediation is proposed in §Recommendations.

---

## Project Architecture

AuLEØN is a UTXO blockchain with a single Python package (`auleon/`) and two wallet clients:

- **Consensus:** `ProofOfAuthority` (PoA, testnet/devnet; fixed authority list, round-robin producer) and `ProofOfWork` (PoW, public network; SHA-256 header hash, target derived from history, heaviest-accumulated-work chain selection, 4× retarget clamp, coinbase maturity). Blocks contain a coinbase, transfers, and vault operations; each header commits to a Merkle root and a vault-registry `state_root`.
- **Ledger/state:** `UTXOSet` with undo records; `VaultRegistry` for offline vaults; `Ledger` validates and applies `transfer`, `vault_open`, `voucher_claim`, `note_claim`, and `vault_refund`. Reorganizations undo and reapply blocks atomically.
- **Offline payments:** A1 vault proofs/checkpoints (`offline/proofs.py`), A2 transferable notes and offline verifier (`offline/note.py`, `offline/verifier.py`), A3 on-chain settlement (`vaults.py` + `exposure.py`), A4 reconciliation (`wallet/reconcile.py`). Vouchers are signed binary promises; notes are chained offline transactions with conservation and key commitments.
- **Cryptography:** ML-DSA-44 (FIPS 204) for transactions, PoA blocks, vault device/slot keys, vouchers, notes, and simulated attestation; SHA-256 for hashes/PoW; scrypt + AES-256-GCM for keystores. No classical signature scheme remains in the protocol.
- **Network:** asyncio TCP P2P with length-prefixed JSON messages, version handshake binding `chain_id`/genesis, address book with network groups, rate limits, misbehavior bans, and optional binary transaction messages (`txb`).
- **API/storage:** minimal HTTP/JSON API (read routes plus `POST /api/tx` JSON/binary); SQLite block storage that revalidates the chain on load; optional TLS.
- **Wallets:** browser PWA (vanilla JS, `@noble` hashes/post-quantum, localStorage encrypted seed, service worker app shell, QR/animated-frame offline transport) and Android (Kotlin, Android Keystore AES-GCM, Compose UI, NFC/BLE/QR transports, offline store).

**Trust boundaries:** the node API and P2P are unauthenticated; wallets trust a user-selected node for chain data but verify signatures/proofs locally; offline receivers trust a checkpoint subject to the proof rules and receiver policy; hardware attestation is simulated.

---

## Audit Scope

**In scope (analysed from the original zip):**

1. Blockchain architecture and PoA/PoW consensus.
2. Proof-of-Work and mining implementation.
3. UTXO model and transaction validation.
4. Block validation, difficulty adjustment, reward issuance.
5. Double-spend prevention online and offline.
6. ML-DSA-44 implementation and use.
7. Offline payments: vaults, vouchers, notes, animated QR.
8. Offline reconciliation and on-chain settlement (`voucher_claim`, `note_claim`, `vault_refund`).
9. Web and Android wallet security.
10. Private-key generation, storage, backup and recovery.
11. P2P network and node synchronization.
12. HTTP API security and input validation.

**Out of scope / not fully exercised:** Android compilation/runtime (no Java/Android SDK in the environment), real secure hardware/StrongBox attestation, side-channel/fault attacks, formal cryptographic proofs, economic/game-theoretic analysis of parameters, live attacks on public nodes, and third-party library internals (`cryptography`, `@noble/*`, BouncyCastle). The repository `https://github.com/AuLEON-crypto/AuLEON` was reachable; its `main` HEAD `d7d92969efa85b2683ef4403738e2c147c39a324` matched the sampled original files. The audit target itself has no `.git` metadata.

---

## Methodology

The full methodology, commands, hashes and environment are in `AuLEON_Audit_Methodology.md`; detailed test records are in `AuLEON_Audit_Test_Results.md`.

The audit combined: (a) line-by-line review of consensus-critical Python and offline modules; (b) targeted review of web-wallet cryptography/storage/verifier/transport and Android key storage/verifier; (c) threat modelling around replay, double-spend, malformed input, resource exhaustion and offline proof forgery; (d) execution of the existing suites; and (e) 20 new independent security tests placed in `work/audit/test_security_audit.py` (outside the production tree). Tests were written to confirm both controls that hold and suspected defects. No production file was edited. The original zip was extracted to `work/audit/auleon-chain`; `work/auleon/auleon-chain` was not used. A post-hoc comparison with `files/auleon-chain-auln-offline-corrigido.zip` showed differences only in Android UI/QR files, not in the Python consensus code; all findings were verified against the original zip.

---

## Consensus and PoW Analysis

**PoA:** Fixed authorities, round-robin producer `(height-1) mod n`, block signature over `AULN-BLOCK-SIG-V3 || block.hash`. This is intentionally centralised for testnet; it has no finality guarantee beyond the authority signature. Authority list/keys are genesis parameters; an empty authority list is not rejected by `ChainParams` but makes block production impossible.

**PoW:** Header hash is SHA-256 of canonical JSON with domain `AULN-BLOCK-HEADER-V3`; target is not in the header and is derived from history. `next_target` retargets every `pow_retarget_interval` blocks using `prev.timestamp - ancestor(prev, interval-1).timestamp`, clamped to 1/4–4×, bounded by `pow_limit`. Chain selection uses accumulated work `(1<<256)//(target+1)`, not length. Coinbase maturity is enforced via a per-outpoint height map with undo. Duplicate txids are rejected before Merkle validation (mitigating odd-leaf duplication ambiguity). Blocks are validated statelessly (format, Merkle, consensus, time) before state connection; a failed tip extension is dropped; a failed reorg restores the old chain and marks the bad branch invalid.

**Strengths:** target derivation prevents a miner from declaring its own difficulty; work-based fork choice; integer supply cap enforced after coinbase; state root committed per block; reorg undo tested; PoW block producer/signature must be empty; nonce range checked.

**Weaknesses found:**
- **Timestamp-only difficulty (AULN-003):** `_accept_stateless` only requires `block.timestamp > parent.timestamp`; there is no median-time-past or lower bound relative to real time, and retarget uses raw timestamps. A miner can choose timestamp spacing (within `max_future_drift`) to influence the target; the test demonstrates a 4× easing after a slow window. Public `netgen` uses 60 s blocks and 7,200 s drift, which limits one-step easing, but does not remove the manipulation surface, especially for other parameter sets or stalled chains.
- **Reward inconsistency at the supply cap (AULN-004):** `create_block` computes `max_reward()` **after** applying transactions (when fees have reduced total supply), then adds fees; `_connect_active` computes the allowed coinbase from `supply_before` and adds fees. At/near `max_supply` an honest producer can create a coinbase that its own validation rejects (test: coinbase claims `2*fee`, allowed `fee`). No inflation results, but mining liveness fails at the cap.
- **Coinbase policy bypass (AULN-011):** `validate_coinbase` does not enforce `max_tx_outputs`/`max_tx_size`; a coinbase with 300 outputs is accepted although `max_tx_outputs` is 256. No inflation, but consensus policy is inconsistent.
- **PoW offline proof trust (AULN-001, cross-reference Offline Payment Security):** checkpoint header chains are self-contained; first header `prev_hash`/height are not anchored to genesis or a known block, and default target is `pow_limit`.

---

## UTXO and Transaction Security

The UTXO model keys outputs by `(txid, index)`. `validate_transaction` rejects coinbase misuse, wrong kind/version/chain, oversized inputs/outputs, duplicate inputs, missing/non-owner keys, invalid ML-DSA signatures, coin creation, and fees below `max(min_fee, min_fee_per_byte × size)`. `Transaction.from_dict` is strict about field sets and hex lengths; `txcodec` re-encodes decoded bytes and rejects non-canonical encodings, trailing data, non-minimal varints, oversized counts and excessive nesting. `Ledger.check` adds a duplicate-outpoint guard before applying, and `Mempool` rejects conflicts and revalidates on chain updates. The tests confirmed rejection of malformed fields, zero/negative/bool outputs, bad addresses, duplicate inputs, invalid signatures, replay and online double-spend.

**Findings:** AULN-004 (reward), AULN-007 (`voucher_claim` does not call `_check_outputs`; with `min_voucher < min_fee` a negative/zero claim output can pass validation), AULN-011 (coinbase output limit). `validate_vault_open` correctly calls `_check_outputs` and enforces `locked`/fee; `validate_note_claim` has a positive floor via `max(min_voucher, min_fee+1)`. Claims and refunds have fixed outputs, so a relayer cannot redirect funds.

---

## Cryptographic Security

- **ML-DSA-44:** Python uses `cryptography` 50.0.2 `MLDSA44PrivateKey.from_seed_bytes`; public keys are 1,312 bytes, signatures 2,420 bytes. `verify_signature` checks lengths and catches `InvalidSignature`/`ValueError`. Domain separation is used for transactions (`AULN-TX-SIGN-V3`), PoA blocks, vault proof-of-possession, vouchers, notes, attestations and hashes. The transaction txid excludes signatures (no signature malleability); the voucher identity hash covers only the signed body; note txids exclude signatures/public keys. Addresses commit to the full 256-bit SHA-256 hash with scheme byte and checksum.
- **Key derivation:** 32-byte seed → ML-DSA key; HD derivation uses HKDF-SHA256 with distinct `AULN-HD-V1/` and `AULN-OFFLINE-V1/` domains. Recovery keys encode seed + 4-byte checksum in base32 with canonical-form checks.
- **Keystores:** Python uses scrypt (default N=2^17, r=8, p=1) + AES-256-GCM with address/public-key consistency checks and KDF parameter bounds (N≤2^18); web uses scrypt N=2^16 + AES-GCM with AAD and bounds; Android uses AES-256-GCM under a non-exportable Android Keystore key (StrongBox when available), `allowBackup=false` and backup extraction exclusions.
- **Limits:** ML-DSA-44 is NIST category 2; `@noble/post-quantum` 0.7.1 is unaudited; Python/JS/Kotlin are not constant-time guarantees; seeds are not zeroised in memory; real hardware attestation is simulated; public keys are revealed when first spent. No classical signature code remains.

**Findings:** AULN-008 (recovery key in CLI argv), AULN-012 (Android Keystore key not bound to user authentication; app-level biometric gate). No cryptographic primitive break was found; side channels/fault attacks were not tested.

---

## Offline Payment Security

The offline model is: `vault_open` locks slot cap + collateral and registers a device key (and optional per-slot key commitments); `voucher_claim` pays a signed voucher at most once per slot and compensates conflicting vouchers from collateral under R1–R9; `note_claim` verifies a chain of signed offline transactions from the slot root to an address leaf, records spent notes, and compensates conflicting branches; `vault_refund` returns remaining deposit (and collateral unless fraud, where remaining collateral is burned) after `expires_height + claim_window`. Receipts are always `RECEIVED_OFFLINE` until settled. The verifier checks proof, vault/slot state, network/vault binding, conservation, owner commitments, signatures, leaf ownership, request id, depth/level policy, deadline margin and local seen-note memory.

**Controls confirmed by tests:** exact conservation, slot paid-once, conflicting voucher/note compensation, R1/R2/R3/R4/R8/R9 limits, duplicate leaf/voucher rejection, deadline boundary, fraud burn/refund, cross-network voucher and note-chain rejection, duplicate slot-key rejection, local seen-note double-spend detection, and reorg/state-root consistency.

**Findings and limits:**
- **AULN-001 (High):** PoW vault proofs are not anchored to genesis or a previously trusted checkpoint; any internally linked header chain with `hash <= max_target` is accepted. The default `max_target` is the network's `pow_limit` (the easiest target), and the shipped Python/JS/Android clients never call `CheckpointStore.observe_target`. With the default `pow_limit = f*64`, a fabricated header chain requires zero work; the audit test builds a fake vault state and gets it accepted. The documented SPV cost is `k+1` blocks at the receiver's target, but without an anchor an attacker can start at any height and need not compete with the real chain.
- **AULN-007 (Low):** voucher-claim output validation gap under non-default parameters (see Findings).
- **Documented limits (AULN-013):** offline double-spend is not prevented, only bounded/compensated; hardware attestation/single-use keys are simulated; R2 uses the slot cap as the compensation ceiling rather than per-note value; a first-time receiver can accept an old checkpoint; PoA receivers trust the authority; no fraud-device list in checkpoints.

---

## Wallet Security

**Web wallet:** strict CSP (`default-src 'none'`, self scripts/styles, no inline), DOM built with text nodes (no `innerHTML`), encrypted seed only in localStorage, seed in memory only while unlocked, 5-minute idle lock, node URL policy (https anywhere; http only localhost/private IP), service worker caches only same-origin app shell, QR/animated-frame transport is transport-only and verified by the offline verifier, offline keys domain-separated from online HD keys. The 53 web tests passed (keystore round-trip/tampering/fresh salt+IV, storage, API retries, QR, offline vectors, frames). Finding **AULN-010**: CSP lacks `frame-ancestors` (and the static app does not set `X-Frame-Options`), allowing clickjacking of an unlocked wallet.

**Android:** non-exportable Keystore AES-GCM key (StrongBox fallback), `allowBackup=false`, data-extraction exclusions, `FLAG_SECURE` in release builds, biometric/device-credential gate before send/recovery-key display, HTTPS or private-IP HTTP node policy, non-secret offline records, offline verifier mirrors the Python rules. Finding **AULN-012**: the Keystore key is not generated with `setUserAuthenticationRequired(true)` and the app-level gate is skipped when no secure lock screen/biometric is available. The Android project was **not compiled or run** (no Java/Android SDK); the original manifest also lacks the `CAMERA` permission used by the QR scanner (functional, not a security finding; the later corrected archive adds it).

**Recovery/key handling:** finding **AULN-008**: `auleon.cli recover <key>` accepts the recovery key as a positional command-line argument, exposing it in shell history, process listings and audit logs; `create` also prints it to stdout (expected, but terminal scrollback should be treated as sensitive).

---

## P2P Network Security

The P2P layer has a version handshake binding `chain_id` and genesis hash, per-type and global rate limits, message size caps, misbehavior scoring/bans, handshake deadline, connection limits (total, per-IP, per-group, pending), inbound connection rate limits, handshake-failure strikes, address-table bounds per group/source group, public-peer-to-private-address filtering, anchor peers, and bounded ban/strike tables. These are meaningful hardening measures and the existing network tests pass.

**Findings:**
- **AULN-002 (Medium):** hostname entries bypass the private-address filter. `may_learn` returns `True` whenever `_ip(addr[0]) is None` (hostnames), so a public peer can advertise `localhost:<port>` or an attacker-controlled hostname resolving to a private IP; `AddrBook.add` accepts it and `_pick_candidates` will dial it. This contradicts the stated “public peers cannot make us dial private addresses” defence and enables TCP probing of the operator's LAN/loopback services (limited to the AuLEØN version message once connected).
- **AULN-005 (Medium):** `peer.known` is unbounded. `_on_inv` adds every string from `blocks`/`txs` (not just 64-hex hashes) to the set; the only clear is in `broadcast_inv` when the node broadcasts. A peer can send 1,000 strings per `inv` (rate-limited to ~30/s) and grow memory indefinitely; the audit test adds 60,000 entries with no cap.
- **AULN-006 (Medium):** orphan blocks are stored before stateless validation and only count-bounded (`MAX_ORPHANS=100`), with no byte cap. Each block can be up to the P2P message limit (4 MiB) / block limit (3 MB); on a 1.9 GiB sandbox, 100 such blocks are a substantial memory DoS. The test stores an orphan whose transactions exceed `max_block_bytes`.
- No transport encryption or peer authentication (documented); eclipse is mitigated but not eliminated; `blocks` messages lack a per-type rate limit/`MAX_BY_TYPE` entry (additional low-level CPU/bandwidth exposure, not separately scored).

---

## Vulnerability Findings

| ID | Severity | Component | Summary | Original status | Retest status |
|---|---|---|---|---|---|
| AULN-001 | **High** | `auleon/offline/proofs.py`, web/Android verifiers | PoW vault proofs not anchored; default target `pow_limit`; clients never call `observe_target` | Confirmed by test | **Fixed and retested** |
| AULN-002 | Medium | `auleon/network/addrbook.py`, `p2p.py` | Public peer can make node dial private hostname (SSRF) | Confirmed by test | **Fixed and retested** |
| AULN-003 | Medium | `auleon/blockchain/chain.py`, `consensus/pow.py` | Timestamp-only difficulty; no median-time-past/lower bound | Confirmed by test | **Fixed and retested** |
| AULN-004 | Medium | `auleon/blockchain/chain.py` | `create_block` reward differs from validation at supply cap | Confirmed by test | **Fixed and retested** |
| AULN-005 | Medium | `auleon/network/p2p.py` | Unbounded `peer.known` memory via `inv` | Confirmed by test | **Fixed and retested** |
| AULN-006 | Medium | `auleon/node/node.py` | Orphan pool has no byte/size bound; accepts oversized blocks | Confirmed by test | **Fixed and retested** |
| AULN-007 | Low | `auleon/blockchain/validation.py` | `voucher_claim` skips `_check_outputs`; negative/zero output if `min_voucher < min_fee` | Confirmed by test | **Fixed and retested** |
| AULN-008 | Medium | `auleon/cli.py` | Recovery key passed as CLI argument | Code review | **Fixed and retested** |
| AULN-009 | Low | `auleon/api/server.py` | CORS `*` and no auth on local API | Confirmed by test/header | **Fixed and retested** |
| AULN-010 | Low | `web-wallet/src/index.html` | CSP lacks `frame-ancestors`; clickjacking | Code review | **Fixed and retested** |
| AULN-011 | Low | `auleon/blockchain/validation.py` | Coinbase bypasses `max_tx_outputs` | Confirmed by test | **Fixed and retested** |
| AULN-012 | Info | Android `SecureStore.kt`, `WalletApp.kt` | Keystore key not user-auth-bound; gate skipped without lock screen | Code review | **Not fixed — documented limitation** |
| AULN-013 | Info | docs/code | Documented security assumptions confirmed (simulated hardware, offline double-spend, R2, SPV, no P2P encryption) | Documented | Documented (no code change) |

### AULN-001 — High — PoW offline proofs accept forged state at default target

- **Component/files:** `auleon/offline/proofs.py:113-146, 287-315`; `web-wallet/src/core/offline_proofs.js:231-285, 340-356`; `web-wallet/README.md:134-135`; Android `Proofs.kt` (`verifyPowCheckpoint`, `CheckpointStore`).
- **Evidence:** `verify_pow_checkpoint` checks only `hash <= target`, height increments, `prev_hash` linkage and timestamps. The first header's `prev_hash` and height are not tied to genesis or a known block; `max_target` defaults to `pow_limit` (`target = limit if max_target is None`). `CheckpointStore.observe_target` exists but is never called by the Python, web or Android wallet flows. Test `test_forged_pow_checkpoint_is_accepted_at_default_pow_limit` constructs a fake vault state and 7 linked headers at height 1000 with `nonce=0`; `verify_vault_proof` accepts it with default parameters and rejects it only when a tight `pow_max_target=1` is supplied.
- **Impact:** A payer can present an offline payment backed by a fabricated vault registry (e.g., a free slot with a large cap) and a forged checkpoint; a receiver using default settings cannot distinguish it from the real chain. This can enable theft of goods/services or double-spend; the attack cost is `k+1` blocks at `max_target`, which is trivial when `pow_limit` is the default/easy target.
- **Reproduction:** run the test above; or call `P.verify_vault_proof(fake_proof, pow_params(pow_limit="f"*64), ProofOfWork(), pow_confirmations=6)`.
- **Fix:** anchor the state header to genesis or a previously trusted checkpoint hash; require the header chain to carry cumulative work consistent with the network; make `pow_max_target` mandatory for PoW (fail closed if unset); have clients refresh it from a trusted node and persist it; reject arbitrary starting heights; document the receiver value cap.
- **Retest:** not performed (production unmodified); the new regression test remains.

### AULN-002 — Medium — Hostname SSRF / private-dial bypass

- **Component/files:** `auleon/network/addrbook.py:119-123, 149-164`; `auleon/network/p2p.py:356-380, 606-618`.
- **Evidence:** `may_learn` returns `True` when `_ip(addr[0]) is None`; `AddrBook.add(("localhost", 8080), "8.8.8.8", 0)` returns `True`; `P2P._pick_candidates` returns it; `_on_addr` feeds peer-supplied strings through `parse_hostport` and `book.add`. Test `test_public_peer_can_make_node_dial_private_hostname` confirms both facts; an IP literal `127.0.0.1` is correctly rejected.
- **Impact:** a remote peer can make the node open TCP connections to loopback/LAN hostnames, probe internal ports, and potentially interact with another local AuLEØN P2P service; contradicts the documented SSRF/eclipse defence.
- **Reproduction:** run the test; or add a hostname via `addr` message from a public peer and observe `_pick_candidates`.
- **Fix:** resolve hostnames before admission and apply `is_routable`/private checks to every resolved address; reject hostnames learned from untrusted peers (or require DNS results to be globally routable and pin/verify at connect time); never relay hostnames to public peers; apply `may_learn` to resolved IPs.
- **Retest:** not performed.

### AULN-003 — Medium — Timestamp-only difficulty adjustment (time-warp surface)

- **Component/files:** `auleon/blockchain/chain.py:303-315`; `auleon/consensus/pow.py:44-60`.
- **Evidence:** `_accept_stateless` enforces only `block.timestamp > parent.timestamp`; `next_target` uses raw `prev.timestamp - first.timestamp` with 4× clamp. Test `test_pow_difficulty_responds_to_miner_chosen_timestamps` mines fast blocks (difficulty rises), then slow-timestamp blocks (target eases 4×), and accepts a timestamp 100 s in the future within `max_future_drift`.
- **Impact:** a miner can influence difficulty by choosing timestamps, potentially lowering difficulty after a window or biasing retargets; on public 60 s/7,200 s parameters one-step easing is bounded, but no median-time-past makes the consensus rule dependent on miner-controlled time. This is a known deferred item in `docs/audit-phase0.md`.
- **Reproduction:** run the test.
- **Fix:** require timestamps greater than the median of the previous N blocks (e.g., 11) and within a tight bound of node time; use median-time-past in retarget; consider a rolling-window difficulty algorithm; document the residual.
- **Retest:** not performed.

### AULN-004 — Medium — `create_block` reward disagrees with validation at the supply cap

- **Component/files:** `auleon/blockchain/chain.py:229-264` vs `338-346`.
- **Evidence:** `create_block` applies candidate transactions, then calls `max_reward(height)` (supply already reduced by fees) and adds `fees`; `_connect_active` computes `allowed = min(reward_at, max_supply - supply_before) + fees`. With genesis allocation equal to `max_supply` and a fee-paying transaction, the producer creates a coinbase of `2*fee` while validation allows `fee`; `chain.add_block` raises “coinbase claims more than reward + fees”. Test `test_create_block_reward_disagrees_with_validation_at_supply_cap`.
- **Impact:** near/at the supply cap, an honest miner's block is rejected by its own node (mining liveness failure); no inflation because validation remains deterministic and rejects.
- **Reproduction:** run the test.
- **Fix:** compute the producer reward from the same pre-transaction supply and fee formula as validation, or validate using the producer's formula; add a boundary test at `max_supply` with fees and zero remaining supply.
- **Retest:** not performed.

### AULN-005 — Medium — Unbounded `peer.known` memory growth

- **Component/files:** `auleon/network/p2p.py:689-700` (clear only at `746-747` in `broadcast_inv`).
- **Evidence:** `_on_inv` adds every string in `blocks`/`txs` to `peer.known` without length/hex validation or cap. Test `test_peer_known_set_grows_without_cap_on_inv` adds 60×1,000 hashes and observes 60,000 entries; no bound is reached. Per-type `inv` rate limit is 30/s sustained/150 burst, so a single peer can add tens of thousands of entries per second.
- **Impact:** memory exhaustion / node DoS by one connected peer; also repeated `getdata` traffic for 64-hex hashes.
- **Reproduction:** run the test; or send repeated `inv` messages with 1,000 distinct strings.
- **Fix:** cap `peer.known` (LRU or clear at a lower threshold), validate entries as 64-hex before adding, reject/drop non-hash strings, bound per-peer and global sets, and rate-limit `inv` more tightly.
- **Retest:** not performed.

### AULN-006 — Medium — Orphan pool accepts oversized, unvalidated blocks

- **Component/files:** `auleon/node/node.py:27, 134-146`; `auleon/blockchain/chain.py:275-284`.
- **Evidence:** `Node.accept_block` catches `OrphanBlock` (parent unknown) and stores the full `Block` in `_orphans`; `Chain.add_block` raises `OrphanBlock` before `_accept_stateless`, so block-size/format limits are not applied. `MAX_ORPHANS` is a count (100), not bytes. Test `test_orphan_pool_accepts_oversized_block` builds a 10-transaction block exceeding `max_block_bytes=4000` and confirms it is stored.
- **Impact:** memory DoS: up to 100 blocks × up to ~3–4 MiB ≈ 300–400 MiB, plus parsing CPU; on the 1.9 GiB test host this is significant. Similar unbounded side-branch storage exists in `_index_by_hash` for PoW blocks (not separately tested).
- **Reproduction:** run the test.
- **Fix:** run stateless size/format/merkle/tx-count checks before orphan admission; cap total orphan bytes and evict by bytes; rate-limit orphan requests; consider pruning old side branches.
- **Retest:** not performed.

### AULN-007 — Low — `voucher_claim` output validation gap under non-default `min_voucher`

- **Component/files:** `auleon/blockchain/validation.py:114-127`; `auleon/blockchain/params.py:33, 85-86`; `auleon/blockchain/vaults.py` `plan_claim`.
- **Evidence:** `validate_voucher_claim` compares the output to `TxOutput(plan.payout - min_fee, receiver)` but never calls `_check_outputs`. With `min_voucher=1` and `min_fee=1000`, a voucher of 1 unit produces output value `-999`; `chain.check_transaction` accepts it (test `test_voucher_claim_accepts_negative_output_when_min_voucher_below_min_fee`). Default `min_voucher=0` maps to `10*min_fee`, so default networks are not affected.
- **Impact:** non-default/custom networks can create negative-value UTXOs and supply-accounting anomalies; negative outputs are unspendable but corrupt state; a zero-value claim can occupy a slot. Requires a network configured with `min_voucher < min_fee` (or `min_fee=0` and zero-value voucher).
- **Reproduction:** run the test.
- **Fix:** call `_check_outputs` for all claim types and enforce `plan.payout >= min_fee + 1` in `plan_claim` (or `min_voucher_value = max(min_voucher, min_fee+1)`), and add a parameter-invariant check `min_voucher == 0 or min_voucher > min_fee`.
- **Retest:** not performed.

### AULN-008 — Medium — Recovery key exposed on the command line

- **Component/files:** `auleon/cli.py:4, 89, 98-104`.
- **Evidence:** `r = sub.add_parser("recover"); r.add_argument("key")` and `HDWallet.from_recovery_key(a.key)`; the usage string documents `recover <key>`. Any local user/process can read `/proc/<pid>/cmdline`, shell history or process accounting.
- **Impact:** theft of the master seed/recovery key, hence all funds and offline keys; also leaks into logs/CI if scripted.
- **Reproduction:** run `python -m auleon.cli recover <aulnk1-...> --wallet w.json` and inspect shell history or process list.
- **Fix:** accept the key via `getpass.getpass()`, `AULEON_RECOVERY_KEY` environment variable, or stdin; never as argv; document safe handling; avoid echoing it.
- **Retest:** not performed.

### AULN-009 — Low — Local API has permissive CORS and no authentication

- **Component/files:** `auleon/api/server.py:195-206` (`Access-Control-Allow-Origin: *`).
- **Evidence:** every response includes `Access-Control-Allow-Origin: *`; there are no accounts/tokens. Test `test_api_input_validation_and_cors_headers` confirms the header on `GET /api/status`; the API defaults to `127.0.0.1:8080` but is reachable from any web page in the browser via localhost/DNS rebinding; simple cross-origin `POST` with `text/plain` can reach the JSON handler.
- **Impact:** privacy (any web page can read status/address/vault data if it knows identifiers) and CSRF-style transaction submission; no key theft because transactions must be signed; public exposure would amplify.
- **Reproduction:** `curl -i http://127.0.0.1:8080/api/status`; or the test.
- **Fix:** make CORS an explicit allowlist (or disable by default), require an origin/token for write routes, reject non-JSON content types, and document reverse-proxy/TLS deployment; keep localhost binding.
- **Retest:** not performed.

### AULN-010 — Low — Web wallet clickjacking protection missing

- **Component/files:** `web-wallet/src/index.html:6`.
- **Evidence:** the CSP has `default-src 'none'`, `script-src 'self'`, `base-uri 'none'`, `form-action 'none'`, but no `frame-ancestors`; the static server recipe does not add `X-Frame-Options`.
- **Impact:** a malicious site can frame the unlocked wallet and trick clicks (e.g., confirm send, reveal recovery key) — clickjacking; requires user interaction and an unlocked session.
- **Reproduction:** serve `dist/` and load it in an iframe from another origin; it renders because no frame-ancestors/XFO.
- **Fix:** add `frame-ancestors 'none'` to CSP and `X-Frame-Options: DENY` at the server/reverse proxy; consider `Cross-Origin-Opener-Policy`.
- **Retest:** not performed.

### AULN-011 — Low — Coinbase bypasses `max_tx_outputs`

- **Component/files:** `auleon/blockchain/validation.py:160-172`; `auleon/blockchain/transaction.py` (`MAX_OUTPUTS_PARSE`).
- **Evidence:** `validate_coinbase` calls `_check_outputs` but not the `max_tx_outputs`/`max_tx_size` checks in `_common`; test `test_coinbase_can_exceed_max_tx_outputs` builds a coinbase with 300 outputs (> default 256) and the block is accepted.
- **Impact:** consensus policy bypass and larger coinbase; no inflation; may complicate fee/reward accounting and block-size assumptions.
- **Reproduction:** run the test.
- **Fix:** apply the same `max_tx_outputs`/`max_tx_size` limits to the coinbase transaction.
- **Retest:** not performed.

### AULN-012 — Informational — Android Keystore key not user-auth-bound

- **Component/files:** `android-wallet/.../store/SecureStore.kt:99-109`; `ui/WalletApp.kt:96-101`.
- **Evidence:** `KeyGenParameterSpec` sets GCM/padding/key size/StrongBox but not `setUserAuthenticationRequired(true)`; `gated()` skips biometrics when `!vm.requireAuth || !Auth.available(act)`. `allowBackup=false`, extraction rules and `FLAG_SECURE` (release) are present.
- **Impact:** a device-access attacker who can run the app/unlock the device may use the seed without a user-auth-bound Keystore key; documented honest limit (“does not protect against rooted device + malicious app”). Not a remote vulnerability.
- **Fix:** where supported, require user authentication for the Keystore key and use `setUserAuthenticationParameters`; treat lack of secure lock screen as a warning; keep app-level gate as defence in depth.
- **Retest:** not performed; Android runtime not tested.

### AULN-013 — Informational — Documented assumptions confirmed

- **Components:** `docs/security-assumptions.md`, `docs/offline-chained-payments.md`, `docs/audit-phase0.md`, `docs/red-team-report.md`.
- **Evidence:** hardware attestation and single-use keys are simulated (`offline/hardware_sim.py`); offline double-spend is not prevented (collateral/limits only); R2 uses `slot.cap` as the ceiling (`exposure.py` docstring and `offline-chained-payments.md`); PoW checkpoint cost is `k+1` blocks at `max_target`; P2P transport is plaintext/unauthenticated; ML-DSA-44 is category 2; old-checkpoint replay is possible for a first-time receiver; no fraud-device list in checkpoints.
- **Impact:** residual risk is material for real-value use; appropriate for a testnet. These are not new findings and should remain explicit in any production claim.
- **Fix:** maintain documentation; do not market as production-ready until external audit, real hardware attestation and calibrated parameters exist.
- **Retest:** not applicable.

---

## Test Results

**Executed (full logs in `AuLEON_Audit_Test_Results.md`):**

| Command | Result |
|---|---|
| `python3 -m pytest -q` (extracted original tree) | **546 passed, 1 skipped** in 109.21 s; skipped = `tests/test_localnet_smoke.py` (requires `AULEON_SMOKE=1`) |
| `AULEON_SMOKE=1 python3 -m pytest -q tests/test_localnet_smoke.py` | **1 passed** in 103.15 s (5-process local testnet smoke) |
| `node --test test/*.test.mjs` (web wallet in `/tmp/ww` copy after `npm ci`) | **53 passed, 0 failed** in 5.7 s |
| `PYTHONPATH=work/audit/auleon-chain python3 -m pytest -q work/audit/test_security_audit.py` | **20 passed, 0 failed** in 33.84 s |
| Android unit tests / build | **Not run** — no Java/Android SDK (`java: command not found`) |

The 20 new tests cover malformed transactions, online double-spend/replay, block mutation rejection, timestamp/difficulty manipulation, PoW reorg, vault compensation/R1–R9/deadline/refund, cross-network voucher/note replay, duplicate slot keys, local seen-note double-spend, PoW proof forgery, addrbook SSRF, supply-cap reward, orphan size, peer-known growth, coinbase output limit, binary codec hostile input, API validation/CORS, and R9 compensation limit. Tests that assert a defect (AULN-001/002/003/004/005/006/007/009/011) pass by confirming the defect exists; tests for controls pass by confirming rejection/acceptance as specified. Test-authoring mistakes encountered during development were corrected before the final run; no production code was modified.

---

## Retest Results (Post-Fix)

**Corrected release:** built from `uploads/auleon-chain-auln-offline-corrigido_5f1e2a67.zip` (the functional-fix archive with CAMERA permission, `launchOp/onOk`, quick offline send and scanner lock fix) plus the audit fixes below. Published archive: `auleon-chain-auln-offline-corrigido.zip`, SHA-256 `98b41e317b25e166a5a589cc9a007ac594bdf5c59482db92d475d7887dc135eb`. Production protocol formats are unchanged; PoW proof vectors gained an `anchor` field and tests pass target/anchor. No fixes were applied to the original audited archive; the corrected release is separate.

| ID | Retest status | Fix applied | Retest evidence |
|---|---|---|---|
| AULN-001 | **Fixed and retested** | `verify_pow_checkpoint` requires an explicit `max_target` or a trusted `anchor = (height, hash)`; a target equal to `pow_limit` is refused without an anchor; with an anchor the header chain must contain it or start right after it (`prev_hash`). `CheckpointStore.observe_anchor` added; Python verifier passes the anchor; JS/Android/Python clients record anchor and target from node status (`tip`, `height`, `next_target`) while online. | `tests/test_pow_vaults.py` (updated helper), `tests/test_vault_proof_api.py`, `tests/test_audit_regressions.py::test_auln001_*`; audit test `test_forged_pow_checkpoint_is_accepted_at_default_pow_limit` now asserts rejection of default/anchor-less proofs. Web tests pass with updated PoW vectors. |
| AULN-002 | **Fixed and retested** | `may_learn` rejects host names (only IP literals are learned from peers; explicit seeds/config may still be host names). Relay of host names to public peers removed. | `test_auln002_hostnames_are_not_learned_from_peers`; updated audit test `test_public_peer_cannot_make_node_dial_private_hostname`. |
| AULN-003 | **Fixed and retested** | `Chain.median_time_past` (median of up to 11 previous blocks) added; `_accept_stateless` requires `block.timestamp > median_time_past(parent)` (plus existing `max_future_drift`). | `test_auln003_median_time_past_rejects_old_timestamp`; full suite (including timestamp rules) passes. |
| AULN-004 | **Fixed and retested** | `create_block` computes the reward from `supply_before` (same formula as `_connect_active`), eliminating the supply-cap divergence. | `test_auln004_supply_cap_reward_matches_validation`; audit test now expects the block to be accepted at the cap. |
| AULN-005 | **Fixed and retested** | `Peer.remember` added: only 64-hex hashes, capped at `MAX_PEER_KNOWN = 50 000` (clears when full); used by `_on_inv`, `on_block_message`, `on_blocks_message`, `_on_tx_object` and `broadcast_inv`. | `test_auln005_peer_known_bounded_and_hex_only`; audit test updated to bounded behaviour. |
| AULN-006 | **Fixed and retested** | `Chain.check_orphan_stateless` validates tx count/size/Merkle/coinbase position before storing; `Node` caps orphan bytes at `MAX_ORPHAN_BYTES = 8 MiB` and evicts oldest entries; rejects oversized orphans. | `test_auln006_oversized_orphan_is_rejected`; audit test updated. |
| AULN-007 | **Fixed and retested** | `validate_voucher_claim` calls `_check_outputs` and requires `plan.payout > min_fee`, so a non-positive output is rejected even when `min_voucher < min_fee`. | `test_auln007_voucher_claim_requires_positive_output`; audit test updated. |
| AULN-008 | **Fixed and retested** | CLI `recover` accepts the key from `AULEON_RECOVERY_KEY` or a prompt; positional key remains for compatibility but prints a warning to stderr. Help/docstring updated. | `test_auln008_cli_recover_from_environment` (env path and legacy argv path with warning). |
| AULN-009 | **Fixed and retested** | API CORS default is localhost/127.0.0.1/[::1] origins only (echoed with `Vary: Origin`); no CORS header when no Origin or for other origins; `cors_origins` / `--api-cors-origin` opt-in (`*` restores old behaviour). | `test_auln009_cors_is_local_only_by_default`; API audit test updated. |
| AULN-010 | **Fixed and retested** | CSP in `web-wallet/src/index.html` adds `frame-ancestors 'none'`; `web-wallet/dist/` rebuilt (build `6e2e30f84d21`). | `test_auln010_csp_has_frame_ancestors` (checks `src` and `dist`); web suite 53/53. |
| AULN-011 | **Fixed and retested** | `validate_coinbase` enforces `max_tx_outputs` and `max_tx_size`. | `test_auln011_coinbase_respects_tx_output_limit`; audit test updated. |
| AULN-012 | **Not fixed — documented limitation** | Android Keystore key remains non-exportable but is not bound to a per-use user-authentication requirement; the app-level biometric/device-credential gate remains. No change was made because the environment has no Java/Android SDK to compile or test it; a change to `setUserAuthenticationRequired` requires UI/CryptoObject integration and device testing. Documented in `docs/security-assumptions.md` and `CHANGELOG.md`. | Static review only; Android tests not run (no SDK). |
| AULN-013 | Documented (no code change) | Limitations confirmed and restated in `docs/security-assumptions.md` (simulated hardware, offline double-spend, R2, PoW SPV, no P2P encryption, Android keystore). | Documentation review. |

**Test summary after fixes (all executed on the corrected tree):**

- Full Python suite (`python3 -m pytest -q`): **558 passed, 1 skipped** in 109.15 s (546 previous + 12 new regression tests). The skipped localnet smoke test was run separately: **1 passed** in 93.71 s.
- Web-wallet suite in a temporary copy after `npm ci`: **53 passed, 0 failed**; `dist/` rebuilt and copied back.
- Independent audit tests (`work/fix/test_security_audit.py`, updated for fixed behaviour): **20 passed, 0 failed**.
- Fresh-extraction verification of the published zip: **558 passed, 1 skipped** in 26.81 s.
- Android tests/build: **not run** (no Java/Android SDK); Kotlin changes (anchor support, `NodeStatus` tip/next_target, `CheckpointStore.observeAnchor`) were reviewed statically only.

**Residual risks after fixes:** Android runtime/StrongBox behaviour remains untested; `setUserAuthenticationRequired` is not enforced (AULN-012); PoW proof security still depends on the receiver refreshing its anchor/target while online (stale target/reorg limits remain); offline double-spend is still bounded/compensated rather than prevented; hardware attestation remains simulated; no independent external audit has been performed. The corrected release should still not be used with real funds.

---

## Recommendations

**Priority 0 (before any real-value or public PoW use):**
1. **Fix PoW offline proof trust (AULN-001):** anchor checkpoints to genesis/known block hash, require cumulative work, make `pow_max_target` mandatory, refresh it from a trusted node, and fail closed. Revisit SPV cost/value caps.
2. **Fix P2P hostname SSRF (AULN-002):** resolve and filter every resolved IP; do not dial hostnames learned from untrusted peers.
3. **Fix timestamp/difficulty (AULN-003):** median-time-past, tighter future/past bounds, and a documented retarget policy.
4. **Fix reward/supply cap (AULN-004):** one formula in producer and validator; boundary tests at `max_supply`.
5. **Fix memory DoS (AULN-005/006):** bound `peer.known` and orphan bytes; validate before admission; prune side branches.
6. **Remove recovery key from argv (AULN-008):** prompt/env/stdin only.

**Priority 1:**
7. Call `_check_outputs` in claim validation and enforce a positive claim floor (AULN-007); enforce `max_tx_outputs` on coinbase (AULN-011).
8. Restrict API CORS/auth (AULN-009); add `frame-ancestors`/`X-Frame-Options` to the web wallet (AULN-010).
9. Add `setUserAuthenticationRequired` to Android Keystore where supported (AULN-012).
10. Add regression tests for every finding; run the suite with mutation/fuzz coverage for `txcodec`, block/transaction parsing and offline proof formats.

**Priority 2:**
11. Commission an independent external audit of the Python consensus/offline code and the Android app; test on real devices and with real hardware attestation when available.
12. Calibrate collateral/window/cap parameters and publish a security model for PoW SPV value caps; add a fraud-device list/revocation design.
13. Review side-channel and memory-zeroisation properties; consider constant-time/secure-memory guidance and dependency pinning/audit for `@noble/post-quantum` and BouncyCastle.

---

## Limitations

- This is an **AI-assisted audit by a CREAO worker**, not a formal certification, not a manual human expert audit, and **no guarantee of absence of vulnerabilities** is made. The exact model identifier was not exposed to the worker; no model name is invented here.
- The **Android project was not compiled or run**; no Java/Android SDK/device was available. Android findings are from source review only; runtime behaviour, BouncyCastle edge cases and Compose UI flows are unverified.
- The web-wallet tests were run in a temporary copy (`/tmp/ww`) after `npm ci` because the extracted workspace had no `node_modules`; the source is unchanged. Browser/PWA runtime, service-worker update behaviour and camera scanning were not exercised in a real browser.
- No live public-network attack, no long-running chain, no hardware side-channel/fault testing, no formal verification, and no exhaustive line-by-line review of every JS/Kotlin file or third-party library.
- The original archive has no `.git`; the GitHub `main` commit `d7d92969efa85b2683ef4403738e2c147c39a324` was reachable and sampled files matched, but the archive may not be identical to every file at that commit. The later `files/auleon-chain-auln-offline-corrigido.zip` differs only in Android UI/QR files (post-hoc comparison) and was not used as the audit target.
- Some project-documented limitations are material and are not fixed here (simulated hardware attestation, offline double-spend not preventable, R2 slot-cap ceiling, PoW SPV cost, no P2P transport encryption, ML-DSA category 2, old-checkpoint replay for first-time receivers).
- PDF generation used WeasyPrint 70.0; no LaTeX was available/needed.

---

## Final Security Assessment

**Components examined successfully:** Python blockchain/ledger/UTXO/vaults/exposure/state-root, PoA/PoW consensus, transaction/codec, ML-DSA key handling and keystores, offline proofs/vouchers/notes/verifier/reconciliation, P2P/addrbook, HTTP API, SQLite storage, CLI, web-wallet crypto/storage/verifier/transport/UI source, Android key storage/verifier/source (static only).

**Passed the executed tests:** existing Python suite 546 passed + localnet smoke 1 passed; web 53 passed; 20 new security tests passed. Controls that held include malformed-input rejection, online double-spend/replay rejection, block mutation rejection, reorg undo, vault/note conservation and R1–R9 limits, deadline and refund/fraud rules, cross-network replay rejection, local seen-note double-spend detection, canonical binary codec, API size/input bounds, and basic P2P rate/connection limits.

**Vulnerabilities discovered:** 13 findings (1 High, 6 Medium, 4 Low, 2 Informational). The High finding is the PoW offline-proof anchoring/default-target issue (AULN-001); Medium findings cover SSRF, timestamp difficulty, supply-cap reward, unbounded peer/orphan memory, and CLI key exposure. Low findings cover voucher output validation under custom params, API CORS, clickjacking CSP and coinbase output limit.

**Fixed and retested (corrected release):** AULN-001, AULN-002, AULN-003, AULN-004, AULN-005, AULN-006, AULN-007, AULN-008, AULN-009, AULN-010 and AULN-011 are fixed and retested (see §Retest Results (Post-Fix)). AULN-012 remains an accepted, documented Android limitation because no Android SDK was available; AULN-013 is documentation-only. The corrected release passes 558 Python tests, 1 skipped (localnet smoke separately 1 passed), 53 web-wallet tests, 20 updated audit tests, and 558 tests from a fresh extraction of the published zip.

**Requires further investigation:** Android build/runtime and BouncyCastle behaviour; real hardware attestation/StrongBox; side channels and memory zeroisation; public-network difficulty/eclipse/DoS behaviour at scale; long-run chain and state-growth economics; formal verification of the offline exposure arithmetic; external human audit before any real-value use.

**Overall:** For a testnet prototype, the core transaction/UTXO/offline-accounting controls are unusually well tested and several hardening measures are present. In the corrected release the High and Medium code findings (AULN-001..006, AULN-008) and the Low findings (AULN-007/009/010/011) are fixed and retested; the remaining open items are the Android authentication binding (AULN-012, untestable here), the documented protocol limits (AULN-013), and the need for Android build/device testing and an independent external audit. AuLEØN should still **not** be used with real funds or described as production-ready or externally audited until those are completed.

*AI-assisted audit by CREAO worker. This report is not a formal certification and does not guarantee that no vulnerabilities exist.*
