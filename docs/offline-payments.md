# Offline payments in AuLEØN — specification and threat model (protocol v3)

Status (0.3.x): **consensus layer, vault proofs (PoA and PoW), the receiver's offline verifier and on-chain settlement are implemented and tested.**
**Simulated:** hardware attestation and the single-use secure key (`offline/hardware_sim.py`). **Not implemented:** real NFC/BLE/animated-QR transport,
real Android/Secure-Enclave attestation. Chained payments (notes) build on this document: `offline-chained-payments.md`. Security assumptions:
`security-assumptions.md`. What is real vs simulated, in one table: `architecture.md`.

> No digital signature, by itself, prevents whoever controls a key from signing two conflicting transfers while disconnected. This document does not
> promise absolute security: it separates what the protocol **guarantees**, what **depends on hardware** and what **remains as risk**.

## 1. Goal and non-goals
Goal: two people, both without internet, transfer AULN (QR, BLE or NFC), signing on the originating device, verifying on the destination, settling later on
the chain, with protection against reuse and explicit states.

Non-goals (design decisions):
- **No "level 0" as payment.** An ordinary signed transaction is never accepted as an offline *payment*: without a prior reservation on the chain the receiver
  cannot assess the double-spend risk. At most it is kept as a **pending receipt without guarantee**; it is never shown as "paid".
- **No central authority** (no mint, no server that registers tokens). Strong privacy (blind e-cash) is out of scope.
- Value received offline is never shown as confirmed balance; it may be passed on offline only through transferable notes, under the depth and value limits of
  `offline-chained-payments.md`.

## 2. Terminology
| Term | Meaning |
|---|---|
| Vault | Consensus state that locks value + collateral for offline payments |
| Slot | Unit of the vault; pays at most once with deposit value; has a value cap |
| Device key `D` | ML-DSA-44 key that signs vouchers (vaults without slot keys); may live in hardware |
| Slot key | Per-slot ML-DSA-44 key (vaults with `slot_keys`); stored on-chain only as a 32-byte commitment, revealed with the first hop |
| Owner key | Key of the ordinary wallet; funds the vault, receives the refund |
| Voucher | Promise signed by `D`: "slot `i` of vault `V` pays `a` to address `R`" |
| Claim | On-chain transaction that redeems a voucher (`voucher_claim`) or a note leaf (`note_claim`) |
| Collateral | Additional value locked per slot, used to compensate victims of duplicity |
| Checkpoint | What a vault proof is anchored to: an authority-signed header (PoA) or a header chain with proof of work (PoW) |

## 3. Guarantees, dependencies and risks
**G — guaranteed by the protocol (without special hardware):**
- G1. A vault's value cannot be spent online in parallel (it is locked in the registry).
- G2. Each slot pays the full value at most once (`vault_id, slot` unique).
- G3. A voucher is only valid for the receiver, the request and the network it was issued for.
- G4. The receiver can verify the voucher's authenticity and the vault's existence without internet (against a checkpoint, see §8).
- G5. Settlement is deterministic: all nodes reach the same result, committed in each block's `state_root`.
- G6. Whoever was harmed by duplicity is compensated by the slot's collateral, up to its limit (R1–R9).
- G7. The owner is never harmed by the receiver; if they lose the device, they recover the balance after the window.

**H — depends on secure hardware (SIMULATED today):**
- H1. Preventing the key from being copied to another device (non-exportable key + attestation).
- H2. Preventing reuse of a slot after restoring a backup (single-use key per voucher, or a counter in a secure element).

**R — risk that remains:**
- R1. Without hardware, the attacker can sell the same slot to `m` receivers. With cap `c` and collateral `ρ·c`, they obtain goods worth `m·c` and lose at most
  `(1+ρ)·c`; it pays off when `m > 1+ρ`. The victims lose up to `(m−1−ρ)·c`. **The collateral deters, it does not prevent.**
- R2. The receiver loses the right if they do not settle within the window.
- R3. Hardware compromise (broken TEE/SE, attestation revoked without the receiver knowing).
- R4. Linking of identities (vault, addresses, receipts) reduces privacy.
- R5. The checkpoint's trust: PoA trusts the authority; PoW trusts the work in the header chain, bounded by the receiver's `max_target` and `k`, and requires a trusted anchor or explicit target (AULN-001; §8, `security-assumptions.md`).
- R6. In case of fraud, **all** of the vault's remaining collateral is burned (including that of honest slots). It deters, but also punishes an owner whose key was cloned.

## 4. Payer security levels
| Level | Key | Prevents cloning | Prevents rollback | Use |
|---|---|---|---|---|
| Software | Software ML-DSA-44 key | No | No | Low values; collateral deters |
| Attested hardware, single use | Non-exportable key, one per note, erased after use | Yes, if the hardware is honest | Yes, if the hardware enforces the limit | Medium values |
| Secure element with balance | (future) | Yes | Yes | High values |

**Today the hardware rows rest on `hardware_sim.py` and on the simulated attestation format** (ML-DSA-44 signatures, same semantics as Android key attestation).
Real Android attestation chains are ECDSA/RSA and no shipping secure element can attest an ML-DSA key, so a production verifier needs a different attestation path
(see `pq-migration.md`). Attestation is never consensus: it only selects the receiver's off-chain depth and value caps.

Receiver policy (`ReceiverPolicy`, off-chain, configurable): software level — depth 1; attested single-use hardware — depth 3; by default there is **no fixed value cap** (bounded by the vault slot's real value; `VALUE_CAP_NONE`), and a receiver can still set explicit per-level caps in the policy;
margin to the end of the claim window ≥ 48 h; `reject_fraud_vault`; on PoW networks `pow_confirmations` (default 6). The level of a payment is that of its **worst hop**.

## 5. Network parameters (`ChainParams`)
| Parameter | Default | Note |
|---|---|---|
| `target_block_time` | 5 s (`ChainParams` default; `netgen` sets 60 s) | Converts time ↔ height |
| `vault_max_slots` | 64 | Bounds the state per vault |
| `vault_collateral_min_pct` | 100 (ρ = 1) | Minimum collateral per slot |
| `vault_ttl_min_blocks` / `vault_ttl_max_blocks` | 17,280 / 518,400 (≈ 1 / 30 days at 5 s) | Minimum life is short so the owner recovers the balance early |
| `claim_window_blocks` | 120,960 (≈ 7 days at 5 s) | Contestation window after expiry |
| `min_voucher` | 0 ⇒ 10 × `min_fee` | Below this a claim does not pay for its fee |
| `vault_max_value` | 100,000,000 AULN (= max supply) | Exposure cap per vault (no smaller per-vault cap by default) |
| `max_compensations_per_slot` | 16 | R9 |
`netgen` rescales the three block-count parameters from the chosen block time (1 day / 30 days / 7 days).

## 6. Consensus state: the vault registry
Derived from the chain (rebuilt and revalidated on load, with undo per block), next to the UTXO set.
```text
Vault {
  vault_id        = txid of the vault_open transaction
  refund_address, device_key (1312 B), key_type = "mldsa44"
  opened_height, expires_height, state ∈ {OPEN, CLOSED}, fraud: bool
  slots[i] = { cap, collateral_left, paid, claimed_by, key (32-byte commitment or ""), compensated, comp_leaves, spends, settled }
}
```
**Supply accounting:** `supply = Σ UTXO + Σ (free caps + remaining collateral)`. Burned collateral reduces the supply. The `max_supply` cap applies to that sum.

### 6.1 Transaction types (`kind` + `payload`, strict validation)
- **`vault_open`** — ordinary inputs fund the vault. Payload `{device_key, key_type, slots:[cap…], collateral_pct, ttl_blocks, refund_address, pop[, slot_keys]}`;
  `pop` = ML-DSA-44 signature of the device key over the tx body (domain `AULN-VAULT-POP-V2`; prevents registering someone else's key). Rules: `1 ≤ N ≤ vault_max_slots`;
  `cap_i ≥ min_voucher`; collateral ≥ minimum; `vault_ttl_min ≤ ttl ≤ vault_ttl_max`; `Σ(cap_i + collateral_i) ≤ vault_max_value`; outputs = change only;
  `expires_height = h + ttl`. `slot_keys` (one 32-byte commitment per slot) makes the slot a note slot.
- **`voucher_claim`** — no inputs; anyone can submit. Payload `{voucher}` (2543 B as hex). The vault exists and the inclusion height ≤ `expires_height +
  claim_window_blocks`; `slot < N`; `min_voucher ≤ amount ≤ cap`; valid ML-DSA-44 signature of `D`; single output `(amount − min_fee) → receiver`, fee exactly `min_fee`.
  Free slot: pays from `cap`, sets `claimed_by = H(voucher)`. Slot already used by another voucher: pays `min(amount, collateral_left) − min_fee` from the collateral and
  sets `fraud = true`. The same voucher twice: rejected. Slots with their own key do not accept it.
- **`note_claim`** — settlement of a note leaf in a slot with its own key: `protocol.md` and `offline-chained-payments.md`.
- **`vault_refund`** — no signature; anyone can submit in a block `> expires_height + claim_window_blocks`. Returns to `refund_address` the free caps and the unpaid part of
  paid slots, plus the remaining collateral if `fraud = false`; **burns** it if `fraud = true`. The fee is deducted from the total returned.
- There is **no early close**: it would let an owner close a vault after issuing payments the receiver already accepted. The only exit is expiry + window.

### 6.2 Claim limit
`limit = expires_height + claim_window_blocks`, always. `expires_height` is fixed at opening and appears in the proof, so the receiver knows the real deadline; nothing the owner
does afterwards shortens it.

### 6.3 Order and dispute
Within a block the transaction order applies; across blocks, the chain order. The first settlement of a slot is paid from the deposit; later ones from the collateral.

## 7. Message formats
**Voucher** (offline version 2, fixed binary, fits in the most robust QR level only without a proof — see below):
```text
body (123 B)  = version(1) ‖ chain_id_hash(32) ‖ vault_id(32) ‖ slot(u16 BE) ‖ value(u64 BE) ‖ receiver_hash(32) ‖ request_id(16)
voucher (2543 B) = body ‖ ML-DSA-44 signature(2420) over "AULN-VOUCHER-V2" ‖ body
voucher_hash = SHA-256("AULN-VOUCHER-ID-V2" ‖ body)        # WITHOUT the signature
```
**Offline transaction (note hop)** and payments: `offline-chained-payments.md` §7. **Request** (receiver → payer): `chain_id_hash`, receiver address or note key
commitment, `request_id` (16 random bytes), optional amount. **Receipt**: signature of the receiver over `"AULN-RECEIPT-V1" ‖ voucher_hash ‖ request_id` (a domain tag of the receipt
format, not a protocol version).

**Vault proof**: static vault parameters (incl. device key) + state + slot record + two Merkle paths + checkpoint (`protocol.md`): ≈ 5.4 KB (PoW, k = 6) or ≈ 11.7 KB (PoA) as JSON.
**Sizes and transports:** a voucher is 2.5 KB, a first hop adds ~7.7 KB (key + signature), so **one QR code (~2.9 KB) holds a voucher but not a payment with hops or a proof**. Real payments need animated
QR frames, BLE or NFC; the on-chain protocol does not care. Only the framing for animated QR / BLE chunking exists in the web wallet (see its README); the radio transports do not.

## 8. Verification by the receiver (offline; any failure rejects)
1. `chain_id_hash`, version and lengths correct; `receiver_hash` and `request_id` equal to the request's; value as agreed.
2. Valid signature of `D` (voucher) / of every hop key (notes).
3. Valid vault proof:
   - **PoA**: header signed by the authority whose turn it is.
   - **PoW**: header chain `h0…hk`, `k ≥ pow_confirmations`, every hash ≤ the receiver's `max_target` (`CheckpointStore.pow_max_target`, refreshed from a trusted node when online), an explicit target or trusted anchor (AULN-001), links and
     timestamps consistent, newest header not from the future.
   - In both: the state is **not older than the newest state the receiver already knows**; vault `OPEN`, no `fraud`, slot free at that state.
4. `slot < N`, `min_voucher ≤ amount ≤ cap`.
5. Slot/note **not seen before** in the receiver's local database (any sender).
6. Margin: `claim_limit − estimated_height ≥ margin`, with the height estimated from the receiver's **own** clock and the newest attested header. No time declared by the payer is used.
7. Level and caps (§4).
Result: `RECEIVED_OFFLINE` (pending). `accept()` writes to local memory **before** confirming to the payer.

## 9. States
Payer: `DRAFT → SIGNED_OFFLINE → DELIVERED → SETTLING → CONFIRMED(n) → FINAL`; failures `EXPIRED`, `CONFLICT_REJECTED`, `COLLATERAL_LOST`. Golden rule: the slot is recorded as used **before**
the voucher leaves the device (write-ahead); if the device crashes midway the slot is lost, never reused.
Receiver: `REQUEST → RECEIVED_UNVERIFIED → RECEIVED_OFFLINE(level, cap) → CLAIM_SENT → CONFIRMED(n) → FINAL`; failures `REJECTED(reason)`, `CLAIM_REJECTED → COMPENSATED | LOSS`, `DEADLINE_MISSED`.
A reorganization that undoes a claim returns the state to `RECEIVED_OFFLINE` with the same deadline.

## 10. Settlement and reconciliation
1. The receiver, on coming online, submits `voucher_claim` / `note_claim` (API → mempool → block).
2. The owner compares the issued roots (local journal) with the vault state (`reconcile`): a slot paid to something the journal does not know indicates **cloning or rollback**.
3. After `expires_height + claim_window_blocks`, `vault_refund`.

## 11. Threat model
| # | Threat | Mitigation | Residual |
|---|---|---|---|
| T1 | Presenting the same voucher to another receiver | Binding to receiver / `request_id` | — |
| T2 | Two distinct vouchers or notes for the same slot | Compensation by collateral (R1–R9) | R1 without hardware |
| T3 | Cloning the wallet onto a 2nd phone | Non-exportable key + attestation | Simulated today; software level accepts |
| T4 | Restoring a backup and reusing the slot | Single-use key per hop | Depends on hardware (H2) |
| T5 | Withdrawing the balance before the claim | No early close; refund only after `expires_height + claim_window` | Balance locked until then |
| T6 | Spending the same balance online | Balance locked in the registry | — |
| T7 | Resending the claim | Slot marked with the voucher hash; R3 | — |
| T8 | Changing the voucher's value/destination | Signature over all fields | — |
| T9 | MITM/relay over BLE/NFC | Value and address confirmed on both screens; payment goes to the receiver's address | A relay only makes them pay whoever they chose |
| T10 | Fake, expired or revoked attestation | Pinned roots; revocation list; downgrade to software on any problem | Stale revocation |
| T11 | Manipulating the payer's clock | No payer time is trusted | — |
| T12 | Spam of vaults/claims | Minimum fee, fee per byte, `min_voucher`, `vault_max_value`, per-block limit | To be calibrated |
| T13 | Receiver misses the window | Alerts; long window; receiver margin | R2 |
| T14 | Miner/producer reorders claims | PoA: trusted authority | PoW: miner's order |
| T15 | Sender colluding with themselves | Compensation comes out of their collateral | Neutral |
| T16 | Forged checkpoint | PoA: authority signature. PoW: work of `k+1` headers at the receiver's `max_target` | Cost-bounded; stale target; see `security-assumptions.md` |
| T17 | Identity tracking | New addresses per request | R4 |
| T18 | Loss of the device | Refund to the owner after the window | Funds locked for up to TTL + window |
| T19 | Resubmitting a claim with a changed signature | Identity covers the body only | — |
| T20 | Quantum computer forges signatures with a public key `D` | `D` and slot keys are ML-DSA-44; slot keys are committed, revealed only at the first hop | ML-DSA-44 is NIST category 2; hardware attestation is not PQ in the real world |

## 12. Tests (what the suite covers)
Double spend of the same slot; same voucher resubmitted; voucher for another receiver; signature tampered in each field; claim after the limit; claim inside and outside the window;
refund before the end of the window; fraud with partial and exhausted collateral; supply accounting; vault cap and spam; reorganization undoing a claim and a refund; atomicity of an invalid
block; determinism between two nodes; proofs: every field tampered, old checkpoints, forged `state_root`; PoW checkpoints: header chains with missing / reordered / unlinked / under-worked
headers, tight-target rejection, cross-consensus shapes, historical state reconstruction against every block's `state_root`, end-to-end note payment on a PoW chain
(`tests/test_proofs.py`, `tests/test_pow_vaults.py`, `tests/test_notes.py`, `tests/test_note_claim.py`).

## 13. Sources consulted for the hardware model (re-check when implementing real attestation)
- Android: `KeyGenParameterSpec.Builder.setMaxUsageCount` (API 31) and `FEATURE_KEYSTORE_SINGLE_USE_KEY` / `FEATURE_KEYSTORE_LIMITED_USE_KEY`.
- Android Developers Blog, "Upgrading Android Attestation: Remote Provisioning" (2022); attestation root rotation (RSA → ECDSA P-384).
- Chrome, Web NFC (NDEF only, no peer-to-peer or HCE; secure context) — NFC is native-Android only.
