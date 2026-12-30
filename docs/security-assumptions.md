# Security assumptions (AuLEØN 0.3.x)

> Test software. Nothing here is a promise of absolute security. Offline payment **never** prevents a double spend by itself: it limits the damage and compensates it deterministically.

## What consensus GUARANTEES (verified by every node, tested)
- Supply ≤ cap; no coin creation outside the coinbase; integer values.
- Each note/slot pays at most once with deposit value; a double spend of a note is detected at settlement (`note_claim`) and the losing branch is only compensated by the collateral,
  under limits R1–R9 (never above the collateral or the slot's value).
- Deterministic and reversible state (reorganizations), committed in each block's `state_root`.

## What is NOT guaranteed
- **Offline double spend** is not prevented: whoever holds the slot key can spend it in two places. The receiver only sees the problem at settlement. The protection is: collateral
  (ρ ≥ 1), value and depth caps, hardware level, deadline.
- **Hardware is SIMULATED.** Attestation (Secure Element/TEE/StrongBox) and the single-use key exist only in `hardware_sim.py` / `attestation.py`. Every hardware-based protection would depend on an
  intact manufacturer root of trust, flawless firmware, and the impossibility of cloning/restoring key state. None of this has been verified on real devices.
- **Software without hardware**: depth 1 and a low cap (receiver policy, not consensus).
- **Quantum**: every signature in the protocol is ML-DSA-44 (addresses, transactions, PoA blocks, vault device/slot keys, vouchers, offline notes, simulated attestation); addresses commit to a full
  256-bit hash; hashing is SHA-256 and the keystore is scrypt + AES-256-GCM (Grover leaves ≥ 128-bit security). Residual limits: real hardware attestation (Android/Secure Enclave) is ECDSA/RSA, not
  post-quantum, so the "hardware level" of an offline payment would rest on classical assumptions (off-chain policy input only); ML-DSA-44 is NIST category 2; a public key is revealed when first
  spent; the P2P/API transport has no encryption layer in the protocol. See `pq-migration.md`.
- **Availability**: if the owner does not settle within `claim_window`, the value goes back to the vault owner (`vault_refund`). Receivers must submit the `note_claim` before the deadline; that is
  why the verifier requires a minimum margin.
- **Dust**: leaves below `max(min_voucher, min_fee+1)` cannot be settled.
- **State limits**: ≤ 16 compensations (R9) and ≤ 64 settled leaves per slot.
- **No external audit.** Parameters (collateral, windows, caps) are testnet values and need to be calibrated.

## Offline proofs on a PoW network (checkpoints are header chains)
A PoW header carries no target and no signature, so an offline receiver cannot know the real difficulty by itself. It accepts a vault proof only if `k ≥ pow_confirmations` (default 6) linked
headers each have `hash ≤ max_target`, the newest is not from the future, and the state is not older than the newest it has seen. Consequences, stated plainly:
- **Cost of forging** a checkpoint (a fake vault registry showing a free slot) ≈ `k+1` blocks of work **at the receiver's `max_target`**. Since AULN-001 an explicit `max_target` or a trusted
  `anchor` is mandatory: a proof with neither is rejected, and a target equal to `pow_limit` is rejected without an anchor. When an anchor is given the header chain must contain that block or
  continue from it. The Python, web and Android clients record the anchor and target from the node status (`tip`, `height`, `next_target`) while online (`CheckpointStore.observe_anchor`).
  Receivers should still cap the value they accept offline well below `(k+1) × block reward`, the attacker's cost to forge; the cap is receiver policy.
- **Stale target.** If real difficulty rises after the receiver's last refresh, its bound is looser than reality until refreshed; if it falls, honest proofs are rejected (fail-safe).
- **Probabilistic finality.** The state shown is `k` blocks old. A reorganization deeper than `k` can invalidate it; deeper `k` costs the payer waiting time (a vault must exist `k` blocks before it can be proven).
- **Old state.** Replay of an older state is rejected by the monotonic state height the receiver keeps, but only for receivers that were reachable by the newer proof; a receiver that never saw the newer
  state accepts what the older one shows. After a deep reorganization an honest receiver may reject proofs for a few blocks (fail-safe).
- **Stale blocks** at the same height are normal under PoW and are not treated as fraud (unlike PoA, where two signed headers at one height are evidence of fraud).
- On PoA the checkpoint is a single signed header: the receiver trusts the authority.

## Network assumptions (public testnet)
- **Eclipse**: not eliminated. Defenses raise the cost: outbound peers in distinct /16 (IPv4) or /32 (IPv6) groups; at most N inbound per group; bounded address table (entries per group and per
  source group); public peers cannot make a node dial private addresses; anchor peers survive restarts; seeds are configuration, not authority. An attacker with many addresses in many unrelated
  ranges, or who controls the victim's network path, still wins. Operators should run **at least two seeds from independent operators** and verify the genesis hash over a second channel (`testnet.md`).
- **Flood**: per-peer message/byte/type rate limits, misbehavior bans, a per-IP rate limit on new inbound connections, a cap on sockets still in handshake, strikes (temporary ban) for repeated handshake
  failures, bounded mempool/orphans. A distributed attacker with many IPs and hash power can still degrade a node; none of this replaces upstream DDoS protection.
- **Transport**: P2P is plaintext and peers are unauthenticated. The HTTP API can use TLS (built in or reverse proxy); the faucet and monitor should too.
- **Genesis authenticity**: the genesis is data and gives its publisher no power, but a node started from a forged genesis is on another network. Verify the published genesis block hash.
- **Time**: block timestamps may be up to `max_future_drift` ahead of a node's clock and must be strictly greater than its parent and than the median of the previous up to 11 blocks (median-time-past, AULN-003); nodes with a wrong clock reject valid blocks. Run NTP.
- **P2P address learning (AULN-002):** host names are not learned from peers (only IP literals; explicit seeds may still be host names); peers cannot make a node dial loopback/private/link-local addresses.
- **API CORS (AULN-009):** by default only localhost/127.0.0.1/[::1] origins are allowed; extra origins are opt-in (`--api-cors-origin`).
- **Android keystore (AULN-012):** the Keystore key is non-exportable and protected by the device lock, but is not bound to a per-use user-authentication requirement; the app-level biometric/credential gate is defence in depth and is skipped when no secure lock screen exists.
