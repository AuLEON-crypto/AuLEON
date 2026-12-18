# Red-team report: attacks on the cryptography as implemented (found in 0.1.0rc1, fixed in 0.1.0rc2)

Run: `python -m pytest tests/test_crypto_attacks.py -rx` (and `npm test` in `web-wallet/` for the JS side).
Scope: the *implementation* (signature validation, replay, malleability, addresses, HD / recovery key, keystore, Merkle tree, domain
separation, randomness). Out of scope: breaking Ed25519 / SHA-256 / AES themselves, side channels, networking, consensus economics,
and quantum computers (Ed25519 and P-256 fall to Shor; see `security-assumptions.md`).

## Defences that held (58 Python + 3 JS attack tests)
Non-canonical Ed25519 `S` (malleability) · garbage / truncated signatures and invalid public keys (no crash, no accept) · spending with a
substituted key · tampering with outputs / amounts / extra outputs after signing · moving a signature to another tx · replay on another
network (and re-labelling `chain_id`) · double spend / replay on the same chain · same input twice · pubkey swap · signing tags are
prefix-free and a tx signature is not valid under other protocols' messages · every single-character typo / transposition of an address
and of a recovery key is detected · base32 padding bits are canonical (no alias addresses) · look-alikes, whitespace, NUL, zero-width,
Cyrillic / full-width characters · 160-bit address hash: no collisions in 2·10^5 samples · HD children unique and unrelated to the master,
bad indexes rejected · keystore: wrong password, any tampering (ciphertext, nonce, salt, address/AAD, KDF params), no salt/nonce reuse over
300 encryptions, seed never in the file · P-256 high-S malleability and degenerate signatures rejected · Merkle odd-leaf duplication
(CVE-2012-2459 style) rejected at block validation, forged Merkle root, non-authority producer, tx swapped after sealing rejected ·
no non-CSPRNG randomness outside peer selection.

## Findings — ALL FIXED in 0.1.0rc2 (the tests are now regression tests)
| # | Severity | Finding | Fix applied |
|---|---|---|---|
| 1 | **Low–medium** | **Small-order Ed25519 public keys are accepted.** `(A = neutral point, R = A, S = 0)` verifies *any* message. Demonstrated end to end: coins sent to the address of such a key are spent by **anyone with no secret**, and a vault can be opened with a device key nobody owns (the proof of possession is forgeable). No honest wallet produces such keys, so honest funds are not at risk; the danger is people sending to a "burn / test" address derived from one, and any future code that trusts the proof of possession | `verify_signature` rejects any public key with [8]A = neutral point (the 8 torsion points and their non-canonical encodings), computed rather than listed. Tightens consensus validity: upgrade all nodes together |
| 2 | Low | Default scrypt cost N=2^15 is below current OWASP guidance (N ≥ 2^17, r = 8, p = 1) | Default N=2^17 (web: 2^16); old keystores still decrypt |
| 3 | Low | A crafted keystore may request N=2^20 (~1 GiB RAM per attempt): DoS when importing an untrusted file | `_KDF_N_MAX` = 2^18 (~256 MiB), also in the web wallet |
| 4 | Info | The keystore `public_key` field is neither authenticated nor checked against the seed | Checked against the seed after decrypting (mismatch = "inconsistent keystore") |

## Not tested / known limits
Quantum attacks (Shor on Ed25519 / P-256, Grover on the 160-bit address hash); constant-time behaviour; fault / side channels on devices;
the offline module's voucher / note formats beyond the domain-separation and signature checks above; the web wallet's `scrypt` / AES
keystore against a hostile browser profile; an external audit.
