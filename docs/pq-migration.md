# Post-quantum design (protocol v3) — status and limits

Protocol v3 (introduced in release 0.3.x, current release 1.0.0) is a **clean break** from the earlier 0.1.x / 0.2.x networks: new `chain_id`s, new address format `auln3`, new transaction and offline
versions. Earlier networks are not supported and do not interoperate; start from a new genesis. It is pre-mainnet software: no external audit, nothing reviewed by
a cryptographer other than the author's tests.

## What is post-quantum now (everything that signs)

| Layer | Scheme |
|---|---|
| Address keys, transaction inputs, PoA block producers | **ML-DSA-44** (FIPS 204) |
| Vault device key, slot/note keys, hop signatures, vouchers, proof of possession | **ML-DSA-44** |
| Attestation (simulated root, device and key statements), hardware simulator | **ML-DSA-44** |
| Address | **`auln3`**, full 32-byte SHA-256 (no truncation) |
| Slot key on-chain | **32-byte commitment** (the key is revealed with the first hop) |
| Hash / PoW / Merkle | SHA-256 (Grover: 128-bit preimage security, fine) |
| Keystore | scrypt + AES-256-GCM (Grover leaves ~128 bits) |
| HD derivation / recovery key | HKDF-SHA256 from a 32-byte seed (`aulnk1-…`) |

* **There is no other signature code in `auleon/`.** `tests/test_crypto_attacks.py::test_no_classical_signature_code_remains` scans the package for any
  non-ML-DSA signature primitive and fails if one appears; `verify_device_signature` accepts only `key_type == "mldsa44"`.
* ML-DSA-44 is stateless, so restoring a wallet from its recovery key cannot reuse a one-time key (the problem with hash-based stateful schemes for wallets).
* The scheme identifier is part of the hashed address preimage, so a future scheme gets distinct addresses without ambiguity. Every wire format keeps a `key_type` field.
* Domain tags: chain `AULN-*-V3`, offline `AULN-*-V2` (voucher, offline tx, vault PoP, attestation, note owner). Versions: tx 3, offline tx / voucher / proof / attestation 2,
  P2P protocol 3. Objects of other versions are rejected, never reinterpreted.
* Slot keys are committed, not published: `commitment = SHA-256("AULN-NOTE-OWNER-V2" ‖ key_code ‖ pubkey)`. A quantum attacker cannot target a slot key before its root note is spent.

## Residual limits (read before calling this "100%")

1. **Hardware attestation is not post-quantum in the real world, and is simulated here.** The simulator and the verifier use ML-DSA-44, but real Android / Secure Enclave attestation
   chains are ECDSA/RSA and no shipping secure element can hold or attest an ML-DSA key. Attestation is **not consensus**: it only sets the hardware-vs-software level in an offline
   receiver's policy (depth and value caps). Consensus and every on-chain key are post-quantum; the off-chain "hardware" risk discount would rest on classical assumptions until
   manufacturers ship PQ attestation. Software-level limits still bound the loss.
2. **ML-DSA-44 is NIST security category 2.** It is the smallest parameter set (chosen to limit size). ML-DSA-65/87 would be more conservative and cost 1.5x / 1.9x in signature
   size. The scheme identifier makes a later upgrade a new address type, not a hard fork of old addresses.
3. **A public key is revealed when an address is first spent.** The HD wallet sends change to a fresh address, so each address is normally spent once, but funds in an address that was
   spent from before (or paid to twice) are exposed between reveal and confirmation. Always use fresh addresses.
4. **No transport encryption in the protocol.** P2P and the HTTP API are plaintext (data is public, but peers are unauthenticated). The API can be served over TLS (built in or via a
   reverse proxy, `testnet.md`); that TLS is **classical** unless the terminator supports hybrid ML-KEM groups (X25519MLKEM768). Not part of this protocol.
5. **Libraries are young.** The Python node uses `cryptography` (OpenSSL) ML-DSA; the web wallet uses `@noble/post-quantum` 0.7.1, which has not been audited. Signatures are
   randomized (hedged), so tests verify instead of comparing bytes.
6. **Android wallet**: core/offline/UI/transports ported to v3 and tested on the JVM; the APK has not been built with the Android SDK or run on a device in the verification environment (see below).
7. **Offline payment size.** A voucher is 2543 B; a payment with hops is ~7.7 KB per hop (key + signature). One QR code holds ~2.9 KB, so multi-hop notes need BLE/NFC or animated QR
   frames; NFC/BLE transports are implemented in the Android source and not exercised on real hardware. The on-chain protocol is unaffected.

## Android wallet

The core uses BouncyCastle 1.87 `MLDSA44` with keys derived from the 32-byte seed, `auln3` addresses and tx version 3. Its unit tests load the
web wallet vectors, and the opt-in e2e test passed against a local testnet. **Open:** build the APK with the Android SDK and test on a device
(`android-wallet/README.md`); no Java/Android SDK was available in the final verification environment.

## Cost (indicative, Python, sandbox CPU)

| | ML-DSA-44 |
|---|---|
| Public key / signature | 1312 B / 2420 B |
| Sign / verify | 0.45 ms / 0.10 ms |
| Simple transfer (1 input, 2 outputs), canonical JSON | ~7.9 KB (~15.5 KB with 2 inputs) |
| Same transfer, compact binary | ~3.9 KB |
| Voucher | 2543 B |
| Vault proof | ~5.4 KB (PoW, k = 6) / ~11.7 KB (PoA, among 12 vaults) |

CPU is not the bottleneck; **size is**. The JSON format stores keys and signatures as hex, doubling them. Already applied: `max_tx_size` 400,000 B,
`max_block_bytes` 3,000,000 B (< 4 MiB P2P cap), API `MAX_BODY` 600,000 B; fees scale with size (`min_fee_per_byte = 1`). The compact binary transaction format (`txcodec`) halves size on the wire (API, P2P `txb`) and on disk; fees are still computed on the canonical JSON size, which is what consensus measures.
