# Architecture (protocol v3, release 0.3.x)

## Layers
`crypto` (SHA-256, ML-DSA-44, `auln3` addresses, keystore) → `blockchain` (pure rules: transactions, blocks, UTXO set, vault registry, state root, binary codec; no network or I/O) →
`consensus` (pluggable: PoW for public networks, PoA for the local devnet) → `offline` (vouchers, notes, vault proofs, receiver verifier, simulated hardware) →
`node` (SQLite storage, mempool, P2P, HTTP API, miner) → clients (CLI wallet, web wallet/PWA, Android wallet). Rules and clients share the protocol in `protocol.md`;
a wallet never stores a balance — it queries nodes — and the private key never leaves the device.

```text
auleon/
├── crypto/      hashing, address (auln3), keys (ML-DSA-44 only), keystore
├── blockchain/  transaction, txcodec (binary), block, params, genesis, utxo, vaults, exposure (R1–R9), state_root, ledger, chain
├── consensus/   pow (target, retarget, work), poa
├── offline/     voucher, note, proofs (PoA + PoW checkpoints), verifier, attestation, hardware_sim
├── network/     p2p (peers, handshake, limits), addrbook (groups, seeds), limits (token buckets)
├── node/        node, main, storage, mempool, miner
├── api/         server (HTTP, optional TLS)
├── wallet/      hd, wallet, transaction_builder, vault_builder, reconcile
└── tools/       netgen, publish_genesis, faucet, monitor, localnet, devnet
```

## Real vs simulated (what a tester may rely on)
| Area | State |
|---|---|
| ML-DSA-44 signatures everywhere, `auln3` 256-bit addresses, canonical JSON txids | **Real** (OpenSSL via `cryptography`; `@noble/post-quantum` in the web wallet) |
| UTXO ledger, supply cap, fees per byte, reorganizations with undo, SQLite persistence (revalidated on load) | **Real**, tested |
| PoW consensus: target retarget, most-work chain, coinbase maturity, fair-launch genesis | **Real**, tested |
| Vault registry, `vault_open` / `voucher_claim` / `note_claim` / `vault_refund`, collateral rules R1–R9, `state_root` in every header | **Real**, tested (consensus) |
| Vault proofs and the receiver's offline verifier, with PoA checkpoints and PoW header-chain checkpoints | **Real**, tested; PoW proofs require an explicit `max_target` or trusted anchor plus `k` confirmations (AULN-001, `security-assumptions.md`) |
| P2P network, seeds, address book, eclipse/flood limits, HTTP API, TLS option | **Real**, tested on loopback and with local multi-process testnets; **not** exercised across the public internet, NAT or hostile peers at scale |
| Compact binary transactions and block storage | **Real**, tested (round trip, canonical form, fuzzed hostile input) |
| Python CLI wallet, HD wallet, recovery key, reconciliation journal | **Real** |
| Web wallet (online: HD, send/receive, QR; offline: vaults, notes, vouchers, proofs, reconciliation, animated QR) | **Real**, built on protocol v3; 53 tests passed, `dist/` rebuilt |
| **Hardware attestation** (roots, device certificates, key statements, "TEE/StrongBox", single-use key erasure, non-exportable keys) | **SIMULATED** (`offline/attestation.py`, `offline/hardware_sim.py`). No real device was attested. Real Android/Secure Enclave attestation is not post-quantum and is not implemented |
| Offline transports (animated QR; NFC/BLE in the Android source) | Animated QR implemented in web and Android; NFC/BLE implemented in Android source and compiled/tested on the JVM only — **not exercised on real hardware** |
| Android wallet | Core, offline module, UI and transports **ported to v3** and tested on the JVM; APK/device run **not verified** in this environment |
| External audit | **None** |

## Decisions
- The UTXO set and the vault registry are derived state: rebuilt and **revalidated** on every startup (the disk is not trusted). Block storage is SQLite (WAL, `synchronous=FULL`),
  binary rows for new blocks, JSON rows from older data directories still readable.
- Keystore: scrypt (n=2^15) + AES-256-GCM, address as authenticated data; file `0600`, never overwrites.
- Canonical JSON defines validity; every other encoding (compact binary) must decode to it and re-encode identically.
- Offline payments never rely on a clock or a number supplied by the payer; the receiver estimates the height from its own clock and the newest attested header.
- Attestation is **not consensus**: it only changes a receiver's off-chain policy.

## Known pending items
- The `state_root` is computed incrementally (`StateRootCache`: per-vault leaf cache plus an incremental Merkle tree); the result is bit-identical to the full recomputation `registry_root()`, which remains the reference. Inserting a vault still rehashes the tree suffix (no per-slot work).
- PoA is centralized and halts if the authority whose turn it is goes down; it only serves local tests.
- Real hardware attestation, NFC/BLE and the Android app on a real device (APK build/run), an independent external audit, trademark clearance (`naming.md`), long multi-machine runs, NAT/IPv6.
