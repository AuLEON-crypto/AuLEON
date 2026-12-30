# AuLEØN (AULN) — a blockchain of its own

> Official name: **AuLEØN (AULN)**.
> Trademark and symbol availability is **not yet confirmed**: see `docs/naming.md`.
> **Test software. Do not use with real money** before a cryptographic audit,
> adversarial testing and independent review.

| Parameter | Value |
|---|---|
| Maximum supply | 100,000,000 AULN (`10^16` units) |
| Decimal places | 8 (smallest unit `0.00000001 AULN`) |
| Issuance | bounded: genesis + block reward with halving, always under the cap |
| Additional creation | forbidden (validated by every node: coinbase ≤ reward + fees; supply ≤ cap) |
| Hash / signature | SHA-256 / **ML-DSA-44 (post-quantum)** for addresses and transactions; no classical signature scheme remains anywhere in the protocol, including vaults, vouchers and notes (`docs/pq-migration.md`) |
| Model | UTXO, integer values |
| Consensus | **Open PoW** (no authorities, fair launch, zero premine) for the public network; PoA only on the local devnet |

## Status

Current release: **1.0.0 (protocol v3, fully post-quantum)** — release preparation on top of the 0.3.1 security-audit fixes
(AULN-001..011) and the final verification pass (`audit/AuLEON_Final_Audit_Report.md`). Python suite: `python -m pytest -q` (565 passed,
1 skipped); local-testnet smoke test 1 passed; web-wallet tests `cd web-wallet && npm ci && npm test` (53 tests) and `npm run build`.
The web wallet is on protocol v3 **including vault/offline screens and animated-QR frames**. The Android wallet core, offline UI and
NFC/BLE/QR transports are implemented and tested on the JVM; the maintainer reports a real-device offline payment test between Android
phones in airplane mode, while the Gradle/APK build and device run were not reproduced in this release environment
(`.github/workflows/android.yml` builds and tests it). Hardware attestation for offline payments is **simulated**
(`docs/architecture.md`, `docs/pq-migration.md`). The project has an **AI-assisted security audit, not an independent external audit**.
This release is **not** a mainnet activation and **not** for real money: see `docs/release-checklist.md` and the unpublished draft
genesis bundle in `release/mainnet-genesis-draft/`.

| Stage | State |
|---|---|
| 1 Basic blockchain (genesis, blocks, chaining, SQLite persistence) | ✅ tested |
| 2 Cryptography and wallets (ML-DSA-44, `auln3…` addresses, encrypted keystore) | ✅ tested |
| 3 Monetary system (UTXO, fees, supply cap, anti double-spend/replay) | ✅ tested |
| 0 Consolidation (audit findings: fee per byte, block limit, HD wallet, recovery key, unique `chain_id`) | ✅ tested (`docs/audit-phase0.md`) |
| 1a Transaction types and offline vaults at the consensus layer (3b-1): `vault_open`, `voucher_claim`, `vault_refund`, binary voucher, coinbase with previous hash | ✅ tested |
| A1 `state_root` in the header, checkpoints and vault proofs verifiable offline | ✅ tested |
| Deterministic collateral exposure (R1-R9) and fix for the resubmission bug | ✅ tested |
| A2 Transferable notes: per-slot key, binary format, offline verifier, hardware simulator and attestation (405 tests, 33 mutations) | ✅ tested |
| A3 `note_claim` (on-chain note settlement, conflict/compensation R1-R9, undo, fuzz and mutations; 497 tests) | ✅ tested (`docs/protocol.md`) |
| A4 reconciliation (vault API, owner journal, journal × chain report, `reconcile`/`vault-refund` CLI; no early close, see `docs/protocol.md`) | ✅ tested (533 tests) |
| 1b Scheme identifier and `auln3` address; ML-DSA-44 for every key including vaults and notes | ✅ tested (`docs/pq-migration.md`) |
| 1b-2 Compact binary transaction/block format | ✅ tested (`auleon/blockchain/txcodec.py`) |
| 1c Vault proofs on PoW networks (header-chain checkpoints) | ✅ tested (`docs/security-assumptions.md`) |
| Android wallet (online + offline; core/UI/transports ported to v3 and tested on the JVM; maintainer reports a real-device offline test; APK/device build not reproduced in this environment) | 🟡 `android-wallet/` |
| Offline Android (hardware diagnostics, NFC/BLE/QR transports) | 🟡 implemented in source; QR tested on JVM/JS; NFC/BLE field testing pending |
| 4 P2P network (handshake, mempool, propagation, sync, banning, seeds, eclipse/flood limits), HTTP API (optional TLS), node and CLI wallet | ✅ tested (loopback nodes + real processes) |
| 4c Public-testnet tooling: genesis bundle, faucet, monitor, remote smoke test | ✅ tested (`docs/testnet.md`) |
| 4b Web wallet / PWA (online: HD, send/receive, QR scan, activity; offline: vaults, notes, vouchers, proofs, reconciliation, animated QR) | ✅ tested (`web-wallet/`) |
| 5 PoW with difficulty adjustment, heaviest-work, atomic reorganizations, coinbase maturity, fair genesis (`netgen`) | ✅ tested (`docs/decentralization.md`) |
| 6+ Native Android, cross-network tests, public documentation | 🟡 1.0.0 release preparation; mainnet blocked (see `docs/release-checklist.md`) |

## Join the public testnet (about 10 minutes)

The official Testnet and Mainnet genesis bundles are **bundled with the software** and verified
cryptographically (SHA-256 + ML-DSA-44) on every start; no `genesis.json` needs to be downloaded or copied.

```bash
git clone "$REPOSITORY_URL" && cd auleon-chain
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
python -m auleon.networks verify                    # optional: verifies the bundled official bundles
python -m auleon.node.main --network testnet --datadir ~/.auleon --listen 0.0.0.0:8333
# or Mainnet:  python -m auleon.node.main --network mainnet --datadir ~/.auleon
# without --network the node reuses the datadir's network, else $AULEON_NETWORK, else Testnet.
# A node finds peers automatically: seeds.txt (or --seed / --seeds-file / DNS-seed host names), LAN UDP discovery on port
# 8334, getaddr/addr gossip and peers.json. With no seed and no known peer it still discovers nodes on the same LAN.
# Wallets discover nodes the same way: the web wallet probes stored/local/origin candidates; Android also uses LAN UDP.
curl -s http://127.0.0.1:8080/api/status        # right chain_id/network_name, peers >= 1, height growing
python -m auleon.cli --wallet mine.json create      # wallet + recovery key (write it on paper)
```
Custom/private networks keep using `--genesis genesis.json` (or `--network custom --genesis ...`).
Open TCP 8333 inbound to help the network; keep the API (8080) local. Details: `docs/networks.md` (official networks,
verification, selection and update protection), `docs/running-a-node.md` (options, systemd service, troubleshooting) and
`docs/testnet.md` (faucet, mining, offline payments, how the testnet is operated). Testnet coins have no value.

## Run a PoW network (nobody's permission needed)

```bash
python -m auleon.tools.netgen --name testnet --out genesis.json        # fair genesis: no premine, no authorities
python -m auleon.cli --wallet w.json create                            # wallet + recovery key
python -m auleon.node.main --genesis genesis.json --listen 0.0.0.0:8333 --mine <address>   # node + miner
python -m auleon.node.main --genesis genesis.json --datadir n2 --listen 0.0.0.0:8334 --api 127.0.0.1:8081 --seed IP:8333
python -m auleon.cli --node http://127.0.0.1:8081 --wallet w.json balance | send <address> <amount>
```
Official networks need no file: `--network mainnet` or `--network testnet` selects the verified bundled genesis.
Read `docs/decentralization.md` (principles, what the code guarantees and what it does **not** guarantee, pending decisions).

## Usage

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

pytest                                   # full suite
PYTHONPATH=. python scripts/demo_local.py   # genesis -> transfer -> block -> confirmations
PYTHONPATH=. python scripts/demo_offline_vault.py   # offline vault, double spend, compensation and refund
PYTHONPATH=. python scripts/demo_chained_notes.py    # Alice -> Bob -> Carlos -> Dave offline (SIMULATED hardware)
PYTHONPATH=. python scripts/demo_note_claim.py       # on-chain settlement (note_claim), double spend and collateral
python -m auleon.tools.devnet init --dir devnet   # creates genesis.json + encrypted keys (5,000,000 AULN in the genesis)
# the password comes from AULEON_DEVNET_PASSWORD or from a prompt (never from the command line)
```

`devnet init` creates `genesis.json`, `producer.key.json` (PoA authority) and `faucet.key.json`
(receives the initial 5,000,000 AULN). The `chain_id` is derived from the genesis. The default password (`devnet-only-password`) is
only used when there is neither a variable nor an interactive terminal; it is for local tests only.

Recommended wallet: `auleon.wallet.hd.HDWallet` (change goes to a new address, recovery key `aulnk1-…`).

## Structure

```text
auleon/
├── crypto/      hashing.py address.py keys.py        SHA-256, addresses, ML-DSA-44 only, keystore
├── blockchain/  transaction.py block.py params.py genesis.py utxo.py vaults.py ledger.py validation.py chain.py
├── offline/     voucher.py proofs.py note.py verifier.py attestation.py hardware_sim.py
│                                                      voucher, vault proofs, chained notes, verifier, SIMULATED hardware
├── blockchain/  exposure.py state_root.py             exposure limits (R1-R9), Merkle root of vaults
├── consensus/   interface.py poa.py pow.py            PoA (devnet) and PoW (public network)
├── node/        storage.py mempool.py node.py main.py full node (chain+mempool+P2P+miner)
├── wallet/      wallet.py hd.py transaction_builder.py vault_builder.py
├── network/p2p.py  api/server.py  cli.py              P2P, HTTP API, command-line wallet
├── tools/       devnet netgen localnet publish_genesis faucet monitor   devnet; PoW genesis; local testnet; release bundle; faucet; monitor
├── logs.py      network/limits.py                     logging with secret redaction; token bucket (P2P/API)
web-wallet/ (PWA, online)   android-wallet/ (native, online)   tests/   docs/   scripts/
```

Change relative to the brief: the transaction validation rules live in
`blockchain/validation.py` (not in `node/validator.py`) to avoid a circular dependency
between chain and node and so that the Android app/tools can reuse the same rules code.

Documentation: `docs/pq-migration.md` (**post-quantum migration: what is and is not covered**), `docs/offline-chained-payments.md` (**approved architecture of chained offline payments**),
`docs/security-assumptions.md` (security assumptions), `docs/running-a-node.md` (operating a node), `docs/testnet.md` (testnet, local testnet and smoke test), `docs/protocol.md` (rules of Stages 1–3), `docs/whitepaper.tex` (whitepaper 1.0.0), `docs/offline-payments.md` (vaults and vouchers:
specification and threat model — **central requirement**) and `docs/architecture.md` (risks and decisions).

## License and security
Apache-2.0 (`LICENSE`, `NOTICE`). Apache-2.0 rather than MIT because it adds an explicit patent grant (with defensive termination), which matters for cryptographic and payment code, while staying permissive and
compatible with the libraries used. Report vulnerabilities privately: `SECURITY.md`. Taking part in the public testnet: `docs/testnet.md`.
