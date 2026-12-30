# Whitepaper consistency review — 1.0.1 (Release 1.0)

Source reviewed: whitepaper "Version 1.0 (Mainnet Readiness Edition)" (`pasted-content.txt`) against the 1.0.0 release tree.
The corrected whitepaper is `docs/whitepaper.tex`.

## Corrections applied
| Topic | Old statement | Corrected statement |
|---|---|---|
| Reference version | "Reference implementation 0.1.1 and later" / "after release 0.3.1" | "Reference implementation 1.0.0" / "at release 1.0.0" |
| Edition title | "Mainnet Readiness Edition" | "Release 1.0.0 Edition" |
| Public testnet | "The public testnet phase has been completed"; flows "exercised on the public testnet" | Public testnet has **not** been operated/published; verification is local (suites + multi-process local testnet). Public-testnet rows changed to "Tooling ready" / required work. |
| Android | "Gradle/APK build, real-device testing..." stated as verified fact | Maintainer reports APK build and real-device online/offline tests including airplane-mode offline transfer; not independently reproduced in the release environment. NFC/BLE field testing pending. |
| Test counts | "roughly 400 Python / 60 JS / 50 Kotlin" with public testnet runs | 427 Python test functions, 60 JS tests, 55 Kotlin tests; Python 565 passed / 1 skipped, smoke 1 passed, web 53 passed, build reproducible; Android JVM not rerun here. |
| CI | "The complete test suites are run in continuous integration" | Python, web-wallet and Android workflows are defined in the repository; no CI run results published yet. |
| Mainnet | "Mainnet — Ready to launch"; "the mainnet launch is prepared" | Mainnet **not launched**; 1.0.0 genesis bundle is an unpublished draft; explicit authorization and blockers required. |
| Audit | "No external audit" kept, but surrounding text implied readiness | Kept explicitly: only an AI-assisted audit exists; external audit remains required before real value. |
| Conclusion/disclaimer | "public testnet phase is complete... mainnet launch is prepared" | Local verification only; public testnet not operated, mainnet not launched, no external audit. |

## Remaining limitations documented in the whitepaper
- Hardware attestation is simulated.
- Offline payments are never final until settled on-chain (double-spend bounded/compensated, not prevented).
- Multi-hop offline payments need animated QR/NFC/BLE; NFC/BLE need field testing.
- No public testnet run, no external security audit, no real hardware attestation, no name/ticker clearance.
- Android Keystore is not bound to per-use user authentication (AULN-012); Android build/device result is maintainer-reported.
- Web wallet ML-DSA library (`@noble/post-quantum 0.7.1`) is not independently audited.


---

## Review for whitepaper v1.0.1 (28 December 2026)

Scope: consistency of `docs/whitepaper.tex` / `Whitepaper_AuLEØN.pdf` with the code, docs and
official network parameters in this tree, after the operational validation on the public testnet.

| Topic | Check | Result |
|---|---|---|
| Version / date | Cover, header, PDF title say v1.0.1 / Release 1.0 Edition / 28 December 2026; reference implementation remains 1.0.0 | Consistent |
| Protocol constants | `max_supply` 10^16 units (100,000,000 AULN), 8 decimals, `min_fee` 1000, `min_fee_per_byte` 1, `max_block_txs` 2000, `max_block_bytes` 3,000,000, `max_tx_size` 400,000, `max_tx_inputs/outputs` 256, `max_future_drift` 7200, `pow_retarget_interval` 1440 at 60 s, `coinbase_maturity` 100, vault limits 64/100 %/1440/43200/10080/16 | Matches `auleon/blockchain/params.py`, `auleon/networks/data/testnet/genesis.json` and Appendix B |
| Network identity | Testnet `auleon-testnet-b951ad1a`, genesis `d8216fe9206eeb15e61ea5669413835ff8f8d891496526fdaf87e40402767ba8`, mainnet draft `auleon-mainnet-8b475eda` | Matches `auleon/networks/registry.py` and the official bundles |
| Signatures | ML-DSA-44 only; regression test enforces no classical signature code | Matches code and tests |
| P2P features | IPv4/IPv6, multiple/DNS seeds, bootstrap lists, LAN discovery, TCP relay with same-network pairing, UPnP, backoff 5 s–300 s, anchors, diagnostics (`timeout`/`refused`/`dns`/`handshake`/`other`) | Matches `auleon/network/{p2p,addrbook,discovery,bootstrap,relay,nat}.py` and `docs/connectivity.md` |
| Mempool | 5000 tx / 20 MB, fee-rate eviction, revalidation, local expiry default 14 days | Matches `auleon/node/mempool.py`, `auleon/node/main.py` (`--mempool-expiry`) |
| Test counts | Python 693 passed, 1 skipped; 521 Python test functions, 60 JS, 58 Kotlin; web-wallet 53/53 | Matches the last full run in this tree; JS/Kotlin counts are static |
| Field results | Two Linux nodes on different networks (hotspot + home Internet) via TCP relay; mining; wallets; 10 AULN transfer block 4586, 20 confirmations, tx hash; offline airplane-mode transfers | Recorded as operator-reported field validation, attributed and dated; not reproduced in the automated sandbox |
| Mainnet | Explicitly **not launched**, bundle unpublished draft; checklist separates completed tests, mainnet configuration/publication, distribution/onboarding | Matches `docs/release-checklist.md` and `auleon/networks/registry.py` (`status: draft`) |
| Audit / hardware | External audit "not yet"; hardware attestation simulated | Matches repository state; no audit or real attestation is claimed |
| Limits | Testnet small-scale and valueless; Android device results operator-reported; AULN-012 open; NFC/BLE need field testing; name/ticker not cleared | Consistent with `docs/release-checklist.md` and `SECURITY.md` |
| Rendering | `tectonic whitepaper.tex` produces 36 pages; no unresolved references; only a 1 pt overfull box | OK |

No discrepancy was found between the updated whitepaper and the code/parameters. The field
evidence in Section 3.2 is a record of the validation runs supplied by the operators; the
automated environment validates the software and the consistency of the document, not those
external runs.
