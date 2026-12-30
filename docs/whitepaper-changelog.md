# Whitepaper changelog

## Version 1.0.1 — 28 December 2026 (Release 1.0 Edition)

Updated `docs/whitepaper.tex` and rendered `Whitepaper_AuLEØN.pdf` (36 pages) to reflect
the operational validation of release 1.0 on the public testnet. Protocol sections, formulas,
economic parameters and architecture are unchanged.

### Changed
- **Version/date:** title page, header and PDF metadata now read v1.0.1, Release 1.0 Edition,
  28 December 2026; a logo mark (`auleon-logo.png` / `AuLEON.png`) is rendered on the cover and header.
- **Title page status box and abstract:** now state that the protocol is implemented and
  operational on the public testnet (`auleon-testnet-b951ad1a`), validated between independent
  computers and networks, while the mainnet remains unlaunched and unaudited.
- **Section 3 (Implementation and Verification Status):** rewritten for the current state.
  Added **3.2 Field validation on the public testnet** with the recorded results:
  two independent Linux computers on different Internet networks (PC1 mobile hotspot, PC2 home
  Internet), TCP relay communication, handshake and chain synchronization, PC2 as miner and PC1
  as synchronizing node; real mining with rewards received and height advancing; independent
  wallets used through CLI and Web Wallet; the 10 AULN on-chain transfer from the PC2 mining
  wallet to a Web Wallet address, confirmed in block 4586 with 20 confirmations, recognized by
  the Web Wallet (balance 10 AULN), API-confirmed as `transfer` on `auleon-testnet-b951ad1a`,
  transaction hash `ab0927efbe6cd1058936f4bea91e895fed6bb341f80747e17f94f4221b262829`;
  offline transfers between Android phones, including airplane mode.
- **Status matrix:** public testnet moved to *Operational*; mining, wallets, P2P across networks,
  offline payments and Web Wallet rows updated with field evidence; external audit remains
  *Not yet*; mainnet remains *Not launched*.
- **Test base:** updated to the current suite (Python 693 passed, 1 skipped; 521 Python test
  functions, 60 JavaScript, 58 Kotlin; web-wallet 53/53) and the field validation.
- **Known limitations:** public testnet now running but small-scale and valueless; no external
  audit; hardware attestation still simulated; Android device results operator-reported and
  AULN-012 open; NFC/BLE still need broader field testing; no received-payments history in
  Android; name/ticker/logo not cleared.
- **3.6 Release preparation (formerly "Path from testnet to mainnet"):** split into three tracks —
  A. already completed (tests and field validation), B. mainnet configuration and publication
  (not yet done), C. software distribution and onboarding. Mainnet is explicitly not declared
  published.
- **Section 10 (P2P):** new subsection **Connectivity Across Different Networks** covering
  IPv4/IPv6 and DNS seeds, multiple seeds and bootstrap lists, the TCP relay (same chain_id,
  genesis and network only; bytes only; handshake still validates), UPnP/manual address as
  best-effort NAT traversal, exponential-backoff reconnection and anchors, and failure
  diagnostics. Mempool section notes the local expiry policy; network defenses note relay use.
- **Client software / verification methodology:** Web Wallet and Android paragraphs updated to
  include public-testnet use and real-device airplane-mode transfers; test methodology now lists
  field validation on the public testnet and is explicit that field results are small-scale and
  no substitute for an external audit.
- **Conclusion:** states that AuLEØN moved from implementation and local validation to real
  operational validation across computers and networks, with the main flows demonstrated, and is
  prepared to enter the launch phase while the mainnet remains unlaunched.
- **API appendix and disclaimer:** status route mentions mempool stats, relay/NAT state and
  connection diagnostics; disclaimer reflects testnet operation and the continuing absence of an
  external audit and mainnet launch.
- **Typography:** long transaction hash and chain id wrapped in tables to avoid overflow.

### Unchanged
- Consensus rules, Proof-of-Work, monetary policy and all formulas; 100,000,000 AULN cap; zero
  premine; ML-DSA-44-only signatures; UTXO model; offline payment rules R1–R9; genesis values;
  Chain ID; address format; parameters in the appendices.

## Version 1.0 — Release 1.0.0 Edition (December 2026)

- Initial release edition: protocol v3, reference implementation 1.0.0, local verification only,
  public testnet not operated, mainnet not launched, no external audit.
