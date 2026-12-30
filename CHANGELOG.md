# Changelog

## 1.0.0 — release preparation (2026-12-26)

Stabilisation and release-preparation pass. **Protocol v3, consensus rules, issuance/rewards, the 100,000,000 AULN cap, transaction validation and ML-DSA-44 are unchanged.**

- **`vault_max_value` default raised to 100,000,000 AULN (= max supply)** from 10,000 AULN per vault; this is a consensus parameter and changes the genesis parameters/`chain_id` for new networks. Existing 0.3.1 networks are unchanged. Client fallbacks, docs and the mainnet genesis draft were updated/regenerated; no other consensus rule changed.
- **Version 1.0.0** across the Python package (`auleon/__init__.py`, `pyproject.toml`), web wallet (`package.json`/lockfile) and Android wallet (`versionName`/`versionCode`). Historical release notes, protocol identifiers (`chain_id`, transaction/offline formats, domain-separation tags) and audit reports of 0.3.1 are preserved unchanged.
- **Temporary files removed** from the tree (three stray `sed*` leftovers) and the pre-launch check extended to reject such leftovers.
- **Whitepaper aligned with the code** (`docs/whitepaper.tex`): reference implementation 1.0.0; local-testnet and Android results stated as actually verified; public testnet, CI and external audit stated honestly; mainnet marked as not launched and not ready for real value.
- **Mainnet genesis draft bundle** prepared under `release/mainnet-genesis-draft/` (genesis, manifest, empty seeds file, genesis hash, SHA-256 checksums, verification/startup instructions). It is a **draft** and has not been published or activated; no seed addresses were invented.
- **CI**: added Python (`pytest`, pre-launch check) and web-wallet (`npm ci`, `npm test`, build check) GitHub Actions workflows alongside the existing Android workflow.
- **`scripts/prelaunch_check.py`** now also checks cross-project version consistency, temporary/leftover files, required release artefacts, whitepaper/documentation consistency and artifact checksums.
- **Documentation** (README, release checklist, testnet/Android/web-wallet notes) updated to 1.0.0 and corrected where it contradicted the code.


## Unreleased

- **P2P address propagation and network resilience (`auleon/network/p2p.py`, `auleon/network/addrbook.py`):** newly admitted valid addresses learned through `addr` are forwarded progressively to other ready peers (bounded `PEX_FORWARD_MAX=32` per event, never back to the origin/announcer, deduplicated via per-peer `relayed`/`addr_received`, LAN addresses never leaked to public peers); a deterministic duplicate-connection tie-break keeps the connection initiated by the smaller `node_id`, fixing simultaneous redials that could close both connections and leave two nodes permanently disconnected; already-connected inbound nodes are excluded from outbound dials by their advertised listen address; periodic refresh now asks a ready peer for `getaddr` and pushes a small sample to a random ready peer, so knowledge spreads among independent peers even when healthy; per-peer `relayed` memory is bounded (`MAX_RELAYED_PER_PEER=4096`); `_fails` is pruned on save; protected seeds no longer count against `MAX_KNOWN`; inbound peers that did not announce a listen port are not gossiped (no ephemeral-port pollution); self/external announced addresses are never learned or dialled; new stat `addr_forwarded`. No consensus, mining, wallet, transaction, cryptographic or protocol-message format change. New tests in `tests/test_peer_discovery.py` (bootstrap offline -> remaining nodes connect directly, forwarding of addresses learned via `addr`, persistence across restart with bootstrap offline, invalid/duplicate/loop guards, 4-node propagation, bounded table preserving seeds).

- **Whitepaper v1.0.1 (Release 1.0 Edition, 28 December 2026):** `docs/whitepaper.tex` and `Whitepaper_AuLEØN.pdf` updated with the public-testnet operational validation (two independent Linux nodes on different networks via TCP relay, mining, synchronization, CLI/Web Wallet use, 10 AULN on-chain transfer in block 4586, offline airplane-mode transfers), revised status matrix, limitations, three-track release preparation, P2P cross-network subsection, conclusion and disclaimer; logo mark added (`docs/auleon-logo.png`, `docs/AuLEON.png`); `docs/whitepaper-changelog.md` and the consistency review updated. No consensus, parameter or wallet change.

- **DNS seed resolution fix:** `resolve_host_addresses()` now queries `AF_UNSPEC` and also `AF_INET` and `AF_INET6` explicitly, merging all results (IPv4-mapped IPv6 folded to IPv4, deduplicated, capped at `MAX_SEED_ADDRS`). Fixes host-name seeds learning only IPv4 on systems where an `AF_UNSPEC` lookup hides the IPv6 answer even though `getaddrinfo(AF_INET6)` returns it; `netdiag` uses the same resolver. New tests for mixed-family merging, IPv6-only hosts and mapped-address folding.

- **Audit follow-up (connectivity/operations):** explicit DNS seeds (`--dns-seed HOST[:PORT]`, `$AULEON_DNS_SEEDS`, default port 8333, IPv4/IPv6 resolution, entry points only); mempool expiry policy (`--mempool-expiry`, default 14 days, `0` disables; `mempool_stats` in `/api/status`; node maintenance loop expires/revalidates every 60 s); relay read-only HTTP status endpoint (`relay_server --status-listen`, `/health`, `/status`, `/metrics` with waiting/active_pairs/paired/registered/uptime) and `monitor --relay URL` health checks with alerts. New `tests/test_audit_evolutions.py` (6 tests). No consensus, issuance, wallet, genesis or block-format change.

- **P2P connectivity fixes (urgent follow-up):** removed the unconditional `Task.cancelling()` call in `_connect_loop` (Python 3.11+ only) that raised `AttributeError` every loop iteration on Python 3.10 and prevented relay pairing/peer discovery — the loop is now version-safe and stops via an explicit flag; unexpected errors in the connection/ping/bootstrap/peer loops log the exception message and full traceback; relay peers no longer consume direct outbound slots and a node seeks a relay only while it has no relay-tunnelled peer (no duplicate pairing storms, hard cap on relay peers, duplicate node connections closed after handshake); relay pairing failures are classified in diagnostics; relay server supports dual-stack `[::]`; `requires-python >= 3.10`. New tests: Python 3.10 task shim, traceback logging, single/stable relay pairing, direct seed not starved by relay peer, relay rejects same chain_id/different genesis, official testnet relay sync + mining (685 passed, 1 skipped).

- **Cross-network P2P connectivity (`auleon/network/p2p.py`, `nat.py`, `relay.py`, `bootstrap.py`, `auleon/node/main.py`, `node.py`, `auleon/tools/{relay_server,bootstrap_server,netdiag}.py`):** IPv4/IPv6 multiple seeds (repeatable/comma-separated, `AF_UNSPEC` resolution of both A/AAAA); HTTP bootstrap peer lists (`--bootstrap` / `$AULEON_BOOTSTRAP`) with bundled server tool; TCP rendezvous relay for NAT/CGNAT/hotspot nodes (`--relay`, `--relay-listen`, bundled `relay_server`; relay only pipes bytes, normal handshake/consensus validation still applies; relayed peers marked `via_relay`, not PEX-gossiped, not saved as anchors); best-effort UPnP IGD port mapping (`--nat-upnp`, external IP announced) and `--external-address`; detailed failure diagnostics (`fail_timeout`, `fail_refused`, `fail_dns`, `fail_handshake`, `fail_other`, bounded `network.connect_errors` in `/api/status`) and `python -m auleon.tools.netdiag`; robust shutdown with racing cancellations. No consensus, block-format, wallet or compatibility change. New `tests/test_connectivity.py` (12 tests: relay-only handshake + block sync + tx propagation, real-process relay sync, reconnect after relay loss, bootstrap discovery, IPv4/IPv6 seeds, UPnP fake gateway, diagnostics, netdiag) and `docs/connectivity.md` (including infrastructure-dependent limitations).

## Unreleased

- **IPv6 support for P2P endpoints (`auleon/node/main.py`, `auleon/network/p2p.py`, `addrbook.py`, `discovery.py`):** `_hostport()` now parses IPv4, bracketed IPv6 (`[::]:8333`, `[2001:db8::1]:8333`), `:port`/bare port and strips brackets before `asyncio.start_server()`; invalid hosts/ports raise a clear error (CLI exits 2). `--listen [::]:port` binds dual-stack (IPv4+IPv6) when the OS allows; `[IPv6]:port` binds IPv6. `--seed`/`seeds.txt` accept `[IPv6]:port` (hardened `parse_hostport` rejects malformed bracket/port combinations); LAN discovery targets accept bracketed IPv6 and discovery opens an optional IPv6 UDP socket (IPv4 discovery unchanged); `--api-advertise` formats IPv6 with brackets. New `tests/test_ipv6.py` (47 tests).
## Unreleased

- **Fix reconnect counter (`auleon/network/p2p.py`):** `network.reconnects` is now incremented in `_after_handshake()` when a full handshake succeeds for a node id (or outbound address) already connected before, regardless of which side initiated the new connection. Previously it was incremented in `connect()` before the handshake, so an inbound reconnect (the other node dialing first) or a failed/rejected attempt miscounted. Failed dials, rejected duplicates and first-time peers never count; backoff and duplicate-connection guards unchanged. New test `test_reconnect_counter_counts_only_effective_reconnections`.
## Unreleased

- **Continuous P2P chain-state refresh and sync fixes (`auleon/network/p2p.py`, `auleon/node/node.py`):** `ping` now requests stats and `pong` returns the peer's current `height`/`work` (validated nonce/TTL/format; invalid or stale pongs never change peer state; legacy ping echo preserved); `blocks` replies also carry validated `height`/`work`; `maybe_sync()` re-evaluates automatically on every validated announcement with more work; `on_blocks_message()` continues `more=True` batches even when the tip does not move, guards against identical unproductive batches (`MAX_NO_PROGRESS_BATCHES=5`) and duplicate `getblocks` while in flight (`SYNC_REQUEST_TIMEOUT=20 s`); `sync_state`/`syncing()` now report `"syncing"` whenever a peer announces a heavier chain (`behind`, `peers_ahead`, `best_peer_work` added to `/api/status`), not only while a request is in flight; new stats `stat_updates`, `stat_invalid`, `sync_requests`, `blocks_batches`. New `tests/test_p2p_sync.py` (11 tests, including two independent node processes with continuous mining, connection before advancement, temporary disconnect and restart sync).
## Unreleased

- **Distributed peer discovery hardening (`auleon/network/p2p.py`, `addrbook.py`):** proactive PEX gossip of new participants to other ready peers (never echoed back, never leaking LAN addresses to public peers); `sample_for_relay` excludes addresses already relayed to a peer; per-connection learned-address cap (`MAX_ADDR_LEARNED_PER_PEER=64`) with flood misbehavior; `peers.json` v2 format with `last_success`/`last_attempt`/`fails`, bounded (`MAX_SAVED_PEERS=1000`), atomic with `fsync`, legacy list format still readable, corrupt files ignored; reconnection backoff now correctly capped at `RECONNECT_MAX=300 s`, in-flight dial guard (`_connecting`) prevents simultaneous retries to the same address, `target_outbound` triggers `getaddr` and DNS seed refresh when outbound peers drop; new stats (`addr_relayed`, `addr_learned`, `addr_rejected`, `getaddr_served`, `reconnects`, `target_outbound`) in `/api/status`; new `docs/peer-discovery.md` and `tests/test_peer_discovery.py` (15 tests: PEX 3 nodes, persistence/restart without seed, reconnect, offline seed, incompatible genesis/chain_id, flood caps, block sync, LAN persistence, 3 real processes).
- **Timestamp consensus fix (`timestamp_equal_parent_v1`):** mining templates now use `max(now, MTP + 1)` instead of `max(now, parent + 1)`; a new MTP-only rule (`block.timestamp > median_time_past(last 11)`, future bound kept) is activated per network in `auleon/blockchain/consensus_rules.py`: Mainnet `None` (not activated automatically, draft chain), Testnet and custom/devnet/private chains height 0, optional explicit `params.timestamp_rule_height` (omitted from serialization when `None`, so existing genesis bytes/hashes are unchanged). Equal timestamps are accepted once active; legacy strict monotonicity remains where not activated. Offline PoW checkpoint verification follows the same activation. New `tests/test_timestamps.py`; updated adversarial timestamp tests. Mainnet draft status and empty public seeds are now surfaced in CLI/logs/status (`network_status`, `network_draft`, `network.seeds_bundled`) and documented in `docs/networks.md`.
- **Automatic genesis management for official networks (`auleon/networks/`):** the official Mainnet and Testnet genesis bundles now ship inside the package (`auleon/networks/data/{mainnet,testnet}/`: `genesis.json`, `manifest.json`, `seeds.txt`, `SHA256SUMS`, ML-DSA-44 `signature.json`) with pinned `chain_id`, genesis block hash, file SHA-256 and release public key compiled into `auleon/networks/registry.py`. Verification recomputes the genesis block from `genesis.json`, checks SHA256SUMS and the ML-DSA-44 manifest signature, and refuses tampered/mismatched bundles. New CLI: `python -m auleon.networks list|verify|show|genesis` (entry point `auleon-networks`).
- **Network selection without manual files:** `auleon.node.main --network mainnet|testnet|custom|auto` (default auto). `--genesis PATH` remains for private/dev networks. On first start the datadir is pinned with `genesis.json` + `network.json` (format `auleon-network-pin-v1`); existing pins are never overwritten. A software update that bundles a different genesis for an existing network is refused (`GenesisUpdateRequired`) unless the operator explicitly passes `--use-stored-genesis` or uses a new datadir; legacy `chain.db`-only datadirs are matched by their genesis hash and pinned safely. Auto without a pin uses `$AULEON_NETWORK`, else Testnet.
- **P2P network identity:** `version` now announces `network` (mainnet/testnet/custom) in addition to `chain_id` and genesis hash; the handshake rejects peers with a mismatched network identifier (older peers that omit the field remain accepted when `chain_id` and genesis match) and counts refusals in `network.incompatible_refused`. LAN discovery beacons carry `network` too. `/api/status` exposes `network_name`, `genesis_hash`, `genesis_source`, `genesis_pinned`.
- **Docs/tests:** new `docs/networks.md`; updated README, `docs/running-a-node.md` and `docs/testnet.md`; new `tests/test_networks.py` (bundle verification, tamper detection, selection/pinning, update refusal, legacy datadir, custom genesis, P2P handshake identity, node start without genesis file).

- **Automatic bootstrap (no manual peers):** nodes read `seeds.txt` by default (`$AULEON_SEEDS_FILE`, datadir, cwd, repo root; host names are DNS seeds), send/listen to LAN UDP discovery beacons on port 8334 (chain_id + genesis validated; `--no-discover` disables), keep peers in `peers.json`/anchors and reconnect with backoff; the API reports `syncing`/`sync_state` and discovery info.
- **Wallets:** web wallet probes stored/origin/local candidates (`src/core/discover.js`) and shows real connection/sync states; Android wallet adds UDP LAN discovery, candidate probing (`NodeDiscovery`) and the same status states. `seeds.txt` at the repo root ships with comments only (no invented seeds).
- **Tests:** `tests/test_bootstrap.py` covers beacon validation, DNS-seed host names, cross-network rejection, LAN discovery sync and a two-process PC1/PC2 bootstrap; web `test/discover.test.mjs`; Android `NodeDiscoveryTest`.
- **Final audit and release verification (2026-12-26):** revalidated AULN-001..013 in the corrected code; added adversarial timestamp/difficulty tests (`tests/test_audit_adversarial_auln003.py`); hardened AULN-003 further so timestamps must also be strictly greater than the parent's (in addition to median-time-past); expanded `scripts/prelaunch_check.py` (placeholder URLs/`.invalid`, missing required docs/metadata, version consistency, rebuilt web wallet, CSP); replaced `.invalid` contacts/URLs in `SECURITY.md`/`pyproject.toml` with the public repository and GitHub private vulnerability reporting; updated README/CHANGELOG/release-checklist/testnet/architecture/pq-migration to remove obsolete statements; produced `audit/AuLEON_Final_Audit_Report.md` and a fresh clean ZIP. See the final report for exact test counts and SHA-256.
- **Security audit fixes (AULN-001..012, audit of 2026-12):**
  - **AULN-001 (High):** PoW offline proofs now require an explicit target (from a trusted node's `next_target`) or a trusted anchor `(height, hash)`; a proof with neither, or with target equal to `pow_limit` without an anchor, is rejected. With an anchor the checkpoint header chain must contain it or continue from it. `CheckpointStore.observe_anchor` added; Python/JS/Android clients record the anchor and target from the node status while online. Proof format unchanged; PoW vectors updated with an `anchor` field and tests pass the target/anchor.
  - **AULN-002:** P2P address learning rejects host names from peers (only IP literals; explicit seeds still allow host names); public peers can no longer make a node dial loopback/private addresses via hostnames.
  - **AULN-003:** block timestamps must be strictly greater than the median of the previous up to 11 blocks (median-time-past) in addition to `max_future_drift`.
  - **AULN-004:** the block producer computes the reward from the same pre-transaction supply as validation; blocks at the supply cap are now consistent.
  - **AULN-005:** `peer.known` is capped (`MAX_PEER_KNOWN`) and only accepts valid 64-hex hashes.
  - **AULN-006:** orphan blocks are checked against size/format/Merkle rules before storage and the orphan pool is bounded by total bytes (`MAX_ORPHAN_BYTES`).
  - **AULN-007:** `voucher_claim` validates its outputs (`_check_outputs`) and requires a positive payout after the fee.
  - **AULN-008:** CLI `recover` reads the recovery key from `AULEON_RECOVERY_KEY` or a prompt; a positional key is still accepted for compatibility but prints a warning.
  - **AULN-009:** API CORS is restricted to localhost/127.0.0.1/[::1] origins by default; extra origins are opt-in via `--api-cors-origin` (`*` restores the old behaviour).
  - **AULN-010:** web-wallet CSP adds `frame-ancestors 'none'`; `dist/` rebuilt.
  - **AULN-011:** the coinbase is subject to `max_tx_outputs`/`max_tx_size`.
  - **AULN-012:** documented limitation (Android Keystore key not user-auth-bound; app-level gate remains); no SDK available to test a change.
  - Regression tests added in `tests/test_audit_regressions.py`; suite now 558 passed, 1 skipped.
- **Offline receiver policy: no fixed 5 AULN default value cap (Android, web, Python verifier):** `ReceiverPolicy.maxValueSoftware`/`maxValueHardware` now default to `VALUE_CAP_NONE` (no fixed cap; bounded by the vault slot's real value), so valid 20 AULN / 1,000 AULN software payments are accepted by default. The caps remain configurable in Receiver policy (blank field = no fixed cap) and an explicit lower cap (e.g. 5 AULN) still rejects with `value above the software level cap`. UI texts now show `no fixed cap (vault max)` or the configured cap. Depth/hops and margin defaults are unchanged. Tests updated/added in Python, Kotlin and web.
- **Android offline receive/import post-scan UX:** after scanning (or verifying pasted/filed JSON/frames) the dialog closes and an explicit **Offline payment received** dialog shows amount, vault/slot, request_id, depth/level, pending status and **Settle on-chain**/**Close**; failures show **Payment not accepted** with the exact verifier reason (policy-cap errors point to Receiver policy without changing defaults) instead of a snackbar hidden behind the dialog. `verifyOfflinePaymentText` reports success/error callbacks and logs `AulnOffline` events (`verify_start`/`verify_success`/`verify_failed`, request_id/amount/reason). Fixed stale `activeRequestId` when opening a fresh receive request and passed the request id explicitly into scanner mode. Tests cover `verifyIncoming` success, 20 AULN value-cap rejection, request_id mismatch and a 63-frame batch.
- **Offline AULN1 reader/transport hardening (web + Android):** non-destructive reassembly — invalid frames, frames from another batch, conflicting copies and inconsistent chunk sizes are rejected with a clear reason while valid frames already collected are kept (only the explicit Reset clears the batch; CRC mismatch reports the failure without discarding parts). Live frame progress (`Frames x/62`), last frame, duplicate/rejected counts, 30 s scan inactivity timeout, main-thread UI updates and overlay brought above the camera, sender QR interval now 500 ms with cycle counter, structured `AulnOffline` logs, default QR chunk reduced from 480 to 320 chars, clipboard paste and `.txt` save/load for frames/JSON on Android and copy/paste/download/load on web. Android debug builds no longer set `FLAG_SECURE` so `uiautomator dump` can inspect the Compose UI; offline controls expose `testTag`s/content descriptions. Legacy WFX1 vectors migrated to AULN1 (WFX1 remains accepted on read). Tests cover 62-frame out-of-order/corrupted batches and a camera-less local-testnet E2E.
- **Project renamed DAiLEØN → AuLEØN, symbol DLON → AULN** (breaking, before any public network): package `daileon` → `auleon`, address prefix `dlon3` → `auln3`, recovery key `dlonk1-` → `aulnk1-`, all `DLON-…` domains → `AULN-…`, env vars `DAILEON_*` → `AULEON_*`, payment links `daileon:` → `auleon:`, Android `br.daileon.wallet` → `br.auleon.wallet`.
  `scripts/rename_project.py` got `--old-display` for display names with accents. Provisional app icon is now an **"A"** (`scripts/gen_icons.py`). Not compatible with earlier builds.
- **Project renamed Cocodril → DAiLEØN, symbol CCDL → DLON** (breaking, before any public network): package `cocodril` → `daileon`, address prefix `ccdl3` → `dlon3`, recovery key `ccdlk1-` → `dlonk1-`, all `CCDL-…` domains → `DLON-…`, env vars `COCODRIL_*` → `DAILEON_*`, payment links `cocodril:` → `daileon:`, Android `br.cocodril.wallet` → `br.daileon.wallet`.
  `scripts/rename_project.py` now derives ASCII identifiers from accented names (`DAiLEØN` → `daileon`, class names such as `DaileonError`) and keeps the display name only in text. Vectors regenerated, web wallet `dist/` rebuilt. Not compatible with earlier builds.
- Provisional **"D" app icon** (web wallet icons + manifest/favicon, Android adaptive-icon foreground) generated by `scripts/gen_icons.py`; replace with final artwork when available. The web wallet build id (service-worker cache version) now also covers icons and manifest, so installed copies refresh them.
- **Project renamed Crocodile → Cocodril, symbol CROC → CCDL** (breaking, before any public network): package `crocodile` → `cocodril`, address prefix `croc3` → `ccdl3`, recovery key `crock1-` → `ccdlk1-`, all `CROC-…` domains → `CCDL-…`, env vars `CROCODILE_*` → `COCODRIL_*`, payment links `crocodile:` → `cocodril:`, Android package / applicationId `br.crocodile.wallet` → `br.cocodril.wallet`.
  Done with `scripts/rename_project.py` (now also renames nested directories and covers `.kts/.mjs/.yml/.xml` files); vectors regenerated, web wallet `dist/` rebuilt. Addresses, txids and keys from the Crocodile/CROC builds are not compatible.
- **Symbol renamed WFLX → CROC** (breaking, before any public network): address prefix `wflx3` → `croc3`, recovery key `wflxk1-` → `crock1-`, all `WFLX-…` signature / hash domains → `CROC-…`
  (so addresses, checksums, txids and HD keys differ from 0.3.1), `--genesis-wflx` → `--genesis-croc`, `WFLX_E2E_*` → `CROC_E2E_*`. Python, CLI, web wallet (dist rebuilt), Android wallet sources, scripts, tests and docs
  updated; `web-wallet/test/vectors.json` regenerated. Old `wflx…` addresses and `wflxk1-` keys are rejected (tests added). The address encoding is unchanged: lowercase RFC 4648 base32 + 4-byte SHA-256 checksum (not Bech32).
- Android wallet: fixed a crash in the *Receive* dialog (QR built for an empty address when a poll cleared the snapshot, e.g. network change detected); added `.github/workflows/android.yml`
  (unit tests + debug APK + R8 release compile on a runner with the Android SDK) and a testnet quick start / test list in `android-wallet/README.md`. Still not compiled or run on a device by the author.
- **Android wallet ported to protocol v3** (ML-DSA-44 via BouncyCastle 1.87, `croc3`, tx version 3); tests now read the web wallet's `vectors.json`.
- Fixed a JVM signature clash in `WalletViewModel` (`setRequireAuth`) that would have stopped the app from compiling.
- Verified on the JVM and against a local testnet. The app itself has not been built with the Android SDK or run on a device.

## 0.3.1 — public-testnet readiness (protocol v3, consensus UNCHANGED)
Same protocol v3 and `chain_id`s: 0.3.0 nodes still interoperate on the wire (new P2P features are negotiated). Data directories written by 0.3.1 store new blocks in a binary
column that 0.3.0 cannot read (0.3.1 reads old data); do not downgrade a data directory.
- **Vaults and offline payments now work on PoW networks.** Before, `make_checkpoint` required an authority signature, so vault proofs could not be built or verified on a PoW chain. A PoW checkpoint is a
  header chain (`{"headers": [...]}`): the state header plus `k` linked descendants, each with `hash ≤ max_target`, chosen by the receiver (`CheckpointStore.pow_max_target`, `ReceiverPolicy.pow_confirmations`).
  New `Chain.vaults_at(height)` rebuilds the historical registry from undo records (tested against every block's `state_root`). Stale same-height blocks are not fraud under PoW. PoA behaviour is unchanged.
  Security limits: `docs/security-assumptions.md`.
- **Compact binary transaction and block format** (`blockchain/txcodec.py`): lossless, canonical, strict (hostile input only raises `ValidationError`); a simple transfer is 3,870 B instead of 7,895 B. Canonical JSON still
  defines txids and validity. Used by `POST /api/tx` (`Content-Type: application/octet-stream`), `GET /api/tx/<txid>/bin`, the P2P `txb` message (capability `txbin1`, negotiated in `version`) and block storage.
- **Network for a public testnet**: `--seeds-file`, host-name seeds expanded to several addresses, bounded group-diverse address table, public peers cannot make a node dial private addresses, outbound peers in distinct
  /16 (IPv4) or /32 (IPv6) groups, per-group inbound cap and eviction in favour of new groups, rate limit on new inbound connections, cap on sockets still in handshake, handshake-failure strikes, anchor peers kept across restarts,
  `getaddr` cooldown and periodic address refresh, clear English connect/disconnect log lines with reasons and counts, `/api/status.network`. Optional TLS for the API (`--api-tls-cert/--api-tls-key`), reverse-proxy recipe in `docs/testnet.md`.
- **Tooling**: `crocodile.tools.publish_genesis` (create/verify a release bundle: genesis, manifest, seeds, checksums, optional GPG), `crocodile.tools.faucet`, `crocodile.tools.monitor`, and `scripts/smoke_test.py` for remote nodes
  (`--faucet-url`, `--read-only`, `--expect-genesis`, `--ca-file`, waits scaled to the block time).
- **Docs** rewritten for protocol v3 (`protocol`, `offline-payments`, `offline-chained-payments`, `pq-migration`, `architecture`, `release-checklist`, `testnet`, `security-assumptions`): no references to the removed formats; real vs simulated
  stated explicitly (hardware attestation is simulated).
- **Project files**: `LICENSE` (Apache-2.0) and `NOTICE`, `SECURITY.md` (contacts later replaced by the repository's GitHub private vulnerability reporting), complete `pyproject.toml` metadata (license, classifiers, entry points).
- **Not done in this release**: Android port to v3 and web-wallet vault/offline screens (see `docs/release-checklist.md`).
- **Incremental vault `state_root`** (`blockchain/state_root.py: StateRootCache`, used by `Ledger.state_root`). Same bytes as before (format and consensus unchanged;
  `Ledger.state_root_full` is the reference): leaves are recomputed only for vaults that changed, the Merkle tree is patched along the changed paths, and an unchanged registry costs O(1)
  (1,000 vaults x 16 slots: ~110 ms per call before, ~0.3 ms after one vault changes). `CROCODILE_VERIFY_STATE_ROOT=1` cross-checks it against the full computation.
  Contract: a registered `Vault` is never mutated in place (`VaultRegistry.put` with a copy).
- **P2P flood hardening**: absolute 20 s handshake deadline (slow-drip sockets), bounded ban and strike tables, IPv4-mapped IPv6 addresses treated as the same peer.

## 0.3.0 — fully post-quantum protocol (protocol v3, BREAKING)
**Clean break again: new genesis / `chain_id`; v2 nodes, addresses and wallets do not interoperate.** Details: `docs/pq-migration.md`.
- **Phase 2 done: no classical signature code is left in `crocodile/`.** Vault device keys, slot/note keys, hop signatures, vouchers, proofs of possession,
  the simulated attestation (root, device, key statements) and the hardware simulator are all ML-DSA-44. `ML-DSA-44KeyPair`, `P256KeyPair`, `verify_ed25519`,
  `verify_p256` and the small-order check were deleted; `verify_device_signature` accepts only `key_type == "mldsa44"`.
- **Address v3 (`wflx3`)**: the full 256-bit SHA-256 hash (was truncated to 160 bits). Vouchers carry a 32-byte receiver hash; address-type note outputs lose their padding.
- **Slot keys are stored on-chain as 32-byte commitments** (the 1312-byte public key is revealed with the first hop), shrinking state and proofs.
  `build_vault_open(slot_keys=...)` accepts public keys or commitments.
- Voucher is 2543 B (was 175 B). Offline payments carrying several hops no longer fit in a QR code; they need BLE/NFC or animated QR (open design item).
- Versions bumped: tx 3, offline tx/voucher/proof/attestation 2, P2P protocol 3; domain tags `*-V3` (chain) and `*-V2` (offline).
- Web wallet ported (`@noble/post-quantum` 0.7.1, unaudited), vectors regenerated. **Android wallet NOT ported** (see its README).
- New regression guard `test_no_classical_signature_code_remains`.

## 0.2.0 — post-quantum on-chain keys (protocol v2, BREAKING)
**Clean break: new genesis / `chain_id` required. v1 (0.1.x) nodes, keystores and wallets do not interoperate.** Details and limits: `docs/pq-migration.md`.
- Addresses, transaction inputs and the PoA block producer now use **ML-DSA-44 (FIPS 204)**: 1312 B keys, 2420 B signatures, derived from the
  same 32-byte seed, so HD wallets and `wflxk1-…` recovery keys keep working (they derive different addresses than in v1).
- Address v2: prefix `wflx2`, scheme identifier inside the hashed preimage. Domain tags bumped to V2; transaction `version` = 2.
- Size is the cost: a simple transfer is ~7.8 KB (was ~550 B). `max_tx_size` 400,000, `max_block_bytes` 3,000,000, API `MAX_BODY` 600,000.
  About 380 simple transfers per default block. A binary transaction format is still open.
- `ML-DSA-44KeyPair` / `verify_ed25519` (and P-256) are kept **only** for the offline module, which is **not post-quantum yet** (phase 2).
- Requires `cryptography>=50.0.2` (ML-DSA; tested with 50.0.2).
- **Web and Android wallets are NOT ported** and do not work with v2 nodes. `web-wallet/test/vectors.json` was regenerated as the spec for
  the port (ML-DSA signatures are randomized, so vectors store unsigned JSON plus signatures to verify). The Android vector test is skipped.
- Tests: 643 pass, 2 skipped; local testnet smoke test 5/5. Offline tests now use `ML-DSA-44KeyPair`; new tests cover ML-DSA signature
  tampering, truncation and degenerate keys. The ML-DSA-44 small-order tests now target `verify_ed25519` (offline module only).
- Test-suite helper: per-byte fees are disabled in the shared test chains (`tests/conftest.py`, `make_pow_chain`) because a fixed fee of 1000 no
  longer covers an 8 KB transaction; `tests/test_fees_blocks.py` and others enable it explicitly.

## 0.1.0 — testnet release
Same code as 0.1.0rc2 apart from version strings and documentation fixes: **no consensus, protocol, P2P or API change**, so
0.1.0rc2 and 0.1.0 nodes interoperate. rc1 nodes do **not** (see the rc2 note below). Still a **testnet** release: no external
audit, simulated offline hardware, Android Compose UI not compiled (see `docs/release-checklist.md`).
- Docs: test plan referred to `0.1.0rc1` / `0.1.0rc2`; README status table now states the full-suite count (632 passed).

## 0.1.0rc2 — wallets + red-team fixes
**Consensus-validity change (tightening):** ML-DSA-44 signatures from **small-order public keys are now rejected**. Before, `(A = neutral point,
R = A, S = 0)` verified for any message, so coins at an address derived from such a key could be spent by anyone with no secret, and a vault
could be opened with a device key nobody owns (found by `tests/test_crypto_attacks.py`). Honest keys are never affected. Upgrade every node
together: an rc1 node would accept a block with such a spend that an rc2 node rejects.
- Keystore: default scrypt N raised 2^15 → 2^17 (older keystores still decrypt), KDF cost capped at N ≤ 2^18 (~256 MiB) against crafted
  files, and the `public_key` field is now checked against the decrypted seed. Web wallet keystore: N=2^16, same cap.
- `tests/test_crypto_attacks.py` (74 attack/regression tests) and `docs/red-team-report.md`.
### Wallets (included in 0.1.0rc2)
- **Web wallet (PWA)** in `web-wallet/` (was a placeholder): create / restore, encrypted keystore, send / receive, QR (generate + scan),
  activity with confirmations, auto-lock, installable and offline-capable. Core byte-identical to the Python reference; tested
  against a real local testnet and in a real browser (`web-wallet/README.md`).
- **Android wallet v0.2**: camera QR scan, biometric / screen-lock gate, activity + coins, auto-refresh, `crocodile:` links, chain change
  detection, `429` retry, mempool-aware coin selection after restart, Gradle wrapper, launcher icon. Fixed: crash on devices without
  StrongBox, API 26-27 incompatibility, unreadable-keystore crash, mixed-language UI. Compose UI still **not compiled** (see its README).
- `scripts/gen_wallet_vectors.py` + `tests/test_wallet_vectors.py`: cross-language vectors; the suite fails if a client drifts from the node.
- No protocol, consensus or API change.

## 0.1.0rc1 — testnet release candidate
First version for real testnet testing. **It is not a version for real money** (no external audit, simulated
attestation hardware).

### Protocol / consensus
- **A3 `note_claim`:** on-chain settlement of chained offline notes in slots with their own key; conflict (double
  spend) compensated by the collateral under R1–R9; `MAX_SETTLED_PER_SLOT = 64`; slot state (`spends`/`settled`)
  committed in the state root via `claimed_by` (`state_root` format unchanged). See `docs/protocol.md`.
- Known limit: the R2 cap uses the slot's value, not that of each contested note.
- No monetary parameter changed.

### Wallets and tools
- **A4 reconciliation:** `GET /api/vault/<id>`, `GET /api/vaults/<address>`, owner journal, `reconcile(...)`; CLI
  `vaults`, `reconcile`, `vault-refund`. No early close of a slot (unsafe; see `docs/protocol.md`).
- **Android wallet v0.1** (`android-wallet/`): online (HD, send/receive). Core tested on the JVM against Python; UI not compiled.
- `build_note_claim`, `Vault.from_dict`, `HDWallet` unchanged.

### Operation / hardening
- Rate limiting in P2P (messages/s, bytes/s, per type, size per type, per-IP limit, reconnect backoff) and in the API
  (per-IP rate before reading the body, own limit for `POST /api/tx`, connection caps, anti-slowloris, strict validation).
- Logging with levels, rotation and secret redaction (`crocodile/logs.py`); mining and network loops resilient to errors;
  clear startup errors; flags `--log-level`, `--log-file`, `--max-inbound-per-ip`, `--api-rate`,
  `--api-tx-rate`, `--api-trust-proxy`; `version` in `/api/status`.
- `scripts/run_local_testnet.py` (3 nodes + 1 miner), `scripts/smoke_test.py` (node, mining, tx, sync,
  late node, vault + `note_claim` + reconciliation).
- Docs: `running-a-node.md`, `testnet.md`, `test-plan.md`, `security-assumptions.md`.
- The whole project (code comments, messages, logs, docs and app) is now in English.

### Tests
- `pytest` suite: see `docs/test-plan.md` (exact count and how to run). Smoke test on real processes: `CROCODILE_SMOKE=1`.

## Before
Stages 1–3 and A1–A2 (blockchain, P2P, API, CLI, HD wallet, vaults, vouchers, offline notes, vault proofs,
state_root, R1–R9): see `README.md` and `docs/protocol.md`.
