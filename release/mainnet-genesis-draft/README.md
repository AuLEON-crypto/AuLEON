# AuLEØN mainnet genesis bundle — DRAFT (NOT PUBLISHED)

> **STATUS: DRAFT — NOT PUBLISHED, NOT ACTIVATED.**
> This bundle was prepared for release 1.0.0. It has **not** been announced or used to start a network. Do not distribute it as
> the mainnet genesis or point nodes at it until the project owner explicitly authorizes publication. The genesis timestamp is
> the draft creation time; if the launch is postponed, the bundle may be regenerated before publication with the same consensus
> parameters (a new timestamp produces a new `chain_id` and genesis hash).

## Contents

| File | Purpose |
|---|---|
| `genesis.json` | Full fair-launch PoW genesis: all network parameters, timestamp, zero allocations. |
| `testnet.json` | Manifest (bundle convention filename): `name`, `chain_id`, genesis block hash, consensus, block time, premine/authorities = 0, seeds, software version. |
| `seeds.txt` | Seed list. **Empty by design**: no seed addresses were invented; operators must provide real seed `host:port` entries before publication. |
| `GENESIS_HASH.txt` | Genesis block hash (also in the manifest). |
| `SHA256SUMS` | SHA-256 checksums of `genesis.json`, `testnet.json` and `seeds.txt` (verified by `publish_genesis verify`). |

## Network parameters (from `genesis.json`)

| Parameter | Value |
|---|---|
| Network name | `mainnet` (draft) |
| `chain_id` | `auleon-mainnet-8b475eda` |
| Symbol / decimals | AULN / 8 |
| Consensus | `pow` (open Proof-of-Work, no authorities) |
| Premine / allocations / authorities | 0 / none / 0 |
| Maximum supply | 100,000,000 AULN (`10^16` units) |
| Initial block reward | 4,756,468,797 units (47.56468797 AULN) |
| Halving interval | 1,051,200 blocks (~2 years at 60 s) |
| Target block time | 60 s |
| Initial difficulty | ~2^20 hashes (`pow_limit` = `00000fff…ffff`) |
| Retarget interval | 1,440 blocks (~1 day) |
| Coinbase maturity | 100 blocks |
| Vault TTL | 1,440–43,200 blocks; claim window 10,080 blocks |
| Vault value cap (`vault_max_value`) | 100,000,000 AULN (= max supply; no smaller per-vault cap) |
| Max tx size / block bytes / block txs | 400,000 B / 3,000,000 B / 2,000 |
| Minimum fee / per byte | 1,000 units / 1 unit per byte |
| Genesis block hash | `ef01bb8cb9bca7cecdfb8bb8a7aa623665ec4b802a1838c69aed2616fb4a58fc` |
| Software version | 1.0.0 |

These are the existing `netgen`/`publish_genesis` defaults with `vault_max_value` set to the maximum supply; no other
consensus parameter was changed for this draft.

## Verification

From the repository root:

```bash
python -m auleon.tools.publish_genesis verify release/mainnet-genesis-draft \
  --expect-genesis-hash ef01bb8cb9bca7cecdfb8bb8a7aa623665ec4b802a1838c69aed2616fb4a58fc
# expected: OK: auleon-mainnet-8b475eda genesis ef01bb8cb9bca7cecdfb8bb8a7aa623665ec4b802a1838c69aed2616fb4a58fc
sha256sum -c SHA256SUMS   # run inside the bundle directory
```

`verify` recomputes the genesis block hash from `genesis.json`, checks the manifest, checks `SHA256SUMS`, and rejects any
allocation or authority. Before publication the genesis hash must also be announced on a second independent channel.

## Starting a node (only after publication and authorization)

```bash
# after adding operator-provided seed host:port entries to seeds.txt and publishing the bundle:
python -m auleon.node.main --genesis release/mainnet-genesis-draft/genesis.json \
  --seeds-file release/mainnet-genesis-draft/seeds.txt --datadir ~/.auleon --listen 0.0.0.0:8333
curl -s http://127.0.0.1:8080/api/status   # verify chain_id, peers, height
```

## Before this draft becomes a mainnet release

- Replace the empty seed list with at least two seeds operated independently (no invented addresses here).
- Regenerate the bundle if the timestamp is no longer acceptable; publish the final `SHA256SUMS` (optionally GPG-signed) and
  announce the genesis block hash on at least two channels.
- Clear the mainnet blockers in `docs/release-checklist.md` (external audit, real hardware attestation, name/ticker clearance,
  PoW checkpoint calibration, field testing) before treating coins as having real value.
