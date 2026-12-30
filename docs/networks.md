# Official networks and automatic genesis management

> **Test software.** Mainnet is a **draft and not published/activated**: the bundled Mainnet genesis is
> the existing draft bundle, kept so it can be verified and prepared, **not** a production mainnet genesis.
> Do not treat its coins as having value. Testnet coins have no value. See `docs/release-checklist.md`.

## What changed

AuLEØN now ships the official **Mainnet** and **Testnet** genesis bundles inside the Python package
(`auleon/networks/data/<network>/`). A normal user does not download, copy or configure `genesis.json`:

```bash
# Testnet (default when no network is selected)
python -m auleon.node.main --network testnet --datadir ~/.auleon

# Mainnet
python -m auleon.node.main --network mainnet --datadir ~/.auleon

# Auto: reuse the network already pinned in the datadir, else $AULEON_NETWORK, else Testnet
python -m auleon.node.main --datadir ~/.auleon
```

Custom/private networks and local development keep the explicit genesis flow unchanged:

```bash
python -m auleon.tools.netgen --name private --out genesis-private.json
python -m auleon.node.main --network custom --genesis genesis-private.json --datadir ./private-data
# or simply:
python -m auleon.node.main --genesis genesis-private.json --datadir ./private-data
```

## Bundle contents

Each official network directory contains:

| File | Purpose |
|---|---|
| `genesis.json` | Full genesis configuration (consensus parameters, timestamp, allocations). |
| `manifest.json` | Network name, `chain_id`, genesis block hash, `genesis_file_sha256`, seeds, software version. |
| `seeds.txt` | Bootstrap seeds (`host:port` per line; empty until operators publish real seeds). |
| `SHA256SUMS` | SHA-256 of `genesis.json`, `manifest.json` and `seeds.txt`. |
| `signature.json` | ML-DSA-44 signature of the exact `manifest.json` bytes made with the release key. |

The trust root is compiled into `auleon/networks/registry.py`: the pinned `chain_id`, genesis block
hash, genesis file SHA-256 and the ML-DSA-44 public key (`auleon-release-1`). The private signing key
is never shipped.

## Cryptographic verification

Every node start with an official network, and every CLI verification, runs the same checks:

1. `SHA256SUMS` must cover exactly `genesis.json`, `manifest.json` and `seeds.txt` and match their bytes.
2. `manifest.json` must name the requested network and carry the pinned `chain_id`, genesis block hash
   and `genesis_file_sha256`.
3. The genesis block is **recomputed from `genesis.json`** (never trusting the manifest or checksums alone);
   its hash must equal the pinned hash and the manifest hash. Official networks must be fair-launch PoW
   (no allocations, no authorities, `premine=0`).
4. The ML-DSA-44 signature over `manifest.json` is verified with the pinned release public key.
5. The manifest seeds must match `seeds.txt`.

Any mismatch refuses to start the node (`exit code 2`) instead of running on an unverified or forged genesis.

Verify from the command line:

```bash
python -m auleon.networks list
python -m auleon.networks verify                 # verifies both official bundles
python -m auleon.networks verify mainnet
python -m auleon.networks show testnet
python -m auleon.networks genesis mainnet --out /tmp/genesis.json   # refuses to overwrite by default
```

## Mainnet draft status (important)

The Mainnet bundle is marked `draft` in `auleon/networks/registry.py` (`status="draft"`), exactly like
`release/mainnet-genesis-draft/`:

- `python -m auleon.networks list` and `verify` print `draft: not published/activated`;
- starting a node with `--network mainnet` logs a prominent warning and `/api/status` reports
  `"network_status": "draft"`, `"network_draft": true`;
- the Mainnet genesis, `chain_id` and hash are pinned so the draft cannot be silently swapped, but the
  bundle is **not** a claim that a production network was launched. Publishing/activating Mainnet is a
  separate operator decision (seeds, external audit, release checklist) and must announce the final
  genesis on independent channels.

## Public bootstrap seeds

The bundled `seeds.txt` files are intentionally **empty**: no seed addresses were invented. LAN discovery
(UDP 8334) works without any seed. Internet bootstrap between machines needs real public seeds published
by independent operators. Until then, a node started on an official network without seeds logs a warning
(`no public bootstrap seeds are bundled/configured ...`) and `/api/status` shows
`network.seeds_bundled: 0`. Operators can supply seeds without changing code through `--seed`,
`--seeds-file`, a `seeds.txt` in the datadir (or `$AULEON_SEEDS_FILE`), and DNS seed host names are
supported; a future release can also publish seeds inside the signed bundle.

## Timestamp consensus rule (`timestamp_equal_parent_v1`)

Fast mining with a frozen/same-second clock used to force `timestamp = max(now, parent + 1)`, i.e. +1 s per
block, pushing the chain clock ahead of real time until peers rejected blocks with
`timestamp too far in the future`. The fix is a formal, height-activated consensus rule in
`auleon/blockchain/consensus_rules.py`:

- **Legacy rule (before activation):** `block.timestamp > parent.timestamp` **and** `> MTP(last 11)`.
- **Activated MTP-only rule:** `block.timestamp > MTP(last 11)` only (Bitcoin-style). Equal timestamps,
  and a timestamp below the parent while still above MTP, are valid; `block.timestamp <= now +
  max_future_drift` is still enforced. Miners build templates with `max(now, MTP + 1)`, so rapid blocks
  share timestamps and the chain clock stays near real time (and a legacy-drifted chain can step back
  toward real time once MTP is inside the drift window).
- **Activation table:** `auleon-mainnet-8b475eda → None` (legacy rule stays in force; **never activated
  automatically** — a future coordinated release must set the height and announce it), `auleon-testnet-b951ad1a
  → 0`, any other/custom/private/devnet/local chain → 0. A custom genesis may set an explicit
  `params.timestamp_rule_height` (omitted from `params.to_dict()` when `None`, so existing genesis bytes,
  commitments and hashes are unchanged). Activation depends only on chain identity/params and block height
  (deterministic on every node); reorgs and reloads evaluate the rule at each block's height.
- **Compatibility:** the change is a relaxation (new nodes accept all legacy-valid blocks); old nodes
  would reject equal-timestamp blocks, hence the per-network activation gate. Mainnet is a draft with no
  published chain and is not activated automatically; Testnet/custom networks are new and activate at
  height 0. Offline PoW checkpoint verification applies the same activation: strict timestamp increase
  under the legacy rule, equal timestamps allowed once activated.
- **Tests:** `tests/test_timestamps.py` (60 blocks in the same second, no artificial advance, MTP, future
  bound, explicit activation height, persistence/reload, reorg, two-node fast-mining sync, template rule)
  and updated `tests/test_audit_adversarial_auln003.py`.

## Selection rules

| Invocation | Result |
|---|---|
| `--network mainnet` / `--network testnet` | Verified official bundle, written/pinned in the datadir on first start. |
| no `--network`, no `--genesis` | Reuses the datadir's pinned network; with an empty datadir uses `$AULEON_NETWORK`; otherwise Testnet. |
| `--genesis PATH` | Custom genesis (or an official file that matches the pinned identity); pinned in the datadir. |
| `--network custom --genesis PATH` | Same custom flow, explicit. |

The datadir is pinned on first start:

- `<datadir>/genesis.json` — exact genesis bytes used by the node;
- `<datadir>/network.json` — `format: auleon-network-pin-v1`, network name, `chain_id`, genesis block hash,
  genesis file SHA-256, source, software version and pin time.

The pin is checked on every later start against `genesis.json` and `chain.db` (height 0 hash). An
inconsistent datadir is refused, never repaired by overwriting.

## Update protection

A software update can never silently replace the genesis of an existing network:

- If the datadir is pinned to network X with genesis `H_old`, and the new release bundles a different
  genesis `H_new` for X, the node **refuses to start** (`GenesisUpdateRequired`) and leaves the datadir
  untouched. The operator can either keep the existing chain explicitly with
  `--use-stored-genesis`, or start the new network in a new `--datadir`.
- Switching a datadir to another network (`--network testnet` on a mainnet datadir, or a different
  `--genesis`) is refused (`GenesisMismatchError`) without touching `genesis.json` or `chain.db`.
- Legacy datadirs that have `chain.db` but no `genesis.json`/`network.json` are inspected through the
  stored genesis hash: a matching official genesis is pinned and the node continues; a mismatch is
  refused (never replaced) and the original genesis file must be supplied with `--genesis`.

## P2P handshake and discovery

The `version` message now announces the network identifier in addition to `chain_id` and the genesis
block hash:

```json
{"proto": 3, "chain_id": "...", "genesis": "<genesis block hash>", "network": "mainnet", ...}
```

A peer is accepted only when protocol version, `chain_id` and genesis hash match. If the `network`
field is present it must match too; a peer that omits it (older build) is still accepted when
`chain_id` and genesis hash match. Incompatible peers are rejected, counted in
`network.incompatible_refused` and logged. UDP LAN discovery beacons also carry `network` and a
beacon with a different network identifier is ignored. The API `/api/status` exposes `network_name`,
`genesis_hash`, `genesis_source` and `genesis_pinned`.

## Tests

`tests/test_networks.py` covers bundle verification, tamper detection (checksums, pinned hash, ML-DSA-44
signature), auto/explicit selection, datadir pinning, update refusal, legacy `chain.db` preservation,
custom genesis preservation, P2P network-identifier rejection/backward compatibility, discovery
identity and a real node start without any genesis file.
