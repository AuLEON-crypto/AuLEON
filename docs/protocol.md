# AuLEØN protocol v3 — specification (release 0.3.x)

This is the protocol as implemented by `auleon/` (tx version 3, offline version 2, P2P protocol 3). Everything that signs uses **ML-DSA-44
(FIPS 204)**: there is no other signature scheme and no earlier address or transaction format anywhere in the protocol. What is real
and what is still simulated is listed in `architecture.md` ("Real vs simulated").

## Units and addresses
- 1 AULN = 10^8 units. Every value is an integer; floats are forbidden in the protocol.
- Address = `auln3` + lowercase unpadded base32 of `hash(32) ‖ checksum(4)`, where `hash = SHA-256("AULN-PK-V3" ‖ scheme_id ‖ pubkey)` (the FULL 256-bit
  hash; `scheme_id` 1 = ML-DSA-44, pubkey 1312 B) and `checksum = SHA-256("AULN-ADDR-V3" ‖ hash)[:4]`. Only the canonical form is valid.
- Sizes: public key 1312 B, signature 2420 B, seed 32 B (HD wallets and `aulnk1-…` recovery keys derive the key pair from a 32-byte seed).

## Serialization
**Canonical JSON** (sorted keys, no spaces, ASCII, no NaN) is the one format that defines txids, signatures and validity. Strict parsing: extra
fields, wrong types and absurd sizes are rejected before any expensive verification.

**Compact binary encoding** (`blockchain/txcodec.py`, transport and storage only): a lossless, *canonical* re-encoding of the same JSON object model.
Keys, signatures and hashes are raw bytes, a repeated input key is stored once, addresses are their 32-byte hash. A decoded transaction is
validated by the same JSON rules and must re-encode byte for byte, so each transaction has exactly one binary form. A simple 1-input / 2-output
transfer is 3,870 B (7,895 B as JSON). Used by: `POST /api/tx` with `Content-Type: application/octet-stream`, `GET /api/tx/<txid>/bin`, the P2P
`txb` message (capability `txbin1`) and block storage on disk. Layout: see the module docstring.

## Transaction
`{version: 3, chain_id, coinbase_height, kind, payload, inputs[{txid,index,pubkey,signature}], outputs[{value,address}]}`
- `txid = SHA-256("AULN-TXID-V3" ‖ JSON(body without signatures))`.
- Signed message: `"AULN-TX-SIGN-V3" ‖ txid` (commits to chain_id, inputs and outputs ⇒ no replay across networks).
- Fee = Σ inputs − Σ outputs (implicit), ≥ `min_fee`.

### Validation rules (plain transaction)
1. `version == 3`, `chain_id` equal to the network's, ≥1 input and ≥1 output, size/count limits.
2. Outputs: integer, `0 < value ≤ max_supply`, valid address, sum ≤ `max_supply`.
3. Each input exists in the UTXO set, with no duplicate inside the transaction (internal double spend).
4. `pubkey` hashes to the address that owns the spent output; valid ML-DSA-44 signature (2420 B).
5. Σ inputs ≥ Σ outputs (conservation) and fee ≥ `max(min_fee, min_fee_per_byte × tx_size)` (size = canonical JSON, with signatures).

## Block
Header `{height, prev_hash, timestamp, merkle_root, producer, nonce, meta, state_root}`;
`hash = SHA-256("AULN-BLOCK-HEADER-V3" ‖ JSON(header))`. The producer's signature (PoA only) is not part of the hash.
- Genesis: height 0, `meta = hash of the network parameters`; one coinbase with the allocations.
- Rules: total size of the transactions ≤ `max_block_bytes`; height = previous+1; correct `prev_hash`; `timestamp` > previous and ≤ now+2h;
  correct Merkle root; unique txids; valid consensus; exactly one coinbase, at position 0;
  transactions applied in order (one may spend an output created earlier in the same block).
- Coinbase: `coinbase_height == height`, no inputs, value ≤ `min(reward(height), max_supply − current_supply) + fees`.
- An invalid block does not change the state (atomic application with undo).

## Monetary policy
`reward(h) = block_reward >> (h // halving_interval)`, limited by the remaining supply.
Configurable genesis (devnet default: 5,000,000 AULN). No other way to create coins exists.

## Consensus
Two engines, chosen by the genesis (`consensus`): **PoW** (public networks, below) and round-robin **PoA** (local devnet and tests only).
PoA: the producer of block `h` is `authorities[(h−1) mod n]`, ML-DSA-44 signature over `"AULN-BLOCK-SIG-V3" ‖ hash`.
Limitation: if the authority whose turn it is is offline, the chain halts.


## Offline vaults (Stage 3b-1)
Transaction types (`kind` + `payload`, strict parsing): `transfer`, `vault_open`, `voucher_claim`, `vault_refund`, `note_claim`.
There is no early close of a vault. Full specification and threat model: `offline-payments.md`.

- **Supply**: `Σ UTXO + Σ value locked in vaults ≤ max_supply`; burned collateral leaves the count.
- **`vault_open`**: inputs fund `Σ(cap + collateral)`; payload `{device_key, key_type, slots, collateral_pct,
  ttl_blocks, refund_address, pop}`; `pop` = signature of the device key over the tx body (without the `pop`).
  Fee ≥ `max(min_fee, min_fee_per_byte × size)`.
- **`voucher_claim`**: payload `{voucher}` (2543 B, hex); no inputs; single output `(value − min_fee) → receiver`, fixed fee
  `min_fee`; anyone can relay. A free slot pays from the cap; a slot occupied by another voucher pays from the collateral
  (`min(value, collateral)`), marks the vault as fraudulent; the same voucher is never settled twice.
  Deadline: inclusion block ≤ `expires_height + claim_window_blocks`.
- **`vault_refund`**: only in a block `> expires_height + claim_window_blocks`; returns the unpaid cap (+ collateral if there was no
  fraud; if there was, the remaining collateral is burned), minus `min_fee`.
- **Coinbase**: `payload = {"prev_hash": previous block hash}` (coinbase txids never coincide across networks).
- **Voucher** (offline version 2): fixed binary layout; identity = SHA-256 of the body (without signature); 2543 B (123 B body + 2420 B ML-DSA-44
  signature); the receiver is a 32-byte address hash. Domains `AULN-VOUCHER-V2`, `AULN-VOUCHER-ID-V2`, `AULN-VAULT-POP-V2`.


## `note_claim` — settlement of offline notes (A3)
Settles **one address leaf** of an offline note chain in a slot with its own key (`slot.key`). Slots with their own
key do **not** accept `voucher_claim`; slots without a key do **not** accept `note_claim`.

- **Payload** (strict parsing): `{vault_id, slot, leaf, hops:[{tx, key_type, pubkey, sig}]}`; `tx` = binary `OfflineTx`
  in hex. No inputs; single output `(leaf value or compensation − min_fee) → leaf address`; fixed fee `min_fee`;
  anyone can submit (the output is determined by the leaf). The vault proof does **not** go on the chain: the state is already there.
- **Chain** (`offline.note.verify_hop_chain`, pure function): 1..`MAX_HOPS` hops; correct network and vault; the 1st hop spends
  `root_note_id(vault_id, slot)` with value `cap` and is signed by the slot key; each following hop spends a
  **NOTE** output of the previous one and is signed by the key whose commitment is that output's owner; exact conservation; valid signatures
  (ML-DSA-44). Hardware attestation is **not** a consensus rule (it is the offline receiver's policy).
- **Leaf**: must be KIND_ADDRESS and ≥ `max(min_voucher_value, min_fee+1)` (smaller leaves stay unsettled and go back
  to the owner in `vault_refund`). Deadline equal to the voucher's: inclusion ≤ `expires_height + claim_window_blocks`.
- **Slot state** (per slot): `spends` (note → offline txid that spent it on the chain) and `settled` (settled leaves),
  committed in the state root via `claimed_by = H("AULN-NOTESTATE-V1" ‖ spends ‖ settled)` (`state_root` format
  unchanged). At most `MAX_SETTLED_PER_SLOT = 64` leaves per slot.
- **No conflict** (every hop is new or equal to what is already recorded): pays the leaf value from the deposit (`paid += value`) and
  records the new hops. Distinct leaves of the same consistent tree settle normally (conservation guarantees
  `Σ ≤ cap`). **Conflict** (some hop spends a note already spent by *another* offline tx): the losing branch is compensated by the
  collateral through `plan_compensation` (R1–R5, R8, R9), marks the vault as fraudulent and is **not** recorded (its
  descendants keep conflicting). Payment order = order on the chain (R5). The same leaf is never paid twice (R3).
- **Known limit**: R2 uses the slot's value (`cap`) as the ceiling on the sum of the slot's compensations, not the value of each
  contested note separately. It is a valid limit (and still subject to R1, the collateral), but looser than ideal for
  conflicts on intermediate notes of smaller value; refining it requires a per-note counter (state change; new tests).

## Vault owner reconciliation (A4)
**Design decision: no new consensus transaction.** An "early close" of the slot would be unsafe: the owner
could close the slot after already issuing the offline note, undoing payments the receiver accepted. So the
only exit remains `vault_refund` after `expires_height + claim_window_blocks` (and consensus is the same as in A3).
A4 delivers the tools for the owner to **know** what happened before refunding:

- **Read API** (no privilege): `GET /api/vault/<id>` (slots, collateral, `claim_deadline`, height),
  `GET /api/vault/<id>/proof/<slot>?confirmations=<k>` (offline vault proof built by `offline/proofs.py`, default
  `k = POW_MIN_CONFIRMATIONS = 6`, valid range 1..63; PoA ignores `k` and uses the signed tip), and
  `GET /api/vaults/<refund-address>` or `GET /api/vaults?refund_address=<address>` (up to 100 vaults of the address).
  Wallets should query vaults by the vault's stored `refund_address`, not by the current receive address.
- **Owner journal** (`wallet/reconcile.py::Journal`, JSON `v:1`, 0600 file): each root note signed by the owner
  (`vault_id`, `slot`, `root_txid`). `record_hop` refuses hops that do not spend the vault's root.
- **`reconcile(vault, journal, params, height)`** compares journal × chain and uses `plan_refund` (the same arithmetic as consensus)
  to project the refund. State per slot: `UNUSED`, `OUTSTANDING` (issued, window open), `PARTIAL`, `SETTLED`,
  `LAPSED` (window closed with something unsettled: the receiver lost the right and the value goes back to the owner). Flags:
  `DIVERGENT` (the chain shows a spend of the root that the journal does not record: key possibly exposed/cloned or journal
  incomplete), `CONFLICT` (collateral already compensated: double spend), `DOUBLE_ISSUED` (the journal has two roots in the same slot).
  The window follows consensus: claims are accepted while the inclusion height ≤ `claim_deadline`; the refund is valid when
  the inclusion height > `claim_deadline` (tested at every boundary height).
- **CLI**: `vaults`, `reconcile <vault_id> [--journal file]`, `vault-refund <vault_id>` (asks for no password: the refund goes
  to the address recorded in the vault; anyone can submit it).
- **Limits**: the journal is only trustworthy if the owner records it at every issuance (the offline device is what knows); it proves
  nothing to the chain and serves the owner themselves. A malicious owner is not stopped by A4: it is stopped by collateral and R1–R9.

## State root, checkpoints and proofs (A1)
- Every block has a `state_root` in the header (it enters the hash): Merkle root of the vault registry AFTER the block. Every node
  recomputes it and rejects the block if it does not match. Structure and defenses in `blockchain/state_root.py`.
- **Checkpoint** (what the proof is anchored to) depends on the consensus: **PoA** = one block header signed by the authority of that height;
  **PoW** = a *header chain*: the state header `h0` followed by `k` descendants, each satisfying `hash ≤ max_target` and linked by `prev_hash`
  (details below). **Vault proof** = checkpoint + static vault parameters (incl. the 1312-byte device key) + state + slot record + two Merkle
  paths. Verifiable offline in ~0.2 ms; as JSON ~5.4 KB on PoW (k = 6) and ~11.7 KB on PoA (whose checkpoint carries the authority's 1312-byte key and 2420-byte signature as hex; PoW headers have empty producer/signature fields).
- New parameter: `max_compensations_per_slot` (R9). Collateral compensation rules (R1-R9): `offline-chained-payments.md` §3.
- The node serves proofs at `GET /api/vault/<id>/proof/<slot>?confirmations=<k>` (`400` for a shallow vault / invalid
  slot format / invalid `k`, `404` for an unknown vault or slot). Wallets verify the returned proof locally against the
  checkpoint/state root before caching it; block replay is only a fallback for chains up to 5,000 blocks.
- Limitation: recomputing the root is O(vaults × slots) per block; it needs an incremental cache before a public network.


## Transferable notes (A2)
- `vault_open` accepts `slot_keys` (a list with one 32-byte key COMMITMENT per slot, `SHA-256("AULN-NOTE-OWNER-V2" ‖ key_code ‖ pubkey)`; the key itself is revealed only when the root note is spent; no repeats). The only `key_type` is `mldsa44`.
  The key goes in the record, in the `state_root` and in the proof. A slot with its own key does **not** accept `voucher_claim` (only `note_claim`, A3).
- Binary format of the offline transaction and verifier rules: `offline-chained-payments.md` §7. Settlement is done by `note_claim` (A3, above).


## PoW consensus, forks and reorganizations (Phase 5)
- `consensus = "pow"`: a block is valid if `int(header_hash) ≤ target`; `producer` and `signature` empty; the reward goes to the coinbase address.
- **Target derived from history** (not in the header): every `pow_retarget_interval` blocks,
  `target' = target × clamp(actual_time, expected/4, expected×4) / expected`, with `expected = (interval−1) × target_block_time`, limited to `pow_limit`.
- **Most accumulated work wins** (`work(block) = 2²⁵⁶ ÷ (target+1)`). Tie: the first seen stays.
- Side blocks pass only the stateless rules; when they overtake the active chain, the ledger undoes back to the common ancestor and applies the new branch
  validating everything. Invalid branch ⇒ restoration of the previous chain and marking the branch (and descendants) invalid. Reorg persistence is atomic (SQLite).
- `coinbase_maturity`: rewards (height > 0) can only be spent after that number of blocks. The genesis is exempt.
- **Timestamps (AULN-003):** a block's timestamp must be strictly greater than its parent's timestamp **and** strictly greater than the median of the previous up to 11 blocks (median-time-past), in addition to the `max_future_drift` bound.
- **Reward (AULN-004):** the producer computes the reward from the same pre-transaction supply as validation (`min(reward_at(height), max_supply − supply_before) + fees`), so blocks at the supply cap are consistent. The coinbase is subject to `max_tx_outputs` and `max_tx_size` (AULN-011).
- New parameters (they enter the genesis hash): `consensus`, `pow_limit`, `pow_retarget_interval`, `coinbase_maturity`.

### PoW checkpoints for offline proofs
Offline receivers have no chain, and a PoW header does not carry its target (it is derived from history). So a PoW checkpoint is `{"headers": [h0 … hk]}`
and the **receiver** decides how much work it demands:
- `h0` carries the `state_root` the proof is built against, i.e. the vault registry `k` blocks below the payer's tip (`Chain.vaults_at(height)` rebuilds
  it from the undo records). `h1…hk` are descendants: heights +1, `prev_hash` links, strictly increasing timestamps, newest not from the future.
- Every header must satisfy `int(hash) ≤ max_target`, where `max_target = min(pow_limit, CheckpointStore.pow_max_target)`; the store learns the target
  from a trusted node's `next_target` whenever the receiver is online. Receivers also require `k ≥ ReceiverPolicy.pow_confirmations` (default 6).
- **Trust anchor (AULN-001):** an explicit `max_target` (or a trusted `anchor = (height, hash)`, e.g. the node's tip seen online) is REQUIRED.
  A checkpoint without either is rejected (`untrusted PoW checkpoint`), and a target equal to the network `pow_limit` is rejected unless an anchor is
  given. When an anchor is present the header chain must contain that block or start right after it (`prev_hash == anchor hash`). The Python, web and
  Android clients call `CheckpointStore.observe_anchor` / `observe_target` from the node status (`tip`, `height`, `next_target`) whenever they are online.
- Forging a checkpoint therefore costs about `k+1` blocks of work at `max_target` and must connect to the receiver's anchor. See
  `security-assumptions.md` for the economic bound and the limits (stale target, reorgs deeper than `k`, state shown is `k` blocks old).
- Replay protection is by *state height* (`min_checkpoint_height`); two different headers at the same height are an ordinary stale block on PoW
  (`CheckpointStore.observe(..., strict=False)`), not fraud as on PoA.

## P2P network
TCP, messages `uint32 BE size + JSON {"t","d"}` (max. 4 MiB; smaller before the handshake and per type). `version` (proto 3, chain_id, genesis hash, nonce,
height, work, port, agent, caps) → `verack`; `inv/getdata/block/tx`; locator-based sync: `getblocks{locator}` → `blocks{blocks,more}` (≤ 500 blocks / 2 MiB);
`getaddr/addr`; `getmempool`; `ping/pong`. Optional capability **`txbin1`**: `txb` carries a transaction in the compact binary form (base64); a peer receives
`txb` only if it advertised the capability, otherwise `tx`.
Defenses: incompatible genesis/chain_id ⇒ ban; self-connection and duplicates detected; misbehavior score with decay and a ban at 100; `inv` bursts are
dropped without punishment; invalid message/block ⇒ penalty; orphans (≤ 100) stay in memory until the parent arrives; per-IP, per-network-group and
pre-handshake connection limits, a rate limit on new inbound connections, strikes for peers that never finish the handshake, outbound connections spread over
distinct /16 (IPv4) or /32 (IPv6) groups, a bounded address table (per group and per source group), anchor peers kept across restarts. Discovery uses
configured seeds (`--seed`, `--seeds-file`; a host name may resolve to several addresses), `peers.json` and `getaddr/addr`. Details and the threat model:
`security-assumptions.md` and `testnet.md`.
Mempool: only transactions valid against the current state, no replacement (first wins), eviction by lowest fee/byte, revalidation at every block.

## HTTP API (read-only + submission)
`GET /api/{status,params,peers,mempool,block/<height|hash>,tx/<txid>,tx/<txid>/bin,address/<address>,vault/<id>,vault/<id>/proof/<slot>,vaults/<refund-address>}`
(query parameters: `?confirmations=<k>` on the proof route; `?refund_address=<address>` on `/api/vaults`),
`POST /api/tx` (JSON, or the binary form with `Content-Type: application/octet-stream`). Listens on 127.0.0.1 by default; optional built-in TLS
(`--api-tls-cert/--api-tls-key`) or a reverse proxy (`testnet.md`). `/api/status` includes a `network` object (inbound/outbound/pending peers, known addresses,
bans).
