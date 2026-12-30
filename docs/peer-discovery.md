# Distributed peer discovery (PEX) — autonomous networking

AuLEØN nodes find each other without a permanently-online central seed server. There is no single
authority: seeds, persisted peers, LAN beacons and peer exchange are independent bootstrap paths.

## What exists and how it works

| Mechanism | Where | Notes |
|---|---|---|
| **PEX (`getaddr` / `addr`)** | `auleon/network/p2p.py` | Peers exchange known addresses. On connect a node sends `getaddr` and a sample `addr`; a new participant's address is gossiped to other ready peers, and each newly admitted address learned via `addr` is forwarded progressively to other ready peers (`PEX_FORWARD_MAX=32` per event). Responses are capped (`MAX_ADDR=100`, ≤2 per network group), served at most once per `GETADDR_COOLDOWN=300 s`, and never echo an address back to the peer that announced it or already received it (`Peer.relayed`, `Peer.addr_received`, bounded to `MAX_RELAYED_PER_PEER=4096`). Periodic refresh asks a ready peer for `getaddr` and shares a small sample with another ready peer, so knowledge spreads even when no bootstrap is involved. |
| **Address table admission** | `auleon/network/addrbook.py` | Group-diverse bounded table (`MAX_KNOWN=2000`, `MAX_PER_GROUP=16`, `MAX_PER_SOURCE_GROUP=64`); it rejects new entries when full, and protected seeds never count against the cap. Public peers cannot make a node dial private/loopback addresses. Host names are never learned from peers (only from explicit seed config). Self/external announced addresses are never learned or dialled. |
| **PEX flood protection** | `p2p.py` | One connection can add at most `MAX_ADDR_LEARNED_PER_PEER=64` new addresses; excess triggers a misbehavior score (20) and the addresses are dropped. Invalid entries score 5 each. Per-type message rate limits apply. |
| **Persistent peers** | `peers.json` in the datadir | Format `auleon-peers-v2` stores `addr`, `last_success`, `last_attempt`, `fails` for up to `MAX_SAVED_PEERS=1000` addresses (best-connected first), written atomically with `fsync`. Legacy list-of-strings files still load; corrupt files are ignored. Saved on handshake, address updates, periodic loop and shutdown (`SIGINT`/`SIGTERM`). |
| **Reconnection manager** | `p2p.py` | Exponential backoff 5 s → 10 s → 20 s … capped at `RECONNECT_MAX=300 s` per address; one in-flight dial per address (`_connecting`); anchors (last good outbound peers) are dialled first after restart; a dead address is forgotten after `MAX_FAILS=12` (seeds are never forgotten). Simultaneous dials are resolved deterministically (the connection initiated by the smaller `node_id` is kept), so a redial cannot close both connections; already-connected inbound nodes are not dialled again by their advertised listen address. |
| **Seeking peers when lonely** | `p2p.py` | `target_outbound = max(1, max_outbound/2)`; below it the node asks ready peers for addresses (`LOW_PEER_GETADDR_COOLDOWN=60 s`) and re-resolves DNS seeds sooner (`SEED_RESOLVE_LOW=60 s`). |
| **LAN discovery** | `auleon/network/discovery.py` | UDP broadcast/multicast beacons (default port 8334) carry `chain_id`, genesis hash and network identifier. Nodes on the same LAN find each other with no configuration; other networks are ignored. |
| **Community seeds** | `--seed`, `--seeds-file`, `seeds.txt`, `$AULEON_SEEDS_FILE`, DNS seed host names | Repeatable, additive, optional. Any operator can run a seed. A seed is only an entry point: it has no consensus, transaction or block authority; a node still verifies the handshake (`chain_id`, genesis hash, network) and every block/transaction independently. An offline seed is retried with backoff and never blocks the other seeds. |

## Bootstrap paths (in order of use)

1. **Persisted peers** from `peers.json` (reconnect on restart with no seed needed).
2. **Configured seeds** (`--seed`, `--seeds-file`, `seeds.txt`, DNS seed host names) — all tried in parallel/independently.
3. **LAN discovery** (UDP 8334) when there are no known peers.
4. **PEX** after the first connection: peers share other participants, which are saved for the next start.

There is no worldwide discovery with every participant offline. At least one reachable contact is needed the
first time (a seed, a LAN neighbour, or a previously saved peer). If every participant is offline, no node can
find another. Nodes behind NAT/firewalls can make outbound connections and sync; to accept inbound connections
they need port 8333 forwarded (or a relay/VPS). Public Internet seeds still depend on operators running them.

## Progressive propagation and bootstrap independence

When a node admits a new valid address (from `addr`, a new participant's handshake gossip, or a periodic sample),
it forwards that address to its other ready peers in bounded batches. Every receiving node validates the address
again through the same admission rules, records it in the bounded address table and persists it in `peers.json`.
Because forwarding is deduplicated (`Peer.relayed`, `Peer.addr_received`, `known_addrs`), an address is admitted
once per node and is not re-forwarded after duplicates; a propagation loop therefore terminates.

Nodes also exchange addresses periodically without depending on the bootstrap: `getaddr` is asked from a ready
peer and a small sample is pushed to another ready peer every `ADDR_REFRESH=600 s`. If the bootstrap or an
anchor goes offline, remaining nodes keep dialling other addresses already in `peers.json`/memory, with the
normal backoff. This reduces dependence on any single node, but it does not create connectivity by itself:
a node behind NAT/CGNAT without a port forward or relay is still only reachable through outbound connections or a
relay, and complete decentralization is not claimed.

## Security

* Handshake validates protocol version, `chain_id`, genesis block hash and network identifier; incompatible
  peers are rejected, counted (`network.incompatible_refused`) and never enter the address table.
* An announced address is a hint only: the node still performs the full handshake and validates blocks and
  transactions regardless of who sent them.
* Limits: inbound connections total/per IP/per network group, pending handshakes, per-IP connection rate,
  message size and rate per type, address table caps per group and per source, per-connection learned-address
  cap, misbehavior scoring and temporary bans, no LAN address leaks to public peers.
* `SIGINT`/`SIGTERM` shut down cleanly and flush `peers.json`.

## Continuous chain-state refresh and synchronization

Peer height and accumulated work are no longer only captured at handshake:

* Every `PING_EVERY=30 s` each peer is sent `ping {"n": nonce, "q": 1}`. A new node answers
  `pong {"n": nonce, "h": height, "w": work_hex}` with its **current** chain state; legacy peers echo the ping
  payload unchanged (no `h`/`w`), which is ignored, so the protocol stays compatible.
* `pong` stats are accepted only when the nonce matches the outstanding ping, the pong is recent
  (`PONG_STAT_TTL=120 s`), and `h`/`w` are well-formed (int height in range, hex work ≤128 chars). Invalid, stale,
  unsolicited or replayed pongs increment `stat_invalid` and never change the peer's height/work.
* `blocks` replies also carry the sender's `height`/`work`, validated the same way.
* Whenever validated state shows a peer with more accumulated work (or equal work and more blocks),
  `maybe_sync(peer)` is re-evaluated automatically and requests `getblocks`. This works even if the peer never
  sent an `inv` for its tip.
* A peer's announced height/work is exposed in `/api/status` indirectly via `best_peer_work`, `peers_ahead`,
  `behind`, `syncing`, `sync_state`, plus `network.stat_updates` and `network.stat_invalid`.

### Batch continuation and loop protection

* `on_blocks_message` now continues requesting the next batch whenever `more=True`, even when the batch did not
  move the local tip (orphans, side-chain blocks, or already-known blocks). Previously `more=True` was only honored
  when the tip changed, which could stall a transfer.
* Duplicate requests: while a `getblocks` is in flight no second request is sent for that peer unless it is stale
  (`SYNC_REQUEST_TIMEOUT=20 s`). `sync_requests` and `blocks_batches` are counted in `/api/status`.
* Sync loops: identical unproductive batches increment `no_progress_batches`; after
  `MAX_NO_PROGRESS_BATCHES=5` the transfer pauses (log warning) instead of looping or disconnecting. Any batch
  that adds a block, moves the tip, or grows the known-block index resets the counter. A final batch (`more=False`)
  re-checks `maybe_sync` against the announced state, so a node does not report "synced" while a peer is ahead.
* `sync_state` is truthful: `"syncing"` when a batch is in flight **or** any ready peer announces a heavier chain
  (`behind=True`), `"synced"` only when peers exist, none is ahead and nothing is pending, `"isolated"` with no peers.

## Status observability

`GET /api/status` → `network` includes `outbound`, `inbound`, `pending`, `known_addrs`, `target_outbound`,
`seeds`, `addr_relayed`, `addr_forwarded`, `addr_learned`, `addr_rejected`, `getaddr_served`, `reconnects`, `bans`,
`incompatible_refused`, `stat_updates`, `stat_invalid`. `reconnects` counts only successful handshakes to a node
(or outbound address) already connected before, in either direction; failed dials, rejected duplicates and first-time
peers never increment it.

## Try it on two or three computers

Same LAN (no seed needed), custom genesis for a private test:
```bash
# generate once and copy genesis.json to every machine
python -m auleon.tools.netgen --name private --out genesis.json

# PC1 (seed/miner, allow inbound TCP 8333)
python -m auleon.node.main --network custom --genesis genesis.json --datadir ./data \
  --listen 0.0.0.0:8333 --api 127.0.0.1:8080 --mine <ADDRESS>

# PC2 (no seed: finds PC1 through LAN UDP 8334)
python -m auleon.node.main --network custom --genesis genesis.json --datadir ./data \
  --listen 0.0.0.0:8333 --api 127.0.0.1:8080
```

Across the Internet:
```bash
# PC1: expose TCP 8333 (port forward / firewall) and note its public IP
python -m auleon.node.main --network testnet --datadir ./data --listen 0.0.0.0:8333 --api 127.0.0.1:8080

# PC2: one seed is enough for the first contact
python -m auleon.node.main --network testnet --datadir ./data --seed <PC1_IP>:8333

# PC3: only knows PC2; learns PC1 through PEX and saves both for the next start
python -m auleon.node.main --network testnet --datadir ./data --seed <PC2_IP>:8333

# check on each machine
curl -s http://127.0.0.1:8080/api/status
# PC2 can then restart with no --seed and still reconnect from ./data/peers.json
```
