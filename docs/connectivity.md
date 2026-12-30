# P2P connectivity across different networks

This document covers how two AuLEØN nodes in **different networks** (home NAT, mobile hotspot/CGNAT,
data centre) find each other and stay connected, what can be diagnosed when they cannot, and which
parts depend on external infrastructure.

Consensus rules, block format, mining, wallets and transaction validation are **unchanged**. Every
new path (relay, bootstrap server, UPnP, multiple seeds) only carries the existing P2P protocol; the
normal `version`/`verack` handshake still validates protocol version, `chain_id`, genesis hash and
network name before a peer is used.

## 1. IPv4 and IPv6

* `--listen [::]:8333` binds dual-stack (IPv4+IPv6) where the OS allows it; `[IPv6]:port` binds one
  IPv6 address; `0.0.0.0:8333` binds IPv4.
* `--seed` accepts `host:port`, `[IPv6]:port` and host names; repeatable and/or comma-separated.
  `--seeds-file` accepts one endpoint per line. `--dns-seed HOST[:PORT]` (default port 8333;
  repeatable/comma-separated, also `$AULEON_DNS_SEEDS`) is the explicit DNS-seed form: the host name
  is resolved over IPv4 and IPv6 and re-resolved periodically; it is an entry point only, never a
  consensus authority.
* Seed host names are resolved with `AF_UNSPEC` **plus explicit `AF_INET` and `AF_INET6` queries**, merged
  and deduplicated, so **both A and AAAA records** become candidates even on systems where an
  `AF_UNSPEC` lookup returns only one family (`resolve_host_addresses`). LAN discovery also uses an
  optional IPv6 UDP socket.
* Outbound dials and the address book accept IPv4 and IPv6 literals; IPv4-mapped IPv6
  (`::ffff:a.b.c.d`) is normalised to the same peer as `a.b.c.d`.

## 2. Multiple seeds and automatic reconnection

* Any number of IPv4/IPv6 seeds can be configured: `--seed 1.2.3.4:8333 --seed [2001:db8::1]:8333`
  (or comma-separated), `--seeds-file seeds.txt`, official bundle seeds, plus bootstrap URLs.
* A dead seed never blocks the others. Each address has its own exponential backoff (5 s → 300 s)
  and a single in-flight dial; `peers.json` v2 persists successful/failing addresses, and
  `anchors.json` reconnects the last good outbound peers first after a restart.
* When connectivity is lost, ready peers are dropped and the connection loop keeps retrying seeds,
  known peers, bootstrap lists and relays (below) without increasing dial frequency.

## 3. NAT traversal (when technically possible)

Three complementary mechanisms, in order of preference:

1. **Manual forwarding / public address** — `--external-address public-host:port` announces the
   public endpoint in `version` and PEX (use with a static public IP or a port-forward rule).
2. **UPnP IGD (best effort)** — `--nat-upnp` asks the local router (via SSDP + SOAP
   `AddPortMapping`) to forward the P2P TCP port, reads `GetExternalIPAddress`, announces it via PEX
   when globally routable, and removes the mapping on shutdown. Routers with UPnP disabled, symmetric
   NAT and CGNAT (typical mobile hotspots) will not honour it; the failure is logged and non-fatal.
3. **TCP relay fallback** — see section 5. It works when neither side can accept an inbound TCP
   connection, as long as both can make an outbound connection to the relay.

## 4. Bootstrap servers (public peer lists)

A node started with `--bootstrap https://host/peers.json` (repeatable; or `$AULEON_BOOTSTRAP`,
comma-separated) fetches a JSON peer list at startup and periodically (every 60 s while outbound peers
are below target, otherwise every 10 min). Accepted forms:

```json
{"peers": ["203.0.113.10:8333", "[2001:db8::1]:8333"]}
```

Entries are hints only: the address book's admission rules apply (a public bootstrap URL may only
introduce globally routable addresses), and every peer must still complete the P2P handshake.

Run your own bootstrap server with the bundled tool:

```bash
python -m auleon.tools.bootstrap_server --listen 0.0.0.0:8081 --peers-file seeds.txt --network testnet
```

It serves `/peers`, `/peers.json` and `/peers.txt`; by default loopback/private addresses are not
served (`--allow-private` for LAN/test setups).

## 5. Relay for networks that block direct connections

A TCP rendezvous relay lets a node behind NAT/CGNAT be reached without an inbound port:

```bash
# on a host with a public IP
python -m auleon.tools.relay_server --listen 0.0.0.0:8335

# on nodes behind NAT / mobile hotspot
python -m auleon.node.main --network testnet --relay relay.example.org:8335 ...
```

* Nodes keep registrations on the relay (`--relay`, repeatable; two waiting registrations per relay
  by default). A node with too few direct outbound peers and **no relay-tunnelled peer yet** asks the
  relay to be paired with a waiting node of the **same** `chain_id`/genesis/network (never with
  itself). Relay peers never consume direct outbound slots, and duplicate connections to the same
  node are closed after the handshake, so two nodes do not re-pair in a loop.
* After pairing, the relay only pipes raw bytes; both nodes run the normal P2P handshake and block/tx
  protocol over the pipe. The relay never sees private keys, blocks or transaction contents, holds
  no chain state and cannot make two different networks connect.
* A node can also host a relay itself with `--relay-listen 0.0.0.0:8335` (embedded relay).
* Relayed peers are marked `via_relay` in logs, are not gossiped through PEX (their real LAN address
  is never leaked), are not saved as direct anchors, and do not consume address-book slots.

Limits: a relay must be reachable from both nodes; it adds latency/bandwidth and is a single point
of connectivity (not of trust) for those pairs. Use several relays for redundancy.

## 6. Connection-failure diagnostics

Failures are classified into `timeout`, `refused`, `dns`, `handshake` and `other`:

* counters in `/api/status` under `network`: `fail_timeout`, `fail_refused`, `fail_dns`,
  `fail_handshake`, `fail_other`, plus `bootstrap_fetches`, `bootstrap_failed`, `bootstrap_peers`,
  `relay_registered`, `relay_paired`, `relay_peers`, `relays`, `bootstrap_urls`;
* bounded history `network.connect_errors` (last 20 entries: `addr`, `kind`, `error`, `at`);
* `network.nat` (UPnP result) and `network.relay_server` (when `--relay-listen` is used).

A TCP connection is **not** reported as success: a peer that accepts TCP but does not complete a
compatible handshake is counted as `fail_handshake` and never appears as a ready peer.

Standalone diagnostics for any endpoint (DNS IPv4/IPv6, TCP, full version handshake, failure category):

```bash
python -m auleon.tools.netdiag 203.0.113.10:8333 --network testnet
python -m auleon.tools.netdiag seed.example.org:8333 --chain-id <id> --genesis-hash <hash>
```

## 7. Automated tests and the required scenarios

`tests/test_connectivity.py` (12 tests) covers:

* same-LAN/direct path: handshake, block sync and transaction propagation (`test_bootstrap_discovery_...`,
  existing `test_three_nodes_propagate_blocks_and_transactions`);
* "different networks" / unreachable inbound path: two nodes with **no seed between them** pair
  through the relay, complete the real handshake, sync blocks, propagate a transaction, mine it and
  converge to the same tip (`test_relay_connects_nodes_without_direct_path_sync_and_tx`);
* mobile-hotspot/fixed-Internet simulation: outbound-only nodes behind a relay, plus two **real node
  processes** + relay server process (`test_two_processes_relay_sync_with_real_handshake`);
* automatic reconnection after connectivity loss: relay stopped, peers dropped, chain advances, relay
  restarted on the same address, nodes reconnect and resync (`test_relay_reconnect_after_connectivity_loss_and_resync`);
* IPv4/IPv6 multiple seeds, host-name resolution to both families, dead-seed diagnostics;
* bootstrap server filtering + discovery; UPnP mapping against a fake IGD and graceful failure;
* diagnostics for refused, timeout, DNS and handshake failures, and `netdiag`.

### What depends on external infrastructure

The test suite runs on one machine: it simulates distinct networks (no direct path, relay-only,
unreachable seeds) but cannot create a real second computer, a real NAT/router, a mobile carrier
hotspot or a public Internet host. Those parts depend on infrastructure outside the repository:

* **Two computers on the same LAN:** works out of the box via UDP discovery or `--seed <LAN-IP>:8333`;
  the LAN firewall must allow TCP 8333 (and UDP 8334 for discovery).
* **Two computers on different networks:** at least one side needs a reachable inbound port
  (`--listen` + port forwarding / `--external-address`), or both need `--relay` to a reachable relay,
  or the public node's address must be published in a seeds file / bootstrap server.
* **PC1 on a mobile hotspot + PC2 on fixed Internet:** mobile carriers usually use CGNAT and block
  inbound connections; PC2 (or a third host) must run a relay (`--relay-listen`) or PC1 must connect
  to a public relay (`--relay`), with both using the same `--network`/genesis. UPnP will normally fail
  on the hotspot side, which is expected and logged.
* **Public bootstrap servers / public relays** are infrastructure the project does not ship; the
  tools to run them are included, but no public addresses are invented or bundled.
* **Python version:** the node runs on Python 3.10+ (3.11+ recommended). The connection loop no
  longer calls `Task.cancelling()` unconditionally (that attribute only exists on 3.11+), which was
  the cause of a repeated `error in the connection loop: AttributeError` on older interpreters.
  Unexpected loop errors now log the exception message and the full traceback.

### Troubleshooting

* `error in the connection loop: ...` — the log now includes the exception message and traceback;
  check the Python version (`python3 --version`, 3.10+ required).
* No peer after starting both nodes with `--relay`: check `/api/status` → `network`:
  `relay_registered` > 0 on both, `relay_paired` > 0 after pairing, `relay_peers` > 0 once connected;
  `connect_errors` shows the category (`timeout`, `refused`, `dns`, `handshake`). The relay must be
  the same host:port for both nodes (PC2 can use `127.0.0.1:8335` for its local relay, PC1 uses the
  public IP) and both must use the same `--network`/genesis (`auleon-testnet-b951ad1a`,
  genesis `d8216fe9...`).
* `fail_handshake` > 0 — TCP worked but the peer has a different `chain_id`, genesis hash, network
  label or protocol version; compare `/api/status` `chain_id`/`genesis_hash` on both machines.
* Unconfirmed transactions older than `--mempool-expiry` seconds (default 14 days, local policy, not
  consensus; 0 disables) are dropped by the node's maintenance loop and counted in
  `mempool_stats.expired` in `/api/status`.
* Relay monitoring: start the relay with `--status-listen 127.0.0.1:8081` and it serves read-only
  JSON at `/health`, `/status` and `/metrics` (`listening`, `waiting`, `active_pairs`, `paired`,
  `registered`, `uptime`). `python -m auleon.tools.monitor --relay http://host:8081` checks relays
  alongside `--node` API URLs and alerts when a relay is unreachable or not listening.

* **Manual verification on real machines:** start node A on network 1, node B on network 2 with
  `--relay`/`--seed`/`--bootstrap`; confirm `network.peers`/`relay_peers` > 0, equal `height`/`tip`,
  submit a transaction on one side and see it in the other's mempool and then in a mined block.
  A successful TCP connection alone is not sufficient — check the handshake (`peers > 0`,
  `fail_handshake == 0` for that address) and the synced height/tip.
