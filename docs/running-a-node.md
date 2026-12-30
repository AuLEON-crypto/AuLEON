# Running a AuLEØN node

> **Test software (testnet).** No external audit. Do not use it with real money or keep relevant value on it.
> Anyone can run a node without asking permission; your node verifies everything on its own.

## 0. Quick start: join Mainnet or Testnet (about 10 minutes)
The official Mainnet and Testnet genesis bundles are **bundled with the software** and verified cryptographically on every
start (SHA-256 checksums, recomputed genesis hash and ML-DSA-44 signature). No genesis file needs to be downloaded or copied.

```bash
# 1. install (Python 3.10+ (3.11+ recommended))
git clone <repository> && cd auleon-chain
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt

# 2. optional: cryptographically verify the bundled official networks
python -m auleon.networks verify

# 3. start the node (no genesis file needed)
python -m auleon.node.main --network testnet --datadir ~/.auleon \
    --listen 0.0.0.0:8333 --api 127.0.0.1:8080
# Mainnet: python -m auleon.node.main --network mainnet --datadir ~/.auleon

# 4. check it (in another terminal)
curl -s http://127.0.0.1:8080/api/status
```
Without `--network`, the node reuses the network already pinned in `--datadir`; with a new datadir it uses
`$AULEON_NETWORK`, else Testnet. A datadir is pinned on first start (`genesis.json` + `network.json`) and is never
silently switched to another genesis (see `docs/networks.md`).
In the status, check: `chain_id` is the one announced; `peers` ≥ 1 (and `network.outbound` > 0) within a minute or two; `height` grows until it
reaches the height the other operators report (the initial sync can take a while: the node verifies every block itself).
Open **TCP 8333** inbound if you want to help the network (without it your node only makes outbound connections, which is fine for
using the wallet). **Never expose the API port (8080) directly**: see section 4.

## 1. Requirements
- Python 3.10+ (3.11+ recommended) and `pip install -r requirements.txt` (only `cryptography`; `pytest` for the tests). `pip install .` also installs the
  commands `auleon-node`, `auleon-wallet`, `auleon-netgen`, `auleon-genesis`, `auleon-faucet` and `auleon-monitor`
  (every `python -m auleon...` command below has one).
- A small machine is enough (1 vCPU, 1 GB RAM); a **correct clock** (NTP) matters: blocks too far in the future are rejected.
- Firewall: allow inbound TCP 8333 (P2P). Keep the API (8080) on `127.0.0.1`.
- Disk: the chain lives in a SQLite file (`<datadir>/chain.db`); the testnet is small (tens of MB at first).
- Network: one P2P TCP port (default **8333**) open for inbound if you want to receive connections; the **API** (default
  `127.0.0.1:8080`) is local-only by default.

## 2. The genesis (the network's identity)
Official networks need no file: `--network mainnet` or `--network testnet` loads the bundled, pinned genesis from the
package. Every node recomputes the genesis hash and verifies the official bundle (SHA-256 + ML-DSA-44) before starting;
two nodes only connect when protocol version, `chain_id`, genesis hash and network identifier match. The `chain_id` is
derived from the genesis and announced during the P2P handshake. Details: `docs/networks.md`.

For a private/custom network generate your own genesis and pass it explicitly:

```bash
python -m auleon.tools.netgen --name private --out genesis-private.json
python -m auleon.node.main --network custom --genesis genesis-private.json --datadir ./private-data
```

## 3. Running
```bash
python -m auleon.node.main --network testnet --datadir ~/.auleon \
    --listen 0.0.0.0:8333 --api 127.0.0.1:8080 --seed IP_OF_A_NODE:8333
# custom/private network: --network custom --genesis genesis-private.json --datadir ./private-data
```
To mine, create a wallet and pass its address (the key does **not** stay on the node):
```bash
python -m auleon.cli --wallet mine.json create          # password via AULEON_WALLET_PASSWORD or prompt; shows the auln3… address
python -m auleon.node.main --network testnet --seed IP:8333 --mine auln3...
```
Write down the **recovery key** (`aulnk1-…`) that the wallet shows when it is created: it is the only way to recover the funds.
The node stops on `Ctrl+C`/`SIGTERM` (it closes the database and the API gracefully).

### Options
| Option | Default | What it is for |
|---|---|---|
| `--network` | `auto` | `mainnet` or `testnet` (bundled + verified), `custom` (needs `--genesis`), `auto` (reuse datadir network, else `$AULEON_NETWORK`, else `testnet`) |
| `--genesis` | — | genesis file for a custom/private network (official networks need no file) |
| `--listen` | `0.0.0.0:8333` | P2P listen endpoint: `0.0.0.0:8333`, `127.0.0.1:8333`, `[::]:8333` (dual-stack IPv4+IPv6) or `[IPv6]:port` |
| `--seed` | — | bootstrap peer, repeatable: `host:port`, `[IPv6]:port` or `hostname:port` |
| `--dns-seed` | — | DNS seed host name (optional `:port`, default 8333); repeatable/comma-separated; `$AULEON_DNS_SEEDS` |
| `--bootstrap` | — | HTTP(S) URL of a bootstrap peer list (JSON); repeatable; `$AULEON_BOOTSTRAP` comma-separated |
| `--relay` | — | TCP relay `host:port` for NAT traversal when direct connections fail; repeatable |
| `--relay-listen` | — | run an embedded TCP relay server on `host:port` (e.g. `0.0.0.0:8335`) |
| `--nat-upnp` | off | best-effort UPnP IGD port mapping of the P2P port |
| `--external-address` | — | public `host:port` to announce (manual forwarding / static public IP) |
| `--use-stored-genesis` | off | explicitly keep the genesis already pinned in `--datadir` if a software update bundles a different one for the same official network (never automatic) |
| `--datadir` | `auleon-data` | chain (`chain.db`) and `peers.json` |
| `--listen` | `0.0.0.0:8333` | P2P |
| `--api` | `127.0.0.1:8080` | HTTP/JSON API (empty disables it) |
| `--seed` | — | `host:port` of a known node (repeatable). Without seeds the node uses `seeds.txt` (env `AULEON_SEEDS_FILE`, datadir, working dir, repo root), LAN discovery and `peers.json` |
| `--seeds-file` | — | file with one `host:port` per line (`#` comments), repeatable; a host name (DNS seed) that resolves to several addresses is expanded (up to 16) |
| `--no-discover` | off | disables LAN UDP discovery |
| `--discover-port` | `8334` | UDP port for LAN discovery beacons |
| `--discover-interval` | `15` | seconds between discovery beacons |
| `--discover-target` | — | extra `host:port` to send discovery beacons to (repeatable; tests/local networks) |
| `--api-advertise` | — | API `host:port` announced in discovery replies (for the Android wallet); by default the API bind address when it is not loopback (when bound to `0.0.0.0` the primary LAN IP is used) |
| `--max-inbound-per-group` | 4 | inbound connections per network group (/16 IPv4, /32 IPv6; loopback/private exempt) |
| `--api-tls-cert` / `--api-tls-key` | — | serve the API over TLS (TLS ≥ 1.2); renewing the certificate needs a restart |
| `--mine` | — | address that receives the rewards; turns mining on (PoW network) |
| `--max-outbound` / `--max-inbound` | 8 / 32 | P2P connections |
| `--max-inbound-per-ip` | 8 | inbound connections per IP (loopback exempt) |
| `--api-rate` | 600 | requests/min **per IP** on the API |
| `--api-tx-rate` | 60 | `POST /api/tx` per min per IP |
| `--api-trust-proxy` | off | uses the last `X-Forwarded-For` (only behind **your own** proxy) |
| `--log-level` | `info` | `debug`, `info`, `warning`, `error` |
| `--log-file` | — | besides the console, writes to a file (rotation 5 MB × 3) |

## 4. Exposing the API safely
The API has no accounts or privileges (any wallet uses any node), but it **has no TLS**. To expose it to the internet,
put a reverse proxy with HTTPS in front (nginx, Caddy…), keep `--api 127.0.0.1:8080` and pass
`--api-trust-proxy` **only** if the proxy is yours and overwrites/appends `X-Forwarded-For`. Without that option the
header is ignored (it can be forged) and all clients behind the proxy would share a single rate-limit bucket.

## 5. Limits and abuse protection (already built in)
- **P2P:** maximum message 4 MB (16 KB before the handshake and smaller per-type caps: ping 256 B, inv 256 KB, tx 512 KB…);
  limit on messages/s overall and per type, and on bytes/s per peer. Excess hints (`inv`/`addr`/`ping`) are
  dropped; excess requests are **delayed** and add misbehavior points (100 points = a 1 h ban).
  Blocks that your own node requested during sync do not count toward the byte limit.
- **Connections:** total, per-IP and per-network-group limits; a rate limit on NEW inbound connections per IP; a cap on sockets still
  in handshake and a **hard 20 s deadline** for finishing it (a socket that drips bytes is dropped); five failed handshakes from one IP = a
  10 min ban. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) count as the same peer as `a.b.c.d`. The ban and strike tables are **bounded**
  (a flood of source addresses cannot exhaust memory). Reconnect with exponential backoff (5 s, 10 s… up to 5 min) and forgetting of
  dead addresses (never the `--seed` ones).
- **Eclipse resistance:** a bounded, group-diverse address table (one source cannot fill it), at most one outbound connection per
  network group, **anchor** peers (the last good outbound peers are reconnected first after a restart), public peers cannot make your node
  dial private addresses, a `getaddr` cooldown, and seeds used only as a bootstrap hint. Use seeds from **independent operators**: if
  one party is everybody's only entry point it can still eclipse new users (`docs/security-assumptions.md`).
- **API:** body ≤ 200 KB, headers ≤ 16 KB, 256 connections (32 per IP), 20 s timeout per request (anti-slowloris),
  rate limit **before** reading the body, and a stricter limit for `POST /api/tx`. Responses: `429` (with
  `Retry-After`), `413`, `431`, `408`, `503`; internal errors become `500 {"error":"internal error"}` without details.

## 6. Logs
Format: `YYYY-MM-DDTHH:MM:SS LEVEL logger: message`. What is **never** logged: P2P or HTTP message bodies,
transactions, passwords, seeds, private/recovery keys, wallet contents. Errors coming from peers/clients
log only the exception **type**; protocol rule messages (`block 12 rejected: ...`) may appear. As a safety
net, all text goes through a filter that redacts patterns such as `password=…`, `seed: …`, `aulnk1-…`, `Bearer …`.
Peer IP addresses show up at `info`/`debug` (needed to operate); if that is sensitive in your case, use
`--log-level warning`.
Useful messages: `peer ready`, `new tip N hash`, `block mined`, `REORG`, `banned <ip>`, `STORAGE FAILURE`.

## 7. Operation
- **Backup:** copy `<datadir>/` with the node stopped (or use `sqlite3 chain.db ".backup ..."`). The chain is rebuilt from the network if
  lost; **what cannot be rebuilt is your wallet** (`mine.json` + recovery key).
- **Upgrading:** stop the node, update the code, restart. A change to a consensus rule becomes a new protocol version
  announced in advance; the `proto` is checked in the handshake.
- **Testnet reset:** a new genesis produces another `chain_id`; delete the old `--datadir`.
- **Exit codes:** `0` normal; `2` missing/invalid genesis or corrupted database; `1` system error (port in use etc.).

## 8. Running it as a service (systemd)
`/etc/systemd/system/auleon-node.service` (adjust the paths; create the `auleon` user and the directories first):
```ini
[Unit]
Description=AuLEØN node
After=network-online.target
Wants=network-online.target

[Service]
User=auleon
ExecStart=/opt/auleon/.venv/bin/python -m auleon.node.main \
    --genesis /etc/auleon/genesis.json --seeds-file /etc/auleon/seeds.txt \
    --datadir /var/lib/auleon --listen 0.0.0.0:8333 --api 127.0.0.1:8080 \
    --log-file /var/log/auleon/node.log
Restart=on-failure
RestartSec=10
RestartPreventExitStatus=2
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/var/lib/auleon /var/log/auleon

[Install]
WantedBy=multi-user.target
```
`RestartPreventExitStatus=2` keeps systemd from restart-looping on a wrong genesis or a corrupted database (exit code 2).
Start it with `systemctl enable --now auleon-node` and follow it with `journalctl -u auleon-node -f` or the log file.

## 9. Is my node healthy?
`curl -s http://127.0.0.1:8080/api/status` should show the expected `chain_id`, `peers` ≥ 1, a `height` that grows (a new block roughly
every block-time) and `network.banned` small. To compare with the rest of the network from outside:
`python -m auleon.tools.monitor --node http://127.0.0.1:8080 --expect-genesis <GENESIS_HASH>` (exit 0 = healthy), or
`PYTHONPATH=. python scripts/smoke_test.py --nodes http://127.0.0.1:8080 --read-only`.
Debug switch for developers and auditors: `AULEON_VERIFY_STATE_ROOT=1` makes the node check, on every call, that the incremental
vault `state_root` equals a from-scratch computation (slower; never needed in normal operation).

## 10. Common problems
| Symptom | Likely cause |
|---|---|
| `system error while starting the node: Address already in use` | P2P/API port busy: change `--listen`/`--api` |
| `peers=0` and height stuck | the seed is unreachable/closed, discovery is disabled (`--no-discover`) or UDP 8334 is blocked, or **different genesis** (check `chain_id`/genesis hash in `/api/status`) |
| `banned <ip>` in the logs | the peer violated limits/rules (or is from another network): this is the expected behavior |
| `429` on the API | exceeded the per-IP limit: wait or adjust `--api-rate` |
| `STORAGE FAILURE` | disk full/no permission; stop the node and check `<datadir>/chain.db` |
