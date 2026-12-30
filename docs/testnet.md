# AuLEØN public testnet

> **For testing, not for storing value.** The testnet may be restarted at any time (new genesis = new `chain_id`), the coins **have no value** and the software has not been
> externally audited. The hardware side of offline payment is **simulated** and there are no real-device attestations (`security-assumptions.md`, `architecture.md`).

## What it is
A public PoW network with a **fair launch**: zero premine, zero allocations, zero authorities and no administrative key (`decentralization.md`). Every coin is born from open mining.
`netgen` defaults: 60 s target block time, initial difficulty ~2^20 hashes, reward maturity 100 blocks, minimum fee 1000 units (1 AULN = 10⁸ units). Protocol v3: ML-DSA-44 keys, `auln3…` addresses.
Tested here beyond the basics: chained offline payments with vaults (`vault_open`, `note_claim`, `vault_refund`), PoW-anchored vault proofs, owner reconciliation and the network defenses.

---
## Join in 5 steps (node operators)
1. Install Python 3.10+ (3.11+ recommended) and the code: `pip install -r requirements.txt`.
2. Optionally verify the bundled official networks: `python -m auleon.networks verify` (SHA-256 + ML-DSA-44; the Testnet genesis ships with the software).
3. Start the node — no genesis file needed: `python -m auleon.node.main --network testnet --datadir ~/.auleon --listen 0.0.0.0:8333`.
4. Open TCP **8333** inbound (optional but helpful); keep the API on `127.0.0.1:8080`.
5. Check `curl -s http://127.0.0.1:8080/api/status`: right `chain_id`/`network_name`, `peers ≥ 1`, `height` growing.

Full guide (service file, options, abuse limits, troubleshooting): `docs/running-a-node.md`. Wallet, faucet and offline payments: next section.

---
## How to take part (end users)
You need Python 3.10+ (3.11+ recommended) and a terminal. Takes about 10 minutes plus the initial sync.

1. **Install**: `git clone <repository> && cd auleon-chain && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt`
2. **Verify the bundled official networks** (optional but recommended): `python -m auleon.networks verify` → `OK: testnet …` / `OK: mainnet …`
   The Testnet (and Mainnet) genesis is included in the package and checked against pinned SHA-256/ML-DSA-44 values on every start.
3. **Run a node** (no genesis file to download): `python -m auleon.node.main --network testnet --datadir ~/.auleon`
   (add `--listen 0.0.0.0:8333` and open port 8333 if you want others to connect to you; without it you only make outbound connections).
4. **Check**: `curl -s http://127.0.0.1:8080/api/status` → `peers ≥ 1`, `height` growing, `network.outbound` > 0. The node log prints `peer connected: …` / `peer disconnected: … (reason)` lines.
5. **Wallet**: `python -m auleon.cli --node http://127.0.0.1:8080 --wallet mine.json create` (**write the recovery key on paper**), then `address`, `balance`, `send <address> <amount>`.
6. **Test coins**: ask the faucet — `curl -X POST https://<faucet-host>/api/faucet -d '{"address":"auln3…"}'` (limited per address and per IP) — or mine: `--mine <your address>`. Mined rewards are spendable after 100 blocks.
7. **Phone wallet (optional)**: `android-wallet/` (quick start and test list in its README). Point it at your node's API (`http://10.0.2.2:<api-port>` from the emulator, `https://…` for a public API) and get coins from the faucet. The app is built/tested by `.github/workflows/android.yml` (Gradle unit tests, debug APK, release compile); the maintainer reports a real-device offline test, but this release environment did not rebuild the APK or rerun device tests.
8. **Offline payments**: `docs/offline-chained-payments.md`; CLI: `vaults`, `reconcile <vault_id>`, `vault-refund <vault_id>`. `PYTHONPATH=. python scripts/smoke_test.py --nodes <api-url> --read-only` checks that your view of the network is healthy.

If something fails: `--log-level debug`, then see "Reporting problems".

---
## Operating a public testnet (maintainers)

### 1. Create and publish the genesis
```bash
python -m auleon.tools.publish_genesis create --name testnet --out release/ \
    --seed seed1.example.org:8333 --seed seed2.example.net:8333 --block-time 60 [--faucet-url https://faucet.example.org] [--gpg-key KEYID]
```
Writes `genesis.json`, `testnet.json` (chain_id, **genesis block hash**, seeds, software version), `seeds.txt` and `SHA256SUMS` (+ detached GPG signature with `--gpg-key`). It refuses to overwrite an
existing genesis. Review the parameters first (`decentralization.md`): block time, initial difficulty and maturity are design decisions.

### 2. Publishing the genesis and the seeds safely
The genesis is data and gives its publisher no power — every node recomputes the genesis hash. The risk is a user starting from a **forged** genesis (another network) or **seeds controlled by one party** (eclipse).
- Announce the **genesis block hash** on at least two independent channels (e.g. the repository release notes *and* a signed message / second website). Tell users to run `publish_genesis verify … --expect-genesis-hash`.
- Sign `SHA256SUMS` (GPG or minisign) and publish the public key fingerprint on those same channels. Keep the signing key off the seed machines.
- Never edit a published genesis: a changed byte is a different network. A new genesis means a new `chain_id` and an announcement that the old testnet is over.
- **Seeds**: run **two or more, operated by different people on different providers/ASNs**. A seed is only a bootstrap hint — nodes keep a bounded, group-diverse address table, remember anchor peers, and use seeds
  only when they have nothing better — but a single seed operator who is everyone's only entry point can eclipse new users. List seeds in `seeds.txt` (one `host:port`, `#` comments). A **host name that resolves to
  several addresses** (a "DNS seed") is expanded to up to 16 candidates. Use IPv4 and IPv6 both if you can.
- Seed hygiene: give each seed a stable address and port, `--max-inbound` generous (e.g. 128), `--max-inbound-per-group` default (4), NTP, a firewall that exposes only P2P (8333) and, via proxy, the API. Seeds should also run the monitor (below).
- Rotating a seed: add the new one to `seeds.txt` and announce it; keep the old one running until most users have updated. Nodes already on the network keep working from `peers.json` and anchors.
- Do not publish a private key, a wallet or a password anywhere in the bundle (the tool never touches one).

### 3. Start the first nodes
```bash
python -m auleon.node.main --genesis release/genesis.json --listen 0.0.0.0:8333 --api 127.0.0.1:8080 --mine auln3… --datadir /var/lib/auleon
python -m auleon.node.main --genesis release/genesis.json --seeds-file release/seeds.txt --datadir …        # every other node
```

### 4. TLS for the API
A browser wallet served over HTTPS cannot call an `http://` node. Two options:
- **Reverse proxy (recommended; automatic certificates).** Caddy: `node.example.org { reverse_proxy 127.0.0.1:8080 }`. nginx: a `server { listen 443 ssl; … location / { proxy_pass http://127.0.0.1:8080; proxy_set_header X-Forwarded-For $remote_addr; } }`
  block with certificates from Let's Encrypt. Start the node with `--api-trust-proxy` **only** when the proxy sets `X-Forwarded-For` itself, otherwise clients can fake their IP and dodge the rate limit.
  The proxy's TLS is classical unless it supports hybrid ML-KEM groups (`pq-migration.md`, limit 4).
- **Built in**: `--api-tls-cert fullchain.pem --api-tls-key privkey.pem` (TLS ≥ 1.2). Renewing the certificate needs a node restart.
Clients that talk to a private-CA or self-signed node: `AULEON_CA_FILE=ca.pem`.

### 5. Faucet
```bash
AULEON_WALLET_PASSWORD=… python -m auleon.tools.faucet --node http://127.0.0.1:8080 --wallet faucet.wallet.json \
    --amount 10 --listen 127.0.0.1:8090 --cooldown-hours 24 --per-ip-per-day 5
```
Create `faucet.wallet.json` with `auleon.cli … create`, and fund it by mining to its address (each reward is a separate coin; the faucet spends one coin per drip). Point it at **its own** node started with a
high `--api-rate` (a drip makes ~25 API calls) and put it behind the TLS proxy (`--trust-proxy` only then). `GET /api/faucet` shows the drip amount, rules and balance. It is a convenience, not a control point:
anyone can still mine. Limits stop one person draining it; they are not a security boundary.

### 6. Monitoring
```bash
python -m auleon.tools.monitor --node https://seed1.example.org --node https://seed2.example.net --expect-genesis <hash> --watch 30 --stalled-after 600
```
Reports unreachable nodes, wrong network/genesis, nodes behind the best height, forks, peerless nodes and a stalled chain; `--json` for log shippers; exit code 0 healthy / 1 alerts / 2 nothing answers. Run it from
a machine that is not one of the seeds. Alert on exit code ≠ 0 with whatever you already use (cron + mail, systemd, a chat webhook).

### 7. Smoke test against the live network
```bash
PYTHONPATH=. python scripts/smoke_test.py --nodes https://seed1.example.org,https://seed2.example.net \
    --faucet-url https://faucet.example.org --expect-genesis <hash>        # funds itself from the faucet, moves money
PYTHONPATH=. python scripts/smoke_test.py --nodes https://seed1.example.org --read-only      # identity, progress, convergence only
```
Waits scale with the network's block time. `--ca-file` for a private CA. Checks: identity (chain_id, genesis), peers, progress, a transfer that propagates, convergence, and the offline flow (vault → offline notes →
`note_claim` → reconciliation). Exit 0 = everything passed. `SMOKE_TRACE=1` prints tracebacks. **Do not run the money-moving mode in a loop against a shared faucet.**

## Local testnet (4 processes on your machine)
```bash
PYTHONPATH=. python scripts/run_local_testnet.py --dir local-testnet --block-time 4
PYTHONPATH=. python scripts/smoke_test.py          # starts its own local testnet, tests it and tears it down (≈1 min)
```
Starts **3 connected nodes + 1 miner** (P2P `18333–18336`, API `18080–18083`, all on 127.0.0.1) with a genesis from `netgen`. Creates `genesis.json`, `miner.wallet.json` (devnet password: **local only**), `logs/<node>.log`.
Local testnets use loopback addresses, which are exempt from the per-IP/group limits.

## Network settings worth knowing
`--seed HOST:PORT` (repeatable), `--seeds-file FILE` (default: `seeds.txt` from `$AULEON_SEEDS_FILE`, datadir, cwd or repo root), `--no-discover`, `--discover-port` (8334), `--discover-interval` (15 s), `--discover-target HOST:PORT`, `--api-advertise HOST:PORT`, `--max-outbound` (8), `--max-inbound` (32), `--max-inbound-per-group` (4 per /16 IPv4 or /32 IPv6; loopback/private exempt), `--listen`, `--api`, `--api-tls-cert/--api-tls-key`,
`--api-trust-proxy`, `--log-level`. The data directory keeps `peers.json` (known addresses) and `anchors.json` (the last good outbound peers, reconnected first after a restart).

## Pre-launch checklist (maintainers)
Before announcing the testnet:
1. `python scripts/prelaunch_check.py` exits 0 (security contact, PGP key, repository URL, authors and version are filled in).
2. `docs/release-checklist.md` reviewed; the full Python suite and the real-process smoke test pass: `AULEON_SMOKE=1 python -m pytest tests/test_localnet_smoke.py -v`.
3. Web wallet built from a clean checkout: `cd web-wallet && npm ci && npm test && npm run build`, with `dist/` committed or served from that build.
4. Genesis created, published and its hash announced on **two independent channels**; `SHA256SUMS` signed.
5. **Two or more seeds** run by different operators on different providers/ASNs, each running the monitor; a faucet behind TLS, funded.
6. `scripts/smoke_test.py` passed against the live seeds (read-only first, then the money-moving mode once).
7. An incident contact and a plan for a testnet reset (new genesis = new `chain_id`) are written down.

## Known limitations (read before testing)
- Hardware attestation for offline payment is **simulated**; NFC/BLE transports exist in the Android source but have not been exercised on a device; the Android APK has not been built/run in the verification environment; the web wallet has vault/offline screens and animated-QR frames (tested under Node, not on a physical camera).
- No transport encryption in the P2P protocol; eclipse and flood defenses raise the cost of attacks, they do not remove them (`security-assumptions.md`). Use seeds from independent operators.
- No explorer; per-address history is not available on the API.
- The network may be restarted; keep only what you can afford to lose.

## Reporting problems
Include: version (commit), `chain_id`, a log excerpt **with `--log-level debug`** (the log omits secrets, but reread it before pasting), steps to reproduce and the output of the smoke test.
**Vulnerabilities: do not open a public issue** — follow `SECURITY.md`.
