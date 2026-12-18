# Security policy

AuLEØN is **testnet software**: no external audit, simulated offline hardware attestation, young post-quantum libraries
(`docs/security-assumptions.md`, `docs/release-checklist.md`). Please do not use it with real money. Reports are still very welcome:
protocol, consensus, P2P, API, wallet and cryptography findings all matter, and so do mistakes in the documentation.

## How to report a vulnerability

> **MAINTAINER ACTION REQUIRED BEFORE PUBLISHING:** replace the two placeholders below with real, monitored channels and delete this
> box. `docs/release-checklist.md` (section "Disclosure channel") blocks the release until this is done. A security policy that points
> nowhere is worse than none.

1. **Preferred — private report:** `security@auleon.invalid` (encrypted if you can: key `https://auleon.invalid/security.asc`).
2. **Alternative:** the repository host's *private vulnerability reporting* (Security tab → "Report a vulnerability") at `https://auleon.invalid/auleon`.

Please do **not** open a public issue, post on a forum or announce on the testnet before we have answered.

Useful content: affected version / commit, what an attacker needs, impact (loss of funds, double spend, chain split, denial of
service, key exposure), steps or a test that reproduces it (a failing unit test in the style of `tests/test_crypto_attacks.py` is ideal), and
whether you plan to publish.

## What you can expect

| Step | Target |
|---|---|
| Acknowledgement of your report | 3 business days |
| First assessment (accepted / needs info / not a vulnerability) | 10 business days |
| Fix or mitigation for a confirmed high-severity issue (consensus, key handling, fund loss) | 30 days, faster if it is being exploited |
| Public advisory + credit (if you want it) | after a fix is released, normally within 90 days of the report |

Consensus-affecting fixes need every node operator to upgrade together; we will say so in `CHANGELOG.md` and on the testnet channels.
Testnet coins have no value, so there is no bounty; we credit reporters in the advisory and the changelog.

## Scope

In scope: everything in this repository (`auleon/`, `web-wallet/`, `android-wallet/`, `scripts/`, `docs/` when it misstates a
security property).
Out of scope: social engineering, volumetric DDoS against public seeds or faucets, issues that need physical access to an unlocked
device, vulnerabilities in third-party libraries (report those upstream; tell us if we should pin or work around them), and the
**known, documented limits** in `docs/security-assumptions.md` and `docs/pq-migration.md` (for example: offline hardware attestation is
simulated, there is no transport encryption on P2P, ML-DSA-44 is NIST category 2).

## Safe harbour

Good-faith research on your own nodes or on a local testnet is welcome. Do not attack nodes you do not own, do not access other people's
keys or data, and do not degrade the public testnet for others. Within those limits we will not pursue action against you.

## Supported versions

Only the latest release on the current protocol version (v3, 0.3.x) receives fixes. Earlier protocol versions (v1, v2) are not
supported and do not interoperate with it.
