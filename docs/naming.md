# Project name: AuLEØN (AULN)

**Current official name: AuLEØN** (written exactly like this in text and interfaces; ASCII identifiers: `auleon` — package, CLI, env vars `AULEON_*`, `auleon:` payment links, Android `br.auleon.wallet`). **Symbol: AULN** (addresses and signature domains use it). Address prefix `auln3…` (v3, post-quantum, 256-bit hash), recovery key `aulnk1-…`, signature domains `AULN-…`. The choice was made by the project owner. **Trademark, ticker and logo availability are not confirmed**: check them (and that the name does not collide with an existing project or with third-party works) before any public launch.

Previous names: **DAiLEØN (DLON)** (`dlon3…`, `dlonk1-…`, package `daileon`), **Cocodril (CCDL)** (`ccdl3…`, package `cocodril`) and **Crocodile (CROC)** (`croc3…`, package `crocodile`). Each rename alters addresses, txids and signature domains: **wallets, recovery keys and chains from the earlier names are not compatible** with AuLEØN/AULN (a `dlonk1-` key does not restore an `aulnk1-` wallet). They were made before any public network existed. The Android app id changed too, so the old app installs as a different app.

Earlier symbol: **WFLX** (releases up to 0.3.1: addresses `wflx3…`, recovery key `wflxk1-…`, domains `WFLX-…`; `wflx1…` was Ed25519 in 0.1.x and `wflx2…` the 160-bit ML-DSA format of 0.2.0). The symbol change alters addresses,
txids and signature domains: **old wallets, keys' addresses and chains are not compatible** (the recovery key is re-derived with the new `CROC-` domains, so a `wflxk1-` key does not restore a `crock1-` wallet). It was made before any public network existed.

## History
| Name | Status |
|---|---|
| Nexora (NXR) | Abandoned: it already exists |
| Kelvora (KVRA) | Intermediate name; the exact search found no project with that name. Replaced by the owner's decision |
| Crocodile (WFLX) | Symbol replaced by CROC before the public testnet |
| Crocodile (CROC) | Renamed to Cocodril (CCDL) before the public testnet |
| Cocodril (CCDL) | Renamed to DAiLEØN (DLON) before the public testnet |
| DAiLEØN (DLON) | Renamed to AuLEØN (AULN) before the public testnet |
| **AuLEØN (AULN)** | **Official** |

## Before using the name in public (checklist)
- INPI (Brazil) and the WIPO Global Brand Database: classes 9, 36 and 42; include a phonetic search (Crocodile, Crocodil, Krokodil, Crokodile).
- USPTO and EUIPO, if there is an intention to operate outside Brazil.
- Domains (.com, .org, .io, .com.br) and social media profiles.
- Crocodile is a very common English word: expect many existing uses (software, brands, games). Check prior art in classes 9, 36 and 42 and in the app stores. In English-language media "krokodil"/"crocodile" is also the nickname of a street drug: check reputation and app-store/exchange policy risk.
- GitHub, CoinMarketCap, CoinGecko and CoinPaprika: name Crocodile and symbol CROC (check for ticker clashes).
- Reputation lookup: the name in security tools (antivirus, DNS/URL filters).
- Review by an intellectual property lawyer.

## If you want another name
`python scripts/rename_project.py --new-name Other --new-symbol OTH` (the script detects the current name, renames the package
and the contents; run the tests afterwards). Changing the symbol changes addresses and signatures: it is only safe before a public network exists.
