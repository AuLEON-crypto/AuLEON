#!/usr/bin/env python3
"""Pre-launch / release consistency check (static checks only).

Exits 1 if anything that objectively BLOCKS publication is still present:
  * placeholder URLs, `.invalid` domains or unfilled `<PLACEHOLDER>` tokens in public metadata/docs;
  * missing required project metadata (version, authors, license, project.urls) or inconsistent versions across
    Python, web wallet, Android wallet, changelog, README, release checklist and whitepaper;
  * missing required documentation or missing rebuilt web-wallet artifacts/CSP hardening;
  * forgotten temporary files (e.g. `sedXXXXXX` leftovers, `*.orig`, `*.bak`, `__pycache__`);
  * missing mainnet genesis draft bundle files, missing/invalid SHA-256 checksums or a manifest/hash mismatch;
  * stale statements that contradict the current implementation or release status.

This script is a static consistency check. It does NOT run the test suites, the web build or Android tests, and a
passing result must not be read as proof that those were executed.

Usage: python scripts/prelaunch_check.py
"""
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
problems = []
notes = []


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


# 1. required files / documentation
REQUIRED = [
    "README.md", "CHANGELOG.md", "SECURITY.md", "LICENSE", "NOTICE", "pyproject.toml", "seeds.txt",
    "requirements.txt", "auleon/__init__.py", "tests/test_audit_regressions.py", "tests/test_release.py",
    "tests/test_bootstrap.py", "auleon/network/discovery.py",
    "web-wallet/src/core/discover.js", "web-wallet/test/discover.test.mjs",
    "docs/protocol.md", "docs/offline-payments.md", "docs/offline-chained-payments.md",
    "docs/security-assumptions.md", "docs/release-checklist.md", "docs/testnet.md",
    "docs/running-a-node.md", "docs/architecture.md", "docs/pq-migration.md", "docs/whitepaper.tex",
    "web-wallet/package.json", "web-wallet/package-lock.json", "web-wallet/dist/index.html", "web-wallet/dist/app.js",
    "android-wallet/README.md", "android-wallet/app/src/main/AndroidManifest.xml",
    "android-wallet/app/build.gradle.kts",
    ".github/workflows/python.yml", ".github/workflows/web-wallet.yml", ".github/workflows/android.yml",
    "release/mainnet-genesis-draft/genesis.json", "release/mainnet-genesis-draft/testnet.json",
    "release/mainnet-genesis-draft/seeds.txt", "release/mainnet-genesis-draft/SHA256SUMS",
    "release/mainnet-genesis-draft/GENESIS_HASH.txt", "release/mainnet-genesis-draft/README.md",
    "auleon/networks/registry.py", "auleon/networks/selection.py", "auleon/networks/__main__.py",
    "auleon/networks/data/mainnet/genesis.json", "auleon/networks/data/testnet/genesis.json",
    "auleon/networks/data/mainnet/manifest.json", "auleon/networks/data/testnet/manifest.json",
    "docs/networks.md", "tests/test_networks.py",
    "auleon/blockchain/consensus_rules.py", "tests/test_timestamps.py",
    "docs/peer-discovery.md", "tests/test_peer_discovery.py",
    "tests/test_p2p_sync.py", "tests/test_ipv6.py",
    "auleon/network/nat.py", "auleon/network/relay.py", "auleon/network/bootstrap.py",
    "auleon/tools/relay_server.py", "auleon/tools/bootstrap_server.py", "auleon/tools/netdiag.py",
    "tests/test_connectivity.py", "tests/test_audit_evolutions.py", "docs/connectivity.md",
    "docs/whitepaper-changelog.md", "docs/auleon-logo.png", "docs/AuLEON.png",
]
for rel in REQUIRED:
    p = ROOT / rel
    if not p.exists() or p.stat().st_size == 0:
        problems.append(f"missing required file: {rel}")

# 2. placeholder URLs / .invalid domains in public-facing metadata and docs
PUBLIC_FILES = ["README.md", "CHANGELOG.md", "SECURITY.md", "NOTICE", "pyproject.toml"]
PUBLIC_FILES += [str(p.relative_to(ROOT)) for p in sorted((ROOT / "docs").glob("*.md"))]
PUBLIC_FILES += [str(p.relative_to(ROOT)) for p in sorted((ROOT / "docs").glob("*.tex"))]
PUBLIC_FILES += [str(p.relative_to(ROOT)) for p in sorted((ROOT / "auleon").rglob("*.py"))]
INVALID_RE = re.compile(r"\b[a-z0-9][a-z0-9.-]*\.invalid\b", re.I)
for rel in PUBLIC_FILES:
    if not (ROOT / rel).exists():
        continue
    text = read(rel)
    for m in sorted(set(INVALID_RE.findall(text))):
        problems.append(f"{rel}: placeholder/.invalid domain '{m}'")

# 3. unfilled placeholder tokens in key metadata files
PLACEHOLDER_RE = re.compile(r"<[A-Z][A-Z0-9_]{4,}>")
for rel in ("SECURITY.md", "pyproject.toml", "README.md", "NOTICE"):
    text = read(rel)
    for m in sorted(set(PLACEHOLDER_RE.findall(text))):
        problems.append(f"{rel}: unfilled placeholder {m}")
    if "MUST be filled" in text or "MAINTAINER ACTION REQUIRED" in text:
        problems.append(f"{rel}: still contains a maintainer/placeholder action note")

# 4. SECURITY.md must point to a real reporting channel
sec = read("SECURITY.md")
if not re.search(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security", sec) and not re.search(r"mailto:[^>\s]+", sec):
    problems.append("SECURITY.md: no concrete private reporting channel (GitHub security advisory URL or mailto)")

# 5. pyproject metadata and cross-project version consistency
pp = read("pyproject.toml")
if "[project.urls]" not in pp:
    problems.append("pyproject.toml: [project.urls] (homepage, source, issues, security) is missing")
else:
    urls = pp.split("[project.urls]", 1)[1].split("\n[", 1)[0]
    for key in ("Homepage", "Source", "Issues", "Security"):
        if not re.search(rf"^{key}\s*=\s*\"https?://[^\"]+\"", urls, re.M):
            problems.append(f"pyproject.toml: [project.urls].{key} is missing or not an http(s) URL")
if not re.search(r"^authors\s*=", pp, re.M):
    problems.append("pyproject.toml: authors/maintainers are missing")
if not re.search(r"^license\s*=", pp, re.M):
    problems.append("pyproject.toml: license is missing")
if "Apache-2.0" not in pp:
    problems.append("pyproject.toml: license is not declared as Apache-2.0")

v_init = re.search(r'__version__\s*=\s*"([^"]+)"', read("auleon/__init__.py")).group(1)
v_proj = re.search(r'^version\s*=\s*"([^"]+)"', pp, re.M).group(1)
changelog = read("CHANGELOG.md")
if v_init != v_proj:
    problems.append(f"version differs: auleon/__init__.py={v_init} vs pyproject.toml={v_proj}")
if not re.search(rf"^## {re.escape(v_init)}\b", changelog, re.M):
    problems.append(f"CHANGELOG.md has no section for the current version {v_init}")
if "## Unreleased" not in changelog:
    problems.append("CHANGELOG.md has no '## Unreleased' section for pending changes")

# web wallet version
try:
    pkg = json.loads(read("web-wallet/package.json"))
    if pkg.get("version") != v_init:
        problems.append(f"web-wallet/package.json version {pkg.get('version')!r} != {v_init!r}")
    lock = json.loads(read("web-wallet/package-lock.json"))
    if lock.get("version") != v_init or lock.get("packages", {}).get("", {}).get("version") != v_init:
        problems.append(f"web-wallet/package-lock.json version != {v_init!r}")
except Exception as e:
    problems.append(f"web-wallet version metadata unreadable: {e}")

# android wallet version
m = re.search(r'versionName\s*=\s*"([^"]+)"', read("android-wallet/app/build.gradle.kts"))
if not m or m.group(1) != v_init:
    problems.append(f"android-wallet versionName {m.group(1) if m else None!r} != {v_init!r}")

# docs must state the current version where they state a release version
if f"Current release: **{v_init}" not in read("README.md"):
    problems.append(f"README.md: 'Current release' does not state {v_init}")
if f"Release checklist — AuLEØN {v_init}" not in read("docs/release-checklist.md"):
    problems.append(f"docs/release-checklist.md: title does not state {v_init}")
if f"v{v_init}" not in read("web-wallet/README.md"):
    problems.append(f"web-wallet/README.md: does not state v{v_init}")
if f"v{v_init}" not in read("android-wallet/README.md"):
    problems.append(f"android-wallet/README.md: does not state v{v_init}")
wp = read("docs/whitepaper.tex") if (ROOT / "docs/whitepaper.tex").exists() else ""
if wp and f"Reference implementation {v_init}" not in wp:
    problems.append(f"docs/whitepaper.tex: reference implementation version is not {v_init}")

# 6. LICENSE / NOTICE sanity
if "Apache License" not in read("LICENSE") or "Version 2.0" not in read("LICENSE"):
    problems.append("LICENSE does not look like the Apache License 2.0")
if not read("NOTICE").strip():
    problems.append("NOTICE is empty")

# 7. web wallet rebuilt with hardening
idx = read("web-wallet/dist/index.html")
if "frame-ancestors 'none'" not in idx:
    problems.append("web-wallet/dist/index.html: CSP missing frame-ancestors 'none' (rebuild dist/)")
if "Content-Security-Policy" not in idx:
    problems.append("web-wallet/dist/index.html: CSP meta tag missing")

# 8. forgotten temporary files / leftovers
TEMP_NAME_RE = re.compile(r"^(sed[A-Za-z0-9]{6,}|[A-Za-z0-9_.-]+\.(orig|bak|tmp|swp|swo))$")
SKIP_DIRS = {".git"}
for p in sorted(ROOT.rglob("*")):
    rel = p.relative_to(ROOT)
    if any(part in SKIP_DIRS for part in rel.parts):
        continue
    if p.is_dir():
        if p.name in ("__pycache__", ".pytest_cache", "node_modules") or p.name.startswith("pytest-cache-files-"):
            problems.append(f"temporary directory left in tree: {rel}")
        continue
    if TEMP_NAME_RE.match(p.name) or p.name.endswith("~") or p.name in (".DS_Store", "Thumbs.db") \
            or ".conflict-" in p.name:
        problems.append(f"temporary/leftover file in tree: {rel}")
    if p.suffix in (".pyc", ".pyo"):
        problems.append(f"compiled bytecode left in tree: {rel}")

# 9. mainnet genesis draft bundle: files, checksums, manifest and genesis hash consistency
bundle = ROOT / "release/mainnet-genesis-draft"
if bundle.is_dir():
    sums_path = bundle / "SHA256SUMS"
    if sums_path.exists():
        listed = {}
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            digest, sep, fname = line.partition("  ")
            if not sep or not fname:
                problems.append(f"release/mainnet-genesis-draft/SHA256SUMS: malformed line {line!r}")
                continue
            listed[fname] = digest
            fp = bundle / fname
            if not fp.exists():
                problems.append(f"release/mainnet-genesis-draft/SHA256SUMS lists missing file {fname}")
            elif sha256_file(fp) != digest:
                problems.append(f"release/mainnet-genesis-draft: checksum mismatch for {fname}")
        for needed in ("genesis.json", "testnet.json", "seeds.txt"):
            if needed not in listed:
                problems.append(f"release/mainnet-genesis-draft/SHA256SUMS: missing entry for {needed}")
    else:
        problems.append("release/mainnet-genesis-draft/SHA256SUMS is missing")
    try:
        sys.path.insert(0, str(ROOT))
        from auleon.blockchain.genesis import build_genesis_block, load_genesis_config  # noqa: E402
        cfg = load_genesis_config(str(bundle / "genesis.json"))
        block = build_genesis_block(cfg)
        manifest = json.loads((bundle / "testnet.json").read_text(encoding="utf-8"))
        if manifest.get("chain_id") != cfg.params.chain_id or manifest.get("genesis_block_hash") != block.hash:
            problems.append("release/mainnet-genesis-draft: manifest does not match genesis.json")
        if manifest.get("software_version") != v_init:
            problems.append(f"release/mainnet-genesis-draft: manifest software_version != {v_init}")
        if cfg.allocations or cfg.params.authorities or cfg.params.consensus != "pow":
            problems.append("release/mainnet-genesis-draft: not a fair-launch PoW genesis (allocations/authorities present)")
        if cfg.params.max_supply != 10**16:
            problems.append("release/mainnet-genesis-draft: max_supply differs from 100,000,000 AULN")
        ghash_path = bundle / "GENESIS_HASH.txt"
        if ghash_path.exists() and ghash_path.read_text(encoding="utf-8").strip() != block.hash:
            problems.append("release/mainnet-genesis-draft/GENESIS_HASH.txt does not match the computed genesis block hash")
        seeds = [l.strip() for l in (bundle / "seeds.txt").read_text(encoding="utf-8").splitlines()
                 if l.strip() and not l.strip().startswith("#")]
        if not seeds:
            notes.append("release/mainnet-genesis-draft/seeds.txt has no seed entries (intentional draft; add real operator seeds before publication)")
    except Exception as e:
        problems.append(f"release/mainnet-genesis-draft: could not verify genesis ({e})")

# 10. stale statements that contradict the current implementation or release status
STALE = [
    ("README.md", "Current release: **0.3.1"),
    ("README.md", "the APK was not built or run on a device in this verification environment"),
    ("docs/release-checklist.md", "# Release checklist — AuLEØN 0.3.1"),
    ("docs/release-checklist.md", "0.3.1 is a **testnet** release"),
    ("docs/release-checklist.md", "<SECURITY_CONTACT_EMAIL>"),
    ("docs/testnet.md", "web wallet has no vault/offline screens yet"),
    ("docs/testnet.md", "has not been compiled or run on a device by its author yet"),
    ("docs/test-plan.md", "has not been compiled yet"),
    ("web-wallet/README.md", "# AuLEØN Web Wallet (PWA) — v0.1 testnet"),
    ("web-wallet/README.md", "The API answers with CORS `*`"),
    ("web-wallet/README.md", "default PoW verification therefore uses `pow_limit`"),
    ("android-wallet/README.md", "# AuLEØN Wallet (Android) — v0.3.1 testnet"),
    ("android-wallet/README.md", "never been run on a device"),
    ("docs/whitepaper.tex", "reference implementation 0.1.1"),
    ("docs/whitepaper.tex", "Reference implementation 0.1.1"),
    ("docs/whitepaper.tex", "public testnet phase has been completed"),
    ("docs/whitepaper.tex", "The public testnet phase is complete"),
    ("docs/whitepaper.tex", "\\textbf{Ready to launch}"),
    ("docs/whitepaper.tex", "The complete test suites are run in continuous integration"),
    ("docs/whitepaper.tex", "Gradle/APK build, real-device testing"),
    ("SECURITY.md", "auleon.invalid"),
]
for rel, phrase in STALE:
    if (ROOT / rel).exists() and phrase in read(rel):
        problems.append(f"{rel}: stale statement still present: {phrase!r}")

if wp:
    for required_phrase in ("not been launched", "not been externally audited"):
        if required_phrase not in wp:
            problems.append(f"docs/whitepaper.tex: must state that the project has {required_phrase}")

# 11. no obvious committed private keys / wallet files in the tree
for pat in ("*.key.json", "wallet.json", "*.pem"):
    for p in ROOT.rglob(pat):
        rel = str(p.relative_to(ROOT))
        if rel.startswith(("android-wallet/", "web-wallet/", "docs/")) and p.suffix == ".pem":
            continue
        problems.append(f"suspicious key/secret file in the tree: {rel}")

for n in notes:
    print("NOTE:", n)
if problems:
    print("NOT ready to publish:")
    for p in problems:
        print("  -", p)
    sys.exit(1)
print("OK: static release checks passed.")
print("Note: this script does not run tests, builds or Android checks; run those separately and report their results.")
