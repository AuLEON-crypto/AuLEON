#!/usr/bin/env python3
"""Pre-launch check: exits 1 if anything that BLOCKS publication is still unfilled.
Usage: python scripts/prelaunch_check.py"""
import pathlib, re, sys
root = pathlib.Path(__file__).resolve().parent.parent
problems = []

sec = (root / "SECURITY.md").read_text(encoding="utf-8")
for ph in re.findall(r"<[A-Z_]{6,}>", sec):
    problems.append(f"SECURITY.md still has the placeholder {ph}")

pp = (root / "pyproject.toml").read_text(encoding="utf-8")
if "[project.urls]" not in pp:
    problems.append("pyproject.toml: [project.urls] (homepage, source, issues, security) is missing")
if not re.search(r"^authors\s*=", pp, re.M):
    problems.append("pyproject.toml: authors/maintainers are missing")

v_init = re.search(r'__version__\s*=\s*"([^"]+)"', (root / "auleon/__init__.py").read_text()).group(1)
v_proj = re.search(r'^version\s*=\s*"([^"]+)"', pp, re.M).group(1)
if v_init != v_proj or f"## {v_init}" not in (root / "CHANGELOG.md").read_text(encoding="utf-8"):
    problems.append("version differs between auleon/__init__.py, pyproject.toml and CHANGELOG.md")

if problems:
    print("NOT ready to publish:")
    for p in problems: print("  -", p)
    sys.exit(1)
print("OK: nothing blocks publication from this check.")
