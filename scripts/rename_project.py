#!/usr/bin/env python3
"""Renames the project (package directory + file contents).

Usage, from the repository root:

    python scripts/rename_project.py                      # default: Crocodile / CROC  (names with accents work: --new-name "DAiLEØN" -> package daileon, display name DAiLEØN)
    python scripts/rename_project.py --new-name Other --new-symbol OTH
    python scripts/rename_project.py --dry-run

The CURRENT name and symbol are detected automatically: the package is the directory that contains `crypto/address.py`
and the symbol comes from the address PREFIX (e.g. "croc3"). It replaces, in this order: NAME, Name, name, <sym>k1
(recovery key), <sym><version> (address prefix, e.g. croc3), SYMBOL and <sym> (signature domains "SYM-…").
It does not touch `docs/naming.md` (naming history) or this script. Run the tests afterwards.
WARNING: changing the symbol changes addresses and signatures: it is only safe while there is no public network.
"""
import argparse
import os
import re
import sys
import unicodedata

SKIP_FILES = {os.path.join("docs", "naming.md"), os.path.join("scripts", "rename_project.py")}
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "dist", "build", ".gradle"}
EXTS = (".py", ".md", ".ini", ".txt", ".toml", ".json", ".html", ".js", ".mjs", ".kt", ".kts", ".gradle", ".yml", ".yaml", ".xml",
        ".webmanifest", ".css", ".pro", ".properties", ".cfg")
SKIP_FILES.add("CHANGELOG.md")  # release history keeps the names each release shipped with


def ascii_id(text: str) -> str:
    """Lower-case ASCII identifier from a display name: ø->o, æ->ae, accents stripped (DAiLEØN -> daileon)."""
    t = text.lower().replace("ø", "o").replace("æ", "ae").replace("ß", "ss")
    t = unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode()
    if not re.fullmatch(r"[a-z][a-z0-9]*", t):
        sys.exit(f"cannot derive an ASCII identifier (letters/digits) from {text!r}")
    return t


def detect(root: str):
    for d in sorted(os.listdir(root)):
        p = os.path.join(root, d, "crypto", "address.py")
        if os.path.isfile(p):
            m = re.search(r'PREFIX\s*=\s*"([a-z]+)([0-9]+)"', open(p, encoding="utf-8").read())
            if m:
                return d, m.group(1), m.group(2)
    sys.exit("could not find the package (directory with crypto/address.py)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--new-name", default="Crocodile")
    ap.add_argument("--new-symbol", default="CROC")
    ap.add_argument("--old-display", default=None, help="current display name when it differs from the capitalised package name (e.g. \"DAiLEØN\" for package daileon)")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    root = os.getcwd()
    old_pkg, old_sym, ver = detect(root)
    new_pkg, new_sym = ascii_id(a.new_name), ascii_id(a.new_symbol)  # ASCII identifiers (display name keeps its accents, e.g. DAiLEØN)
    if (old_pkg, old_sym) == (new_pkg, new_sym):
        sys.exit("nothing to do: the project already uses that name and symbol")
    cap_old = old_pkg.capitalize()
    disp_old = a.old_display or cap_old
    cap_re = re.compile(r"(?<![A-Za-z0-9_])(?:" + "|".join(re.escape(x) for x in {cap_old, disp_old}) + r")(?![A-Za-z0-9_])")
    pairs = [(old_pkg.upper(), new_pkg.upper()), (cap_old, new_pkg.capitalize()), (old_pkg, new_pkg),
             (old_sym + "k1", new_sym + "k1"), (old_sym + ver, new_sym + ver),
             (old_sym.upper(), new_sym.upper()), (old_sym, new_sym)]
    changed = 0
    for dp, dn, files in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in files:
            path = os.path.join(dp, f)
            rel = os.path.relpath(path, root)
            if rel in SKIP_FILES or not f.endswith(EXTS):
                continue
            s = open(path, encoding="utf-8").read()
            o = s
            s = cap_re.sub(lambda m: a.new_name, s)  # standalone "Name" -> display name (may have accents); inside identifiers (NameError) the ASCII form is used below
            for old, new in pairs:
                s = s.replace(old, new)
            if s != o:
                changed += 1
                if not a.dry_run:
                    open(path, "w", encoding="utf-8").write(s)
    print(f"{old_pkg}/{old_sym.upper()} -> {new_pkg}/{new_sym.upper()}: {changed} file(s) "
          f"{'would be changed' if a.dry_run else 'changed'}")
    if not a.dry_run:
        # rename every directory / file whose name contains the old package name (python package, android br/<name>/, ...), deepest first
        n = 0
        for dp, dn, files in os.walk(root, topdown=False):
            if any(x in dp.split(os.sep) for x in SKIP_DIRS):
                continue
            for name in files + dn:
                if old_pkg in name:
                    os.rename(os.path.join(dp, name), os.path.join(dp, name.replace(old_pkg, new_pkg)))
                    n += 1
        print(f"{n} path(s) renamed ({old_pkg} -> {new_pkg})")


if __name__ == "__main__":
    main()
