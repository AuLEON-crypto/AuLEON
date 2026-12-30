"""Browser end-to-end of the PWA (Chromium headless) against a REAL local testnet.

    python test/ui_e2e.py <node-api> <miner-wallet.json> <repo-root> [screenshots-dir]

Serves dist/ on http://127.0.0.1:8099 (a secure context, so WebCrypto works) and drives the real UI.
"""
import functools, http.server, os, re, subprocess, sys, threading, time
from playwright.sync_api import sync_playwright, expect

API, MINER, REPO = sys.argv[1:4]
SHOTS = sys.argv[4] if len(sys.argv) > 4 else None
DIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dist")
PW = "correct horse battery"


def cli(*args):
    env = {**os.environ, "PYTHONPATH": REPO, "AULEON_WALLET_PASSWORD": "devnet-only-password"}
    return subprocess.run([sys.executable, "-m", "auleon.cli", "--node", API, "--wallet", MINER, *args],
                          cwd=REPO, env=env, capture_output=True, text=True)


def fund(addr, amount):
    for _ in range(60):
        r = cli("send", addr, amount)
        if r.returncode == 0:
            return re.search(r"sent: (\w+)", r.stdout).group(1)
        if not re.search(r"insufficient|request limit", r.stderr):
            raise RuntimeError(r.stderr)
        time.sleep(2)
    raise RuntimeError("could not fund")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8099), functools.partial(Quiet, directory=DIST))
threading.Thread(target=srv.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:8099/"
errors = []


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))


def create_wallet(page):
    page.goto(URL)
    page.get_by_role("button", name="Create wallet").click()
    page.get_by_label("Password (encrypts the key on this device)").fill(PW)
    page.get_by_label("Repeat password").fill(PW)
    page.get_by_role("button", name="Create", exact=True).click()
    key = page.locator("code.key").inner_text()
    assert re.fullmatch(r"aulnk1(-[a-z2-7]{4}){14}-[a-z2-7]{2}", key), key
    # wrong confirmation is refused
    page.get_by_label("To confirm, type group #3").fill("zzzz")
    page.get_by_label("I wrote the key down in a safe place").check()
    page.get_by_role("button", name="Continue").click()
    expect(page.locator(".toast")).to_contain_text("does not match")
    page.get_by_label("To confirm, type group #3").fill(key.split("-")[3])
    page.get_by_role("button", name="Continue").click()
    return key


with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(viewport={"width": 420, "height": 860}, permissions=[])
    page = ctx.new_page()
    page.on("console", lambda m: errors.append(m.text) if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: errors.append(str(e)))

    print("1. create wallet + backup confirmation")
    shot(ctx.new_page(), "x") if False else None
    page.goto(URL); shot(page, "01-welcome")
    key = create_wallet(page)
    node_input = page.get_by_label("Node (API)")
    node_input.fill(API)
    page.get_by_role("button", name="Use this node").click()
    expect(page.locator(".amount")).to_contain_text("0.00000000 AULN", timeout=60000)
    shot(page, "02-home-empty")

    print("2. receive: QR + address")
    page.get_by_role("button", name="Receive").click()
    addr = page.locator(".sheet code.mono").inner_text()
    assert re.fullmatch(r"auln3[a-z2-7]{58}", addr), addr
    assert page.locator(".sheet canvas").count() == 1
    page.get_by_label("Request an amount (optional)").fill("1.5")
    shot(page, "03-receive")
    page.get_by_role("button", name="Close").click()

    print("3. fund from the Python miner and refresh")
    dest = ""
    for _ in range(30):                           # the node rate-limits the CLI while the page polls: ask for it BEFORE the browser starts hammering
        r = cli("address")
        dest = r.stdout.strip()
        if dest.startswith("auln3"):
            break
        time.sleep(2)
    assert dest.startswith("auln3"), f"could not get the miner address: {r.stderr[-300:]}"
    fund(addr, "2")
    for _ in range(60):
        page.get_by_role("button", name="Refresh").click()
        time.sleep(1.5)
        if "2.00000000" in page.locator(".amount").inner_text():
            break
    expect(page.locator(".amount")).to_contain_text("2.00000000 AULN")
    shot(page, "04-funded")

    print("4. send 0.5 to the miner: review, confirm, activity, confirmations")
    page.get_by_role("button", name="Send", exact=True).click()
    page.get_by_label("To", exact=True).fill("auln3notanaddress")
    page.get_by_label("Amount in AULN").fill("0.5")
    page.get_by_role("button", name="Review").click()
    expect(page.locator(".toast")).to_contain_text("Invalid destination")
    page.get_by_label("To", exact=True).fill(dest)
    page.get_by_label("Amount in AULN").fill("0.123456789")
    page.get_by_role("button", name="Review").click()
    expect(page.locator(".toast")).to_contain_text("Invalid amount")
    page.get_by_label("Amount in AULN").fill("0.5")
    page.get_by_role("button", name="Review").click()
    # v3: the fee is size-based (an ML-DSA transfer is ~7.9 KB, min_fee_per_byte = 1), so read it instead of hard-coding it
    sheet = page.locator(".sheet").inner_text()
    fee_units = round(float(re.search(r"Fee: (\d+\.\d{8}) AULN", sheet).group(1)) * 10**8)
    total_units = round(float(re.search(r"Total: (\d+\.\d{8}) AULN", sheet).group(1)) * 10**8)
    assert 5_000 <= fee_units <= 20_000, fee_units
    assert total_units == 50_000_000 + fee_units, (total_units, fee_units)
    shot(page, "05-review")
    page.get_by_role("button", name="Send", exact=True).last.click()
    expect(page.locator(".list li").first).to_contain_text("−0.50000000 AULN", timeout=30000)
    for _ in range(60):
        if "confirmed" in page.locator(".list li").first.inner_text() or re.search(r"\d confirmation", page.locator(".list li").first.inner_text()):
            break
        time.sleep(1)
        page.get_by_role("button", name="Refresh").click()
    assert re.search(r"confirmation|confirmed", page.locator(".list li").first.inner_text()), page.locator(".list li").first.inner_text()
    shot(page, "06-activity")

    print("5. lock / wrong password / unlock; state survives a reload")
    page.get_by_role("button", name="Lock").click()
    page.get_by_label("Password").fill("not the password")
    page.get_by_role("button", name="Unlock").click()
    expect(page.locator(".toast")).to_contain_text("wrong password")
    page.reload()
    page.get_by_label("Password").fill(PW)
    page.get_by_role("button", name="Unlock").click()
    expect(page.locator(".amount")).to_contain_text("AULN", timeout=60000)
    expect(page.locator(".list li").first).to_contain_text("−0.50000000")
    assert key not in page.content() and key not in (page.evaluate("JSON.stringify(localStorage)")), "recovery key must never be stored/rendered while unlocked"

    print("6. show recovery key needs the password and matches")
    page.get_by_role("button", name="Show recovery key").click()
    page.get_by_label("Password").fill(PW)
    page.get_by_role("button", name="Continue").click()
    assert page.locator(".sheet code.key").inner_text() == key
    page.get_by_role("button", name="Close").click()

    print("7. XSS probe: hostile node-controlled text is rendered as text")
    page.evaluate("localStorage.setItem('auln.history', JSON.stringify([{txid:'a'.repeat(64), to:'<img src=x onerror=window.__pwn=1>', amount:'1', fee:'1', time: Date.now()}]))")
    page.reload(); page.get_by_label("Password").fill(PW); page.get_by_role("button", name="Unlock").click()
    expect(page.locator(".list li").first).to_contain_text("<img src=x", timeout=60000)
    assert page.evaluate("window.__pwn") is None

    print("8. restore in a brand-new browser profile from the recovery key")
    ctx2 = browser.new_context(viewport={"width": 420, "height": 860}); p2 = ctx2.new_page()
    p2.on("pageerror", lambda e: errors.append(str(e)))
    p2.goto(URL)
    p2.get_by_label("Node (API)").fill(API); p2.get_by_role("button", name="Use this node").click()
    p2.get_by_role("button", name="Restore with recovery key").click()
    p2.get_by_label("Recovery key").fill(key[:-1] + ("a" if key[-1] != "a" else "b"))          # typo
    p2.get_by_label("Password (encrypts the key on this device)").fill(PW); p2.get_by_label("Repeat password").fill(PW)
    p2.get_by_role("button", name="Restore").click()
    expect(p2.locator(".toast")).to_contain_text("invalid recovery key")
    p2.get_by_label("Recovery key").fill(key.upper())
    p2.get_by_role("button", name="Restore").click()
    expect(p2.locator(".amount")).not_to_have_text("…", timeout=60000)
    bal = p2.locator(".amount").inner_text()
    assert bal == page.locator(".amount").inner_text() or "1.4" in bal, bal

    print("9. delete wallet")
    page.get_by_role("button", name="Delete wallet from this device").click()
    page.get_by_label("Type DELETE").fill("DELETE")
    page.get_by_role("button", name="Delete", exact=True).click()
    expect(page.get_by_role("button", name="Create wallet")).to_be_visible()
    assert page.evaluate("Object.keys(localStorage).filter(k=>k.startsWith('auln.keystore')).length") == 0

    browser.close()

real_errors = [e for e in errors if "favicon" not in e and "Failed to load resource" not in e]
assert not real_errors, real_errors
print("\nUI E2E OK")
