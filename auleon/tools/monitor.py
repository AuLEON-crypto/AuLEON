"""Monitors AuLEØN nodes through their HTTP API: reachability, network identity, height lag, forks, peers, stalled chain.

    python -m auleon.tools.monitor --node https://a.example.org --node http://10.0.0.2:8080 \
        [--expect-chain-id ID] [--expect-genesis HASH] [--max-lag 3] [--watch 30] [--json]

Exit code: 0 = healthy, 1 = at least one alert, 2 = no node answered. Read-only: it only issues GET requests.
"""
import argparse
import json
import os
import ssl
import sys
import time
import urllib.request
from dataclasses import dataclass, field


@dataclass
class NodeReport:
    url: str
    ok: bool = False
    error: str = ""
    latency_ms: int = 0
    status: dict = field(default_factory=dict)
    genesis: str = ""


def _get(url: str, timeout: float, ctx=None):
    t = time.time()
    with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "application/json"}), timeout=timeout,
                                context=ctx) as r:
        body = json.load(r)
    return body, int((time.time() - t) * 1000)


def poll(urls, timeout: float = 8.0, ca_file: str | None = None, fetch=_get) -> list:
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else None
    out = []
    for u in urls:
        rep = NodeReport(u.rstrip("/"))
        try:
            rep.status, rep.latency_ms = fetch(rep.url + "/api/status", timeout, ctx)
            rep.genesis = fetch(rep.url + "/api/block/0", timeout, ctx)[0]["hash"]
            rep.ok = True
        except Exception as e:
            rep.error = f"{type(e).__name__}: {str(e)[:120]}"
        out.append(rep)
    return out


def poll_relays(urls, timeout: float = 5.0, ca_file: str | None = None, fetch=_get) -> list:
    """Checks relay status endpoints (GET <url>/health or /status). Returns [(url, ok, doc, error)]."""
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else None
    out = []
    for u in urls:
        base = u.rstrip("/")
        url = base if base.endswith(("/health", "/status", "/metrics")) else base + "/health"
        try:
            doc, _ = fetch(url, timeout, ctx)
            ok = isinstance(doc, dict) and bool(doc.get("listening", doc.get("ok", False)))
            out.append((base, ok, doc if isinstance(doc, dict) else {}, "" if ok else "relay not listening"))
        except Exception as e:
            out.append((base, False, {}, f"{type(e).__name__}: {str(e)[:120]}"))
    return out


def analyze_relays(relays, *, max_waiting: int = 0, max_pairs: int = 512) -> list:
    """Alerts for relay health: unreachable, not listening, overloaded."""
    alerts = []
    for url, ok, doc, err in relays:
        if not ok:
            alerts.append(("critical", url, f"relay unhealthy: {err or 'not listening'}"))
            continue
        if max_waiting and doc.get("waiting", 0) > max_waiting:
            alerts.append(("warning", url, f"relay has {doc.get('waiting')} waiting registrations"))
        if doc.get("active_pairs", 0) >= max_pairs:
            alerts.append(("warning", url, f"relay at active-pair capacity ({doc.get('active_pairs')})"))
    return alerts


def analyze(reports, *, expect_chain_id: str = "", expect_genesis: str = "", max_lag: int = 3, min_peers: int = 1,
            stalled_for: float | None = None, last_best: tuple | None = None, now: float | None = None) -> list:
    """Returns a list of `(severity, node, message)`. `last_best=(height, timestamp)` from the previous poll detects a stalled chain."""
    alerts = []
    up = [r for r in reports if r.ok]
    for r in reports:
        if not r.ok:
            alerts.append(("critical", r.url, f"unreachable: {r.error}"))
    if not up:
        return alerts
    if expect_chain_id:
        for r in up:
            if r.status.get("chain_id") != expect_chain_id:
                alerts.append(("critical", r.url, f"wrong network: chain_id {r.status.get('chain_id')}"))
    if expect_genesis:
        for r in up:
            if r.genesis != expect_genesis:
                alerts.append(("critical", r.url, f"wrong genesis block {r.genesis[:16]}"))
    ids = {(r.status.get("chain_id"), r.genesis) for r in up}
    comparable = up
    if len(ids) > 1:
        alerts.append(("critical", "*", f"nodes disagree on the network identity ({len(ids)} different)"))
        comparable = [r for r in up if (r.status.get("chain_id"), r.genesis) == max(ids, key=lambda i: sum(
            1 for x in up if (x.status.get("chain_id"), x.genesis) == i))]
    top = max(r.status["height"] for r in comparable)
    for r in comparable:
        lag = top - r.status["height"]
        if lag > max_lag:
            alerts.append(("warning", r.url, f"{lag} blocks behind the best node (height {r.status['height']} vs {top})"))
        if r.status.get("peers", 0) < min_peers:
            alerts.append(("warning", r.url, f"only {r.status.get('peers', 0)} peer(s)"))
    # same height, different tip: a fork (or a block still propagating: only a warning)
    by_height: dict = {}
    for r in comparable:
        by_height.setdefault(r.status["height"], set()).add(r.status["tip"])
    for h, tips in by_height.items():
        if len(tips) > 1:
            alerts.append(("warning", "*", f"{len(tips)} different tips at height {h} (fork or propagation in progress)"))
    if stalled_for is not None and last_best is not None and now is not None:
        if top <= last_best[0] and now - last_best[1] >= stalled_for:
            alerts.append(("critical", "*", f"chain stalled at height {top} for {int(now - last_best[1])}s"))
    return alerts


def render(reports, alerts, relays=()) -> str:
    lines = [f"{'node':44} {'height':>8} {'peers':>5} {'mempool':>7} {'ms':>5}  tip"]
    for r in reports:
        if r.ok:
            s = r.status
            lines.append(f"{r.url:44} {s['height']:>8} {s.get('peers', 0):>5} {s.get('mempool', 0):>7} {r.latency_ms:>5}  {s['tip'][:12]}")
        else:
            lines.append(f"{r.url:44} {'DOWN':>8}  {r.error}")
    for url, ok, doc, err in relays:
        if ok:
            lines.append(f"relay {url:38} up  waiting={doc.get('waiting', 0)} pairs={doc.get('active_pairs', 0)} "
                         f"paired={doc.get('paired', 0)} uptime={doc.get('uptime', 0)}s")
        else:
            lines.append(f"relay {url:38} DOWN {err}")
    lines += [f"[{sev.upper()}] {n}: {m}" for sev, n, m in alerts] or ["all good"]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--node", action="append", default=[], help="API URL (repeatable)")
    ap.add_argument("--nodes-file", help="file with one API URL per line")
    ap.add_argument("--relay", action="append", default=[], help="relay status URL (e.g. http://10.0.0.2:8081); repeatable")
    ap.add_argument("--expect-chain-id", default=""); ap.add_argument("--expect-genesis", default="")
    ap.add_argument("--max-lag", type=int, default=3); ap.add_argument("--min-peers", type=int, default=1)
    ap.add_argument("--stalled-after", type=float, default=0, help="seconds without a new block => critical (watch mode; 0 = off)")
    ap.add_argument("--watch", type=float, default=0, help="repeat every N seconds")
    ap.add_argument("--ca-file", default=os.environ.get("AULEON_CA_FILE"))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    urls = list(a.node)
    if a.nodes_file:
        urls += [l.split("#")[0].strip() for l in open(a.nodes_file) if l.split("#")[0].strip()]
    if not urls and not a.relay:
        ap.error("give at least one --node or --relay")
    last_best, code = None, 0
    while True:
        now = time.time()
        reps = poll(urls, ca_file=a.ca_file) if urls else []
        relays = poll_relays(a.relay, ca_file=a.ca_file) if a.relay else []
        alerts = analyze(reps, expect_chain_id=a.expect_chain_id, expect_genesis=a.expect_genesis, max_lag=a.max_lag,
                         min_peers=a.min_peers, stalled_for=a.stalled_after or None, last_best=last_best, now=now)
        alerts += analyze_relays(relays)
        up = [r for r in reps if r.ok]
        relay_up = [r for r in relays if r[1]]
        if up:
            top = max(r.status["height"] for r in up)
            if last_best is None or top > last_best[0]:
                last_best = (top, now)
        code = 2 if (not up and not relay_up) else (1 if alerts else 0)
        if a.json:
            print(json.dumps({"time": int(now), "nodes": [{"url": r.url, "ok": r.ok, "error": r.error, "latency_ms": r.latency_ms,
                                                           "status": r.status} for r in reps],
                              "relays": [{"url": u, "ok": ok, "error": err, "status": doc} for u, ok, doc, err in relays],
                              "alerts": [{"severity": s, "node": n, "message": m} for s, n, m in alerts]}), flush=True)
        else:
            print(time.strftime("%Y-%m-%d %H:%M:%S ", time.gmtime(now)) + "UTC\n" + render(reps, alerts, relays), flush=True)
        if not a.watch:
            return code
        time.sleep(a.watch)


if __name__ == "__main__":
    sys.exit(main())
