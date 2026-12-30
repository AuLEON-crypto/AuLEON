"""Testnet faucet: gives a small amount of test AULN to an address, with per-address and per-IP limits.

    AULEON_WALLET_PASSWORD=... python -m auleon.tools.faucet --node http://127.0.0.1:8080 --wallet faucet.wallet.json \
        --amount 10 --listen 127.0.0.1:8090 [--cooldown-hours 24] [--per-ip-per-day 5] [--state faucet-state.json]

    GET  /api/faucet                 -> {"symbol", "amount", "cooldown_seconds", "address", "balance", "chain_id"}
    POST /api/faucet {"address": "auln3..."} -> {"txid", "amount"}   (429 when a limit is hit, 503 when the faucet is dry)

Run it behind a TLS reverse proxy (docs/testnet.md) and pass --trust-proxy only then. Fund its wallet by mining to its address:
every block reward is a separate coin, and the faucet spends ONE coin per drip, so a few dozen coins serve a few dozen drips per
block interval. A drip scans ~25 addresses through the node API, so point the faucet at ITS OWN node (e.g. started with --api-rate 100000), not at a
public one. Testnet coins have no value: the limits exist to keep one person from draining it, not to protect money.
"""
import argparse
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..cli import RemoteChain, api
from ..crypto.address import is_valid_address
from ..errors import InsufficientFunds, AuleonError
from ..units import format_units, to_units
from ..wallet.hd import HDWallet
from ..wallet.transaction_builder import build_payment
from ..wallet.wallet import Wallet

_IP = re.compile(r"^[0-9a-fA-F:.]{2,45}$")


class FaucetError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code, self.msg = code, msg


class Faucet:
    def __init__(self, node: str, hd: HDWallet, amount: int, *, cooldown: float = 86400, per_ip_per_day: int = 5,
                 state_path: str | None = None, clock=time.time, call=api, reserve_seconds: float = 1800):
        self.node, self.hd, self.amount = node, hd, amount
        self.cooldown, self.per_ip, self.clock, self.call = cooldown, per_ip_per_day, clock, call
        self.reserve_seconds = reserve_seconds
        self.state_path = state_path
        self.lock = threading.Lock()
        self.by_address: dict = {}
        self.by_ip: dict = {}
        self.reserved: dict = {}                    # outpoint -> time reserved (coins spent by a drip not yet confirmed)
        if state_path and os.path.exists(state_path):
            d = json.load(open(state_path))
            self.by_address, self.by_ip = d.get("by_address", {}), d.get("by_ip", {})

    def _save(self):
        if self.state_path:
            tmp = self.state_path + ".tmp"
            with open(tmp, "w") as f:
                json.dump({"by_address": self.by_address, "by_ip": self.by_ip}, f)
            os.replace(tmp, self.state_path)

    def info(self) -> dict:
        chain = RemoteChain(self.node)
        self.hd.discover(chain)
        return {"symbol": chain.params.symbol, "amount": self.amount, "amount_display": format_units(self.amount),
                "cooldown_seconds": int(self.cooldown), "address": self.hd.address(0), "chain_id": chain.params.chain_id,
                "balance": self.hd.balance(chain)}

    def drip(self, address: str, ip: str = "?") -> dict:
        if not is_valid_address(address):
            raise FaucetError(400, "invalid address")
        now = self.clock()
        with self.lock:
            last = self.by_address.get(address)
            if last is not None and now - last < self.cooldown:
                raise FaucetError(429, f"this address already received coins; try again in {int(self.cooldown - (now - last))}s")
            recent = [t for t in self.by_ip.get(ip, []) if now - t < 86400]
            if len(recent) >= self.per_ip:
                raise FaucetError(429, "daily limit reached for your network address")
            chain = RemoteChain(self.node)
            self.hd.discover(chain)
            self.reserved = {op: t for op, t in self.reserved.items() if now - t < self.reserve_seconds}
            free = [(op, out) for op, out in self.hd.utxos(chain) if f"{op[0]}:{op[1]}" not in self.reserved]
            fee = chain.params.min_fee
            fits = sorted((c for c in free if c[1].value >= self.amount + 20 * fee), key=lambda c: c[1].value)
            if not fits:
                raise FaucetError(503, "the faucet has no spendable coin right now; try again after the next block")
            coin = fits[0]
            signers = {self.hd.address(i): self.hd.keypair(i) for i in range(self.hd.next_index + 20)}
            idx = self.hd.next_index
            while chain.address_seen(self.hd.address(idx)):
                idx += 1
            try:
                tx = build_payment(signers, [coin], address, self.amount, self.hd.address(idx), chain.params.chain_id,
                                   None, chain.params)
            except InsufficientFunds:
                raise FaucetError(503, "the faucet is empty") from None
            try:
                txid = self.call(self.node, "/api/tx", tx.to_dict())["txid"]
            except AuleonError as e:
                raise FaucetError(502, f"the node rejected the transaction: {e}") from None
            self.reserved[f"{coin[0][0]}:{coin[0][1]}"] = now
            self.by_address[address] = now
            self.by_ip[ip] = recent + [now]
            if len(self.by_ip) > 20000:
                self.by_ip = {k: [t for t in v if now - t < 86400] for k, v in self.by_ip.items()}
                self.by_ip = {k: v for k, v in self.by_ip.items() if v}
            self._save()
        return {"txid": txid, "amount": self.amount}


def make_handler(faucet: Faucet, trust_proxy: bool = False):
    class H(BaseHTTPRequestHandler):
        server_version = "auleon-faucet"

        def _client_ip(self):
            if trust_proxy:
                x = self.headers.get("X-Forwarded-For", "").split(",")[-1].strip()
                if x and _IP.match(x):
                    return x
            return self.client_address[0]

        def _reply(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            for k, v in (("Content-Type", "application/json"), ("Content-Length", str(len(raw))),
                         ("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Headers", "content-type"),
                         ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self):
            self._reply(204, {})

        def do_GET(self):
            if self.path.split("?")[0] != "/api/faucet":
                return self._reply(404, {"error": "unknown route"})
            try:
                self._reply(200, faucet.info())
            except Exception as e:
                self._reply(502, {"error": f"node unreachable: {type(e).__name__}"})

        def do_POST(self):
            if self.path.split("?")[0] != "/api/faucet":
                return self._reply(404, {"error": "unknown route"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if not 0 < n <= 1024:
                    return self._reply(413, {"error": "body must be 1..1024 bytes"})
                addr = json.loads(self.rfile.read(n)).get("address")
                if not isinstance(addr, str):
                    raise ValueError
            except (ValueError, AttributeError):
                return self._reply(400, {"error": "expected JSON {\"address\": \"auln3...\"}"})
            try:
                self._reply(200, faucet.drip(addr, self._client_ip()))
            except FaucetError as e:
                self._reply(e.code, {"error": e.msg})
            except Exception as e:
                self._reply(500, {"error": f"internal error ({type(e).__name__})"})

        def log_message(self, fmt, *args):
            sys.stderr.write("faucet: %s %s\n" % (self._client_ip(), fmt % args))
    return H


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--node", required=True); ap.add_argument("--wallet", required=True)
    ap.add_argument("--amount", default="10", help="AULN per drip"); ap.add_argument("--listen", default="127.0.0.1:8090")
    ap.add_argument("--cooldown-hours", type=float, default=24); ap.add_argument("--per-ip-per-day", type=int, default=5)
    ap.add_argument("--state", default="faucet-state.json"); ap.add_argument("--trust-proxy", action="store_true")
    a = ap.parse_args(argv)
    pw = os.environ.get("AULEON_WALLET_PASSWORD")
    if not pw:
        print("error: set AULEON_WALLET_PASSWORD", file=sys.stderr)
        return 2
    hd = HDWallet.from_wallet(Wallet.load(a.wallet, pw))
    f = Faucet(a.node, hd, to_units(a.amount), cooldown=a.cooldown_hours * 3600, per_ip_per_day=a.per_ip_per_day,
               state_path=a.state)
    host, _, port = a.listen.rpartition(":")
    srv = ThreadingHTTPServer((host or "127.0.0.1", int(port)), make_handler(f, a.trust_proxy))
    print(f"faucet listening on {a.listen}, {a.amount} AULN per drip, funded from {hd.address(0)}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
