"""AuLEØN node: chain + mempool + P2P + mining + API, in a single asyncio loop.

Every state mutation happens in the event loop (one thread), so there are no races.
Nonce search runs in worker threads and only reads an immutable header.
"""
import asyncio
import base64
import binascii
import os
import threading
import time

from ..blockchain.block import Block
from ..blockchain.chain import Chain, KnownBlock, OrphanBlock
from ..blockchain.genesis import GenesisConfig
from ..blockchain import txcodec
from ..blockchain.transaction import Transaction
from ..consensus.poa import ProofOfAuthority
from ..consensus.pow import ProofOfWork
from .. import __version__
from ..errors import StorageError, ValidationError
from ..logs import exc_label, noop_log
from ..network.discovery import DISCOVERY_PORT, LanDiscovery
from ..network.p2p import OUR_CAPS, P2P, PROTOCOL_VERSION
from ..network.relay import RelayServer
from ..networks import identify_network
from .mempool import Mempool
from .storage import BlockStorage

MAX_ORPHANS = 100
SYNC_REQUEST_TIMEOUT = 20               # s before an unanswered getblocks may be retried
MAX_NO_PROGRESS_BATCHES = 5             # repeated batches without progress before pausing (sync loop guard)
MAX_ORPHAN_BYTES = 8 * 1024 * 1024   # total in-memory budget for orphan blocks (AULN-006)
MINE_CHUNK = 150_000
TEMPLATE_REFRESH = 20      # s: rebuilds the template to include new transactions


def make_consensus(params):
    return ProofOfWork() if params.consensus == "pow" else ProofOfAuthority()


class Node:
    def __init__(self, genesis: GenesisConfig, datadir: str | None = None, host="127.0.0.1", port=0,
                 seeds=(), mine_to: str | None = None, max_outbound=8, max_inbound=32,
                 clock=time.time, log=noop_log, max_inbound_per_ip=8, p2p_options: dict | None = None,
                 discover: bool = True, discover_port: int = DISCOVERY_PORT, discover_interval: float = 15.0,
                 discover_targets=(), api_advertise: str | None = None, network_name: str | None = None,
                 network_source: str | None = None, network_pinned: bool = False,
                 network_status: str | None = None, network_seeds_bundled: int = 0,
                 bootstrap_urls=(), relays=(), relay_listen=None, nat_upnp: bool = False,
                 external_address: str | None = None, mempool_max_age: float | None = None):
        self.log = log
        self.clock = clock
        storage = None
        peers_file = None
        if datadir:
            os.makedirs(datadir, exist_ok=True)
            storage = BlockStorage(os.path.join(datadir, "chain.db"))
            peers_file = os.path.join(datadir, "peers.json")
        self.chain = Chain(genesis, make_consensus(genesis.params), storage=storage, clock=clock)
        self.network_name = network_name or identify_network(self.chain.params.chain_id, self.chain.genesis_block.hash)
        self.network_source = network_source or ("official" if self.network_name != "custom" else "custom")
        self.network_pinned = bool(network_pinned)
        self.network_status = network_status or ("draft" if self.network_name == "mainnet" else
                                                 "active" if self.network_name != "custom" else "custom")
        self.network_seeds_bundled = int(network_seeds_bundled)
        self.mempool = Mempool(self.chain, max_age=mempool_max_age, clock=clock)
        self.relay_listen = relay_listen
        self.relay_server = None
        p2p_kw = dict(max_per_ip=max_inbound_per_ip, bootstrap_urls=bootstrap_urls, relays=relays,
                      nat_upnp=nat_upnp, external_address=external_address)
        p2p_kw.update(p2p_options or {})
        self.p2p = P2P(self, host, port, seeds, max_outbound, max_inbound, peers_file, log, **p2p_kw)
        self.discover_enabled = discover
        self.discovery = None
        self._discover_kw = {"port": discover_port, "interval": discover_interval, "targets": discover_targets,
                             "api_advertise": api_advertise}
        self.mine_to = mine_to
        self.mining = False
        self._orphans: dict[str, Block] = {}
        self._orphan_bytes = 0
        self._mine_task = None
        self._maint_task = None
        self._new_tip = None
        self.started = None

    # ---------- lifecycle ----------
    async def start(self):
        self._new_tip = asyncio.Event()
        if self.relay_listen:
            rh, rp = self.relay_listen
            self.relay_server = RelayServer(rh, rp, log=self.log)
            await self.relay_server.start()
        await self.p2p.start()
        self._maint_task = asyncio.create_task(self._maintenance_loop())
        if self.discover_enabled:
            self.discovery = LanDiscovery(self, log=self.log, **self._discover_kw)
            await self.discovery.start()
        self.started = time.time()
        self.log(f"node started: network {self.network_name} ({self.chain.params.chain_id}), "
                 f"genesis {self.chain.genesis_block.hash[:16]}, height {self.chain.height}, P2P port {self.p2p.port}")
        if self.mine_to:
            self.start_mining()

    async def stop(self):
        self.mining = False
        if self._mine_task:
            self._mine_task.cancel()
            await asyncio.gather(self._mine_task, return_exceptions=True)
        if self.discovery:
            await self.discovery.stop()
            self.discovery = None
        if self._maint_task:
            self._maint_task.cancel()
            await asyncio.gather(self._maint_task, return_exceptions=True)
            self._maint_task = None
        await self.p2p.stop()
        if self.relay_server:
            await self.relay_server.stop()
            self.relay_server = None
        if self.chain.storage:
            self.chain.storage.close()
        self.log("node stopped")

    @property
    def port(self):
        return self.p2p.port

    # ---------- information ----------
    def version_payload(self) -> dict:
        c = self.chain
        return {"proto": PROTOCOL_VERSION, "chain_id": c.params.chain_id, "genesis": c.genesis_block.hash,
                "network": self.network_name, "nonce": self.p2p.node_id, "height": c.height,
                "work": format(c.total_work, "x"), "port": self.p2p.announced_port(),
                "agent": f"auleon-py/{__version__}", "caps": list(OUR_CAPS)}

    def knows_block(self, h: str) -> bool:
        return self.chain.has_block(h) or h in self._orphans or self.chain.is_invalid(h)

    def knows_tx(self, txid: str) -> bool:
        return txid in self.mempool or self.chain.get_transaction(txid) is not None

    def status(self) -> dict:
        c = self.chain
        return {"version": __version__, "chain_id": c.params.chain_id, "network_name": self.network_name,
                "genesis_hash": c.genesis_block.hash, "genesis_source": self.network_source,
                "genesis_pinned": self.network_pinned, "network_status": self.network_status,
                "network_draft": self.network_status == "draft",
                "symbol": c.params.symbol, "consensus": c.params.consensus,
                "height": c.height, "tip": c.tip.hash, "total_work": format(c.total_work, "x"),
                "next_target": format(c.next_target(), "064x") if c.params.consensus == "pow" else None,
                "supply": c.total_supply(), "max_supply": c.params.max_supply,
                "mempool": len(self.mempool), "peers": len(self.p2p.ready_peers()),
                "mempool_stats": dict(self.mempool.stats),
                "mining": self.mining, "orphans": len(self._orphans),
                "uptime": None if self.started is None else int(time.time() - self.started),
                "syncing": self.syncing(), "sync_state": self.sync_state(),
                "behind": self.behind(), "peers_ahead": self.peers_ahead(),
                "best_peer_work": format(self.best_peer_work(), "x"),
                "network": {**self.p2p.counts(),
                            "discovery": bool(self.discovery and self.discovery.started),
                            "discovery_port": self._discover_kw["port"],
                            "seeds_bundled": self.network_seeds_bundled,
                            "connect_errors": list(self.p2p.last_errors)[-20:],
                            "nat": self.p2p.nat_info,
                            "relay_server": self.relay_server.status() if self.relay_server else None}}

    def best_peer_work(self) -> int:
        """Highest accumulated work announced by any ready peer (0 with no peers)."""
        return max((p.work for p in self.p2p.peers if p.ready and not p.closed), default=0)

    def peers_ahead(self) -> int:
        """Ready peers whose announced chain has more accumulated work than ours (or same work and more blocks)."""
        local_work, local_h = self.chain.total_work, self.chain.height
        return sum(1 for p in self.p2p.peers if p.ready and not p.closed
                   and (p.work > local_work or (p.work == local_work and p.height > local_h)))

    def behind(self) -> bool:
        """True when a connected peer announces a chain ahead of ours, even if no request is in flight yet."""
        return self.peers_ahead() > 0

    def syncing(self) -> bool:
        """True while a block batch is in flight OR a ready peer announces a heavier chain than ours.
        'synced' therefore means no known peer is ahead and nothing is pending, not proof of chain equality."""
        return self.behind() or any(p.ready and not p.closed and p.sync_inflight for p in self.p2p.peers)

    def sync_state(self) -> str:
        """Real state for wallets: 'synced' (peers, not behind, nothing pending), 'syncing' (fetching blocks or a
        peer announces a heavier chain), 'isolated' (no peers)."""
        if self.syncing():
            return "syncing"
        return "synced" if self.p2p.ready_peers() else "isolated"

    # ---------- blocks ----------
    async def on_block_message(self, peer, d):
        try:
            block = Block.from_dict(d)
        except ValidationError as e:
            return peer.misbehave(50, f"malformed block: {e}")
        peer.remember(block.hash)
        await self.accept_block(block, peer)

    async def on_blocks_message(self, peer, d):
        if not isinstance(d, dict) or not isinstance(d.get("blocks"), list):
            return peer.misbehave(20, "invalid blocks")
        peer.sync_inflight = False
        self.p2p.stats["blocks_batches"] += 1
        # The reply also carries the sender's chain state: validate it and use it to keep syncing even when
        # this batch does not move our tip (side-chain blocks, orphans, or blocks we already have).
        if "height" in d or "work" in d:
            v = self.p2p._valid_announced({"h": d.get("height"), "w": d.get("work")})
            if v is not None:
                self.p2p._apply_announced(peer, v[0], v[1], time.time())
            else:
                self.p2p.stats["stat_invalid"] += 1
        before_tip = self.chain.tip.hash
        before_height = self.chain.height
        before_known = len(self.chain._index_by_hash)
        blocks = d["blocks"][:500]
        added = 0
        for raw in blocks:
            try:
                block = Block.from_dict(raw)
            except ValidationError as e:
                return peer.misbehave(50, f"malformed block: {e}")
            peer.remember(block.hash)
            got = await self.accept_block(block, peer, batch=True)
            if got:
                added += 1
            if peer.closed:
                return
            await asyncio.sleep(0)               # yields the loop between blocks
        tip_moved = self.chain.tip.hash != before_tip
        progress = added > 0 or tip_moved or self.chain.height != before_height or (
            len(self.chain._index_by_hash) != before_known)
        # Signature of the batch: identical repeated batches with no progress are a sync loop, not a chain.
        sig = (len(blocks), blocks[0].get("hash") if blocks and isinstance(blocks[0], dict) else None,
               blocks[-1].get("hash") if blocks and isinstance(blocks[-1], dict) else None)
        if progress:
            peer.no_progress_batches = 0
        elif sig == peer.last_batch_sig:
            peer.no_progress_batches += 1
        peer.last_batch_sig = sig
        if tip_moved:
            await self.p2p.broadcast_inv(blocks=[self.chain.tip.hash], exclude=peer)
        if d.get("more"):
            if peer.no_progress_batches < MAX_NO_PROGRESS_BATCHES:
                await self.request_blocks(peer)          # continue the transfer even if the tip did not move
            else:
                self.log(f"sync with {peer}: {peer.no_progress_batches} batches without progress, pausing", "warning")
                # keep the last batch signature so repeated identical batches stay paused; a batch that
                # makes progress (or a new locator request) resets the counter.
        else:
            peer.no_progress_batches = 0
            peer.last_batch_sig = None
            # A final batch may still leave the peer ahead (new blocks arrived meanwhile, or a side branch was
            # sent first): re-evaluate from the announced state instead of declaring ourselves synced.
            await self.maybe_sync(peer)

    async def accept_block(self, block: Block, peer=None, batch=False) -> bool:
        """Returns True if the block got in (active or side)."""
        try:
            result = self.chain.add_block(block)
        except KnownBlock:
            return False
        except OrphanBlock:
            try:                                       # size/format limits before storing (AULN-006)
                self.chain.check_orphan_stateless(block)
            except ValidationError as e:
                if peer is not None:
                    peer.misbehave(50, f"invalid orphan block: {e}")
                return False
            bsize = sum(t.size() for t in block.transactions) + 512
            if bsize > MAX_ORPHAN_BYTES:
                if peer is not None:
                    peer.misbehave(50, "orphan block too large")
                return False
            while self._orphans and (len(self._orphans) >= MAX_ORPHANS or self._orphan_bytes + bsize > MAX_ORPHAN_BYTES):
                old_h, old_b = next(iter(self._orphans.items()))
                del self._orphans[old_h]
                self._orphan_bytes -= sum(t.size() for t in old_b.transactions) + 512
            if block.hash not in self._orphans:
                self._orphans[block.hash] = block
                self._orphan_bytes += bsize
            if peer is not None and not batch:
                await self.request_blocks(peer)
            return False
        except ValidationError as e:
            if peer is not None and "future" not in str(e):
                peer.misbehave(20 if "already rejected" in str(e) else 100, f"invalid block: {e}")
            self.log(f"block {block.height} rejected: {e}", "warning")
            return False
        except StorageError as e:                         # disk full/corrupted: log it and let it rise to the caller
            self.log(f"STORAGE FAILURE while accepting block {block.height}: {e}", "error")
            raise
        if result.status in ("extended", "reorg"):
            self.mempool.on_chain_update(result)
            if result.status == "reorg":
                self.log(f"REORG: {len(result.disconnected)} block(s) undone, {len(result.connected)} new", "warning")
            self.log(f"new tip {self.chain.height} {self.chain.tip.hash[:12]}")
            if not batch:
                await self.p2p.broadcast_inv(blocks=[self.chain.tip.hash], exclude=peer)
            if self._new_tip is not None:
                self._new_tip.set()
        await self._resolve_orphans(block.hash, peer)
        return True

    async def _resolve_orphans(self, parent_hash: str, peer):
        queue = [parent_hash]
        while queue:
            ph = queue.pop()
            for h, b in [(h, b) for h, b in self._orphans.items() if b.prev_hash == ph]:
                del self._orphans[h]
                self._orphan_bytes = max(0, self._orphan_bytes - (sum(t.size() for t in b.transactions) + 512))
                if await self.accept_block(b, peer, batch=True):
                    queue.append(h)

    # ---------- transactions ----------
    async def on_tx_message(self, peer, d):
        try:
            tx = Transaction.from_dict(d)
        except ValidationError as e:
            return peer.misbehave(20, f"malformed tx: {e}")
        await self._on_tx_object(peer, tx)

    async def on_txb_message(self, peer, d):
        """`txb`: a transaction in the compact binary form (base64 in the JSON envelope). Same validation as `tx`:
        the binary is decoded, then validated exactly like the JSON object."""
        try:
            if not isinstance(d, str) or len(d) > 4 * (self.chain.params.max_tx_size // 3 + 2):
                raise ValidationError("invalid binary tx envelope")
            try:
                raw = base64.b64decode(d, validate=True)
            except (binascii.Error, ValueError):
                raise ValidationError("invalid base64") from None
            tx = txcodec.decode_tx(raw, max_size=self.chain.params.max_tx_size)
        except ValidationError as e:
            return peer.misbehave(20, f"malformed binary tx: {e}")
        await self._on_tx_object(peer, tx)

    async def _on_tx_object(self, peer, tx: Transaction):
        peer.remember(tx.txid)
        try:
            await self.submit_tx(tx, peer)
        except ValidationError as e:
            if "already" not in str(e) and "already confirmed" not in str(e):
                peer.misbehave(10, f"invalid tx: {e}")

    async def submit_tx(self, tx: Transaction, source=None) -> str:
        """Validates, puts it in the mempool and broadcasts it. Raises ValidationError if rejected."""
        self.mempool.add(tx)
        await self.p2p.broadcast_inv(txs=[tx.txid], exclude=source)
        return tx.txid

    # ---------- synchronization ----------
    async def maybe_sync(self, peer):
        """Requests blocks when the peer announces a chain with more accumulated work than ours (or equal work
        and more blocks). Called on handshake, on every validated stats refresh and after each batch."""
        if peer.closed or not peer.ready:
            return
        local_work, local_h = self.chain.total_work, self.chain.height
        if peer.work > local_work or (peer.work == local_work and peer.height > local_h):
            await self.request_blocks(peer)

    async def request_blocks(self, peer):
        """Sends one getblocks for this peer. Duplicate requests are avoided: while a request is in flight no
        other is sent, unless it is stale (no reply within SYNC_REQUEST_TIMEOUT)."""
        if peer.closed or not peer.ready:
            return
        now = time.time()
        if peer.sync_inflight and now - peer.last_sync_request_at < SYNC_REQUEST_TIMEOUT:
            return
        peer.sync_inflight = True
        peer.last_sync_request_at = now
        self.p2p.stats["sync_requests"] += 1
        await peer.send("getblocks", {"locator": self.chain.locator()})
        if peer.closed:
            peer.sync_inflight = False

    # ---------- mining ----------
    def start_mining(self, address: str | None = None):
        if address:
            self.mine_to = address
        if not self.mine_to:
            raise ValueError("reward address not set")
        if self.chain.params.consensus != "pow":
            raise ValueError("mining only exists on PoW networks")
        self.mining = True
        if self._mine_task is None or self._mine_task.done():
            self._mine_task = asyncio.create_task(self._mine_loop())

    def stop_mining(self):
        self.mining = False

    def build_template(self):
        c = self.chain
        blk = c.create_block("", self.mine_to, self.mempool.candidates(),
                             timestamp=c.next_block_timestamp(self.clock()))
        return blk, c.next_target()

    async def mine_one(self, address: str | None = None) -> Block:
        """Mines exactly one block now (useful in tests and regtest) and propagates it."""
        if address:
            self.mine_to = address
        blk, target = self.build_template()
        loop = asyncio.get_running_loop()
        nonce = 0
        while True:
            found = await loop.run_in_executor(None, ProofOfWork.search, blk, target, nonce, MINE_CHUNK, None)
            if found is not None:
                blk.nonce = found
                break
            nonce += MINE_CHUNK
        if not await self.accept_block(blk, None):
            raise ValidationError("mined block was rejected")
        return blk

    async def _maintenance_loop(self):
        """Periodic local housekeeping: mempool expiry (policy) and periodic revalidation."""
        while True:
            try:
                await asyncio.sleep(60)
                expired = self.mempool.expire()
                if expired:
                    self.log(f"mempool: {expired} stale transaction(s) expired", "info")
                self.mempool.revalidate()
            except asyncio.CancelledError:
                return
            except Exception as e:
                self.log(f"error in the maintenance loop: {type(e).__name__}: {e}", "error")

    async def _mine_loop(self):
        loop = asyncio.get_running_loop()
        while True:
            try:
                if not self.mining:
                    await asyncio.sleep(0.5)
                    continue
                tip = self.chain.tip.hash
                blk, target = self.build_template()
                deadline = time.time() + TEMPLATE_REFRESH
                nonce, found = 0, None
                while self.mining and self.chain.tip.hash == tip and time.time() < deadline:
                    found = await loop.run_in_executor(None, ProofOfWork.search, blk, target, nonce, MINE_CHUNK, None)
                    if found is not None:
                        break
                    nonce += MINE_CHUNK
                if found is not None and self.chain.tip.hash == tip:
                    blk.nonce = found
                    if await self.accept_block(blk, None):
                        self.log(f"block mined: height {blk.height} {blk.hash[:12]}")
                await asyncio.sleep(0)
            except asyncio.CancelledError:
                return
            except Exception as e:                       # an isolated error must not silently kill mining
                self.log(f"mining error (retrying in 2 s): {exc_label(e)}", "error")
                await asyncio.sleep(2)
