"""Transactions (multiple inputs/outputs, no scripts), blocks, proof-of-work, and the chain.

Transaction: {"inputs":  [{"txid", "index", "pubkey", "sig"}, ...],
              "outputs": [{"address", "amount"}, ...]}
  Coinbase (block reward) has no inputs and a "height" field so every coinbase txid is unique.
Block:       {"prev", "tx_hash", "time", "nonce", "txs"}
"""
import json
import time

from crypto import sha256, verify

REWARD = 50
DIFFICULTY = 14  # required leading zero bits in the block hash


def hash_json(obj) -> str:
    return sha256(json.dumps(obj, sort_keys=True).encode()).hex()


def address_of(pubkey: str) -> str:
    return sha256(bytes.fromhex(pubkey)).hex()[:40]


def txid(tx) -> str:
    """Hash of the transaction without pubkeys/signatures. This is also what every input signs."""
    return hash_json({"inputs": [[i["txid"], i["index"]] for i in tx["inputs"]],
                      "outputs": tx["outputs"], "height": tx.get("height")})


def tx_hash(txs) -> str:
    return hash_json([txid(tx) for tx in txs])


def block_hash(block) -> str:
    header = (bytes.fromhex(block["prev"]) + bytes.fromhex(block["tx_hash"])
              + block["time"].to_bytes(8, "big") + block["nonce"].to_bytes(8, "big"))
    return sha256(header).hex()


def meets_target(h: str, bits: int) -> bool:
    return int(h, 16) >> (256 - bits) == 0


class Blockchain:
    def __init__(self, difficulty=DIFFICULTY):
        self.difficulty = difficulty
        self.blocks = []
        self.utxo = {}     # (txid, index) -> output
        self.mempool = {}  # txid -> unconfirmed transaction

    def tip(self) -> str:
        return block_hash(self.blocks[-1]) if self.blocks else "0" * 64

    def balance(self, address) -> int:
        return sum(o["amount"] for o in self.utxo.values() if o["address"] == address)

    # ---- transactions ----
    def check_tx(self, tx, utxo) -> bool:
        """A normal transaction is valid if every input is an unspent output owned by the
        signer's key, signatures verify, and inputs total exactly equals outputs total."""
        if not tx["inputs"] or not tx["outputs"]:
            return False
        h, total_in, seen = bytes.fromhex(txid(tx)), 0, set()
        for i in tx["inputs"]:
            key = (i["txid"], i["index"])
            out = utxo.get(key)
            if out is None or key in seen or address_of(i["pubkey"]) != out["address"] \
                    or not verify(i["pubkey"], h, i["sig"]):
                return False
            seen.add(key)
            total_in += out["amount"]
        amounts = [o["amount"] for o in tx["outputs"]]
        return all(type(a) is int and a > 0 for a in amounts) and sum(amounts) == total_in

    @staticmethod
    def apply_tx(tx, utxo):
        for i in tx["inputs"]:
            del utxo[(i["txid"], i["index"])]
        for n, out in enumerate(tx["outputs"]):
            utxo[(txid(tx), n)] = out

    def spendable(self):
        """Confirmed outputs not already being spent by a mempool transaction."""
        pending = {(i["txid"], i["index"]) for tx in self.mempool.values() for i in tx["inputs"]}
        return {k: v for k, v in self.utxo.items() if k not in pending}

    def add_tx(self, tx) -> bool:
        if txid(tx) in self.mempool or not self.check_tx(tx, self.spendable()):
            return False
        self.mempool[txid(tx)] = tx
        return True

    def _refresh_mempool(self):
        """Drop mempool transactions that are now confirmed or no longer valid."""
        pending, self.mempool = self.mempool, {}
        for tx in pending.values():
            self.add_tx(tx)

    # ---- blocks ----
    def check_block(self, block, prev, height, utxo) -> bool:
        """Validate a block on top of `prev`, applying it to `utxo` (pass a copy)."""
        txs = block["txs"]
        if block["prev"] != prev or block["tx_hash"] != tx_hash(txs) \
                or not meets_target(block_hash(block), self.difficulty) or not txs:
            return False
        cb = txs[0]
        if cb["inputs"] or cb.get("height") != height or len(cb["outputs"]) != 1 \
                or cb["outputs"][0]["amount"] != REWARD:
            return False
        self.apply_tx(cb, utxo)
        for tx in txs[1:]:
            if not self.check_tx(tx, utxo):
                return False
            self.apply_tx(tx, utxo)
        return True

    def add_block(self, block) -> bool:
        utxo = dict(self.utxo)
        if not self.check_block(block, self.tip(), len(self.blocks), utxo):
            return False
        self.blocks.append(block)
        self.utxo = utxo
        self._refresh_mempool()
        return True

    def replace_chain(self, blocks) -> bool:
        """Longest valid chain wins. Transactions from dropped blocks go back to the mempool."""
        if len(blocks) <= len(self.blocks):
            return False
        utxo, prev = {}, "0" * 64
        for height, block in enumerate(blocks):
            if not self.check_block(block, prev, height, utxo):
                return False
            prev = block_hash(block)
        old, self.blocks, self.utxo = self.blocks, blocks, utxo
        for block in old:
            for tx in block["txs"][1:]:
                self.mempool[txid(tx)] = tx
        self._refresh_mempool()
        return True

    def mine(self, address):
        """Proof-of-work on a single core: try nonces until the hash meets the target."""
        txs = [{"inputs": [], "outputs": [{"address": address, "amount": REWARD}],
                "height": len(self.blocks)}] + list(self.mempool.values())
        block = {"prev": self.tip(), "tx_hash": tx_hash(txs), "time": int(time.time()),
                 "nonce": 0, "txs": txs}
        while not meets_target(block_hash(block), self.difficulty):
            block["nonce"] += 1
        self.add_block(block)
        return block
