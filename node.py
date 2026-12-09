"""A node: gossip protocol over TCP and the command-line UI.

Everything runs on one thread: a select() loop waits on the keyboard and on peer sockets.
Messages are JSON lines: tx, block, get_chain, chain. A node that accepts a new tx or block
forwards it to all its other peers (gossip).

Usage: python3 node.py --port 5000 [--peers 127.0.0.1:5001 ...] [--wallet FILE]
"""
import argparse
import json
import os
import select
import socket
import sys

from blockchain import Blockchain, block_hash, DIFFICULTY
from wallet import Wallet


class Node:
    def __init__(self, port, peers=(), difficulty=DIFFICULTY):
        self.chain = Blockchain(difficulty)
        self.server = socket.create_server(("127.0.0.1", port))
        self.port = self.server.getsockname()[1]
        self.peers = {}  # socket -> unparsed received bytes
        for peer in peers:
            host, p = peer.rsplit(":", 1)
            self.add_peer(socket.create_connection((host, int(p))))

    def add_peer(self, sock):
        self.peers[sock] = b""
        self.send(sock, {"type": "get_chain"})  # sync with the new peer

    def send(self, sock, msg):
        try:
            sock.sendall(json.dumps(msg).encode() + b"\n")
        except OSError:
            self.peers.pop(sock, None)

    def broadcast(self, msg, exclude=None):
        for sock in list(self.peers):
            if sock is not exclude:
                self.send(sock, msg)

    def poll(self, timeout=0, extra=()):
        """Handle pending network events; return which of `extra` (e.g. stdin) are readable."""
        ready, _, _ = select.select([self.server, *self.peers, *extra], [], [], timeout)
        for sock in ready:
            if sock is self.server:
                self.add_peer(self.server.accept()[0])
            elif sock in self.peers:
                self.receive(sock)
        return [s for s in ready if s in extra]

    def receive(self, sock):
        try:
            data = sock.recv(65536)
        except OSError:
            data = b""
        if not data:
            del self.peers[sock]
            sock.close()
            return
        *lines, self.peers[sock] = (self.peers[sock] + data).split(b"\n")
        for line in lines:
            try:
                self.handle(json.loads(line), sock)
            except (ValueError, KeyError, TypeError, IndexError, AttributeError):
                pass  # ignore malformed messages

    def handle(self, msg, sender):
        kind = msg["type"]
        if kind == "tx" and self.chain.add_tx(msg["tx"]):
            print("\n[gossip] new transaction")
            self.broadcast(msg, exclude=sender)
        elif kind == "block":
            if self.chain.add_block(msg["block"]):
                print(f"\n[gossip] new block #{len(self.chain.blocks) - 1}")
                self.broadcast(msg, exclude=sender)
            elif all(block_hash(b) != block_hash(msg["block"]) for b in self.chain.blocks):
                self.send(sender, {"type": "get_chain"})  # we may be behind or on a fork
        elif kind == "get_chain":
            self.send(sender, {"type": "chain", "blocks": self.chain.blocks})
        elif kind == "chain" and self.chain.replace_chain(msg["blocks"]):
            print(f"\n[gossip] switched to longer chain ({len(self.chain.blocks)} blocks)")

    def submit_tx(self, tx) -> bool:
        if not self.chain.add_tx(tx):
            return False
        self.broadcast({"type": "tx", "tx": tx})
        return True

    def mine(self, address):
        block = self.chain.mine(address)
        self.broadcast({"type": "block", "block": block})
        return block


HELP = """commands:
  address                                   show your address
  balance [address]                         confirmed balance (default: yours)
  send <address> <amount> [<address> <amount> ...]
                                            make, sign and broadcast a transaction
  mine                                      mine one block (includes pending transactions)
  chain                                     list blocks and their transactions
  quit"""


def run_command(node, wallet, line):
    cmd, *args = line.split() or [""]
    if cmd == "address":
        print(wallet.address)
    elif cmd == "balance":
        print(node.chain.balance(args[0] if args else wallet.address))
    elif cmd == "send":
        try:
            payments = [(args[i], int(args[i + 1])) for i in range(0, len(args), 2)]
            tx = wallet.create_tx(node.chain, payments)
            print("transaction sent" if node.submit_tx(tx) else "transaction rejected")
        except IndexError:
            print("usage: send <address> <amount> [<address> <amount> ...]")
        except ValueError as e:
            print(f"error: {e}")
    elif cmd == "mine":
        print("mining...", flush=True)
        block = node.mine(wallet.address)
        print(f"mined block #{len(node.chain.blocks) - 1} {block_hash(block)}")
    elif cmd == "chain":
        for height, block in enumerate(node.chain.blocks):
            print(f"#{height} {block_hash(block)}")
            for tx in block["txs"]:
                outs = ", ".join(f"{o['address'][:8]}..:{o['amount']}" for o in tx["outputs"])
                print(f"    {len(tx['inputs'])} inputs -> {outs}")
    elif cmd == "quit":
        sys.exit()
    elif cmd:
        print(HELP)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--peers", nargs="*", default=[], help="host:port of nodes to connect to")
    parser.add_argument("--wallet", help="private key file (default: wallet_<port>.key)")
    args = parser.parse_args()
    node = Node(args.port, args.peers)
    wallet = Wallet(args.wallet or f"wallet_{args.port}.key")
    print(f"node listening on port {node.port}\nyour address: {wallet.address}\n{HELP}")
    typed = ""  # raw keyboard input not yet run (read unbuffered so select() stays accurate)
    while True:
        if "\n" not in typed:
            print("> ", end="", flush=True)
            while not node.poll(timeout=None, extra=[sys.stdin]):
                pass
            data = os.read(sys.stdin.fileno(), 4096).decode()
            if not data:
                break
            typed += data
            continue
        line, typed = typed.split("\n", 1)
        node.poll()  # handle anything that arrived while the previous command ran
        run_command(node, wallet, line)


if __name__ == "__main__":
    main()
