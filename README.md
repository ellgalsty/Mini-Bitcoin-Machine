# Toy Bitcoin (Python)

Python 3.8+, standard library only, no crypto or Bitcoin libraries.

| File | What it does |
|---|---|
| `crypto.py` | SHA-256 and ECDSA (secp256k1) written from scratch |
| `blockchain.py` | Transactions (multiple inputs/outputs, no scripts), blocks, UTXO set, validation, single-core proof-of-work, longest-chain rule |
| `wallet.py` | ECDSA key pair, address, building and signing transactions |
| `node.py` | Gossip protocol over TCP (single thread, `select`) and the command-line UI |
| `tests.py` | Unit tests |

## Run

Open one terminal per node:

```bash
python3 node.py --port 5000
python3 node.py --port 5001 --peers 127.0.0.1:5000
python3 node.py --port 5002 --peers 127.0.0.1:5001
```

Commands: `address`, `balance [address]`, `send <address> <amount> [<address> <amount> ...]`,
`mine`, `chain`, `quit`. Each node keeps its private key in `wallet_<port>.key`.

## Tests

```bash
python3 -m unittest tests -v
```

## Rules

- Block reward is 50 coins. Difficulty is fixed at 14 leading zero bits (a few seconds per block).
- A transaction is valid if every input is an unspent output, the input's public key hashes to that
  output's address, the signature over the txid verifies, and the inputs add up to exactly the outputs
  (the wallet adds a change output).
- Nodes forward every new valid transaction and block to their peers. If a node gets a block that
  doesn't fit its chain, it asks that peer for the whole chain and keeps the longest valid one.
