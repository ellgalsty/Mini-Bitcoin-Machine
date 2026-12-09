"""A wallet: one ECDSA key pair, its address, and building signed transactions."""
import os

from blockchain import address_of, txid
from crypto import generate_private_key, public_key, sign


class Wallet:
    def __init__(self, path):
        """Load the private key from `path`, or create a new one and save it there."""
        if os.path.exists(path):
            with open(path) as f:
                self.priv = int(f.read(), 16)
        else:
            self.priv = generate_private_key()
            with open(path, "w") as f:
                f.write(f"{self.priv:064x}")
        self.pub = public_key(self.priv)
        self.address = address_of(self.pub)

    def sign(self, tx):
        h = bytes.fromhex(txid(tx))
        for i in tx["inputs"]:
            i["pubkey"], i["sig"] = self.pub, sign(self.priv, h)
        return tx

    def create_tx(self, chain, payments):
        """payments: [(address, amount), ...]. Picks our unspent outputs as inputs and
        sends any leftover back to ourselves as a change output."""
        need = sum(amount for _, amount in payments)
        inputs, total = [], 0
        for (tid, index), out in chain.spendable().items():
            if total >= need:
                break
            if out["address"] == self.address:
                inputs.append({"txid": tid, "index": index})
                total += out["amount"]
        if total < need:
            raise ValueError(f"insufficient funds: have {total}, need {need}")
        outputs = [{"address": a, "amount": amount} for a, amount in payments]
        if total > need:
            outputs.append({"address": self.address, "amount": total - need})
        return self.sign({"inputs": inputs, "outputs": outputs})
