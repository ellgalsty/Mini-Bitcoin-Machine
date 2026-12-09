"""Run with: python3 -m unittest tests"""
import os
import tempfile
import unittest

from blockchain import REWARD, Blockchain, block_hash, meets_target, tx_hash
from crypto import G, generate_private_key, public_key, sha256, sign, verify
from node import Node
from wallet import Wallet

TEST_DIFFICULTY = 8  # keep tests fast


class CryptoTests(unittest.TestCase):
    def test_sha256_known_vectors(self):
        self.assertEqual(sha256(b"").hex(),
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(sha256(b"abc").hex(),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").hex(),
                         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")

    def test_public_key_of_one_is_generator(self):
        self.assertEqual(public_key(1), f"{G[0]:064x}{G[1]:064x}")

    def test_sign_and_verify(self):
        priv, other = generate_private_key(), generate_private_key()
        h = sha256(b"message")
        sig = sign(priv, h)
        self.assertTrue(verify(public_key(priv), h, sig))
        self.assertFalse(verify(public_key(priv), sha256(b"tampered"), sig))
        self.assertFalse(verify(public_key(other), h, sig))


class ChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.alice, self.bob, self.carol = (Wallet(os.path.join(self.tmp.name, n)) for n in "abc")
        self.chain = Blockchain(TEST_DIFFICULTY)

    def tearDown(self):
        self.tmp.cleanup()

    def test_mining_pays_reward(self):
        block = self.chain.mine(self.alice.address)
        self.assertTrue(meets_target(block_hash(block), TEST_DIFFICULTY))
        self.assertEqual(self.chain.balance(self.alice.address), REWARD)

    def test_multiple_inputs_and_outputs(self):
        self.chain.mine(self.alice.address)
        self.chain.mine(self.alice.address)  # alice now has two coins of 50
        tx = self.alice.create_tx(self.chain, [(self.bob.address, 70), (self.carol.address, 20)])
        self.assertEqual(len(tx["inputs"]), 2)
        self.assertEqual(len(tx["outputs"]), 3)  # bob, carol, change back to alice
        self.assertTrue(self.chain.add_tx(tx))
        self.chain.mine(self.bob.address)
        self.assertEqual(self.chain.balance(self.alice.address), 10)
        self.assertEqual(self.chain.balance(self.bob.address), 70 + REWARD)
        self.assertEqual(self.chain.balance(self.carol.address), 20)
        self.assertEqual(self.chain.mempool, {})

    def test_double_spend_rejected(self):
        self.chain.mine(self.alice.address)
        tx1 = self.alice.create_tx(self.chain, [(self.bob.address, 50)])
        tx2 = self.alice.create_tx(self.chain, [(self.carol.address, 50)])  # same coin
        self.assertTrue(self.chain.add_tx(tx1))
        self.assertFalse(self.chain.add_tx(tx2))
        self.chain.mine(self.alice.address)
        self.assertFalse(self.chain.add_tx(tx2))

    def test_tampered_transaction_rejected(self):
        self.chain.mine(self.alice.address)
        tx = self.alice.create_tx(self.chain, [(self.bob.address, 50)])
        tx["outputs"][0]["address"] = self.carol.address  # redirect after signing
        self.assertFalse(self.chain.add_tx(tx))

    def test_cannot_spend_someone_elses_coins(self):
        self.chain.mine(self.alice.address)
        (tid, index), = self.chain.utxo
        tx = {"inputs": [{"txid": tid, "index": index}],
              "outputs": [{"address": self.bob.address, "amount": 50}]}
        self.assertFalse(self.chain.add_tx(self.bob.sign(tx)))

    def test_outputs_must_equal_inputs(self):
        self.chain.mine(self.alice.address)
        tx = self.alice.create_tx(self.chain, [(self.bob.address, 50)])
        tx["outputs"][0]["amount"] = 60
        self.assertFalse(self.chain.add_tx(self.alice.sign(tx)))

    def test_invalid_blocks_rejected(self):
        other = Blockchain(TEST_DIFFICULTY)
        block = other.mine(self.alice.address)
        bad_pow = dict(block)
        while meets_target(block_hash(bad_pow), TEST_DIFFICULTY):
            bad_pow["nonce"] += 1
        self.assertFalse(self.chain.add_block(bad_pow))
        self.assertTrue(self.chain.add_block(block))
        self.assertFalse(self.chain.add_block(block))  # does not extend the tip anymore

    def test_too_large_reward_rejected(self):
        greedy = Blockchain(TEST_DIFFICULTY)
        greedy.mine(self.alice.address)
        block = greedy.blocks[0]
        block["txs"][0]["outputs"][0]["amount"] = 1000
        block["tx_hash"] = tx_hash(block["txs"])  # rebuild a block with valid hash + PoW
        while not meets_target(block_hash(block), TEST_DIFFICULTY):
            block["nonce"] += 1
        self.assertFalse(Blockchain(TEST_DIFFICULTY).add_block(block))

    def test_longest_chain_wins(self):
        short, long_ = Blockchain(TEST_DIFFICULTY), Blockchain(TEST_DIFFICULTY)
        short.mine(self.alice.address)
        long_.mine(self.bob.address)
        long_.mine(self.bob.address)
        self.assertFalse(long_.replace_chain(short.blocks))
        self.assertTrue(short.replace_chain(long_.blocks))
        self.assertEqual(short.balance(self.alice.address), 0)
        self.assertEqual(short.balance(self.bob.address), 2 * REWARD)


class GossipTests(unittest.TestCase):
    def test_blocks_and_transactions_spread_through_network(self):
        # Line topology a - b - c: c only hears about a's messages through b.
        a = Node(0, difficulty=TEST_DIFFICULTY)
        b = Node(0, [f"127.0.0.1:{a.port}"], TEST_DIFFICULTY)
        c = Node(0, [f"127.0.0.1:{b.port}"], TEST_DIFFICULTY)
        nodes = [a, b, c]

        def settle():
            for _ in range(30):
                for n in nodes:
                    n.poll(0.01)

        with tempfile.TemporaryDirectory() as tmp:
            alice, bob = Wallet(os.path.join(tmp, "a")), Wallet(os.path.join(tmp, "b"))
            settle()
            a.mine(alice.address)
            settle()
            self.assertEqual([len(n.chain.blocks) for n in nodes], [1, 1, 1])

            self.assertTrue(a.submit_tx(alice.create_tx(a.chain, [(bob.address, 30)])))
            settle()
            self.assertEqual(len(c.chain.mempool), 1)

            c.mine(bob.address)  # c confirms the transaction; block flows back to a
            settle()
            for n in nodes:
                self.assertEqual(n.chain.balance(bob.address), 30 + REWARD)
                self.assertEqual(n.chain.balance(alice.address), 20)
        for n in nodes:
            for sock in [n.server, *n.peers]:
                sock.close()


if __name__ == "__main__":
    unittest.main()
