import hashlib
import time
import json
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature


# ─────────────────────────────────────────────
#  DIGITAL IDENTITY  (Authenticity)
# ─────────────────────────────────────────────

class Wallet:
    """Represents a user with an ECDSA key pair."""

    def __init__(self, name: str):
        self.name = name
        self._private_key = ec.generate_private_key(ec.SECP256K1(), default_backend())
        self.public_key = self._private_key.public_key()

    @property
    def address(self) -> str:
        """Short fingerprint of the public key (like a blockchain address)."""
        pub_bytes = self.public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return hashlib.sha256(pub_bytes).hexdigest()[:16]

    def sign(self, data: str) -> bytes:
        """Sign a string with the private key."""
        return self._private_key.sign(data.encode(), ec.ECDSA(hashes.SHA256()))

    @staticmethod
    def verify(public_key, data: str, signature: bytes) -> bool:
        """Verify a signature against a public key."""
        try:
            public_key.verify(signature, data.encode(), ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False


# ─────────────────────────────────────────────
#  TRANSACTION  (Authenticity + Accountability)
# ─────────────────────────────────────────────

class Transaction:
    """A signed record of data from a sender."""

    def __init__(self, sender: Wallet, recipient_address: str, data: str):
        self.sender_address = sender.address
        self.sender_public_key = sender.public_key
        self.recipient_address = recipient_address
        self.data = data
        self.timestamp = time.time()
        self.signature: bytes = None

        # Sign immediately on creation
        payload = self._payload()
        self.signature = sender.sign(payload)

    def _payload(self) -> str:
        return json.dumps({
            "sender": self.sender_address,
            "recipient": self.recipient_address,
            "data": self.data,
            "timestamp": self.timestamp
        }, sort_keys=True)

    def is_valid(self) -> bool:
        """Verify the signature proves the sender authored this transaction."""
        if self.signature is None:
            return False
        return Wallet.verify(self.sender_public_key, self._payload(), self.signature)

    def to_dict(self) -> dict:
        return {
            "sender": self.sender_address,
            "recipient": self.recipient_address,
            "data": self.data,
            "timestamp": self.timestamp,
            "signature": self.signature.hex()
        }


# ─────────────────────────────────────────────
#  BLOCK  (Integrity)
# ─────────────────────────────────────────────

class Block:
    def __init__(self, index: int, transactions: list[Transaction], previous_hash: str, difficulty: int = 3):
        self.index = index
        self.timestamp = time.time()
        self.transactions = transactions
        self.previous_hash = previous_hash
        self.difficulty = difficulty
        self.nonce = 0
        self.hash = self._mine()

    def _compute_hash(self) -> str:
        block_data = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": [tx.to_dict() for tx in self.transactions],
            "previous_hash": self.previous_hash,
            "nonce": self.nonce
        }, sort_keys=True)
        return hashlib.sha256(block_data.encode()).hexdigest()

    def _mine(self) -> str:
        """Proof-of-Work: find a nonce so the hash starts with `difficulty` zeros."""
        target = "0" * self.difficulty
        while True:
            candidate = self._compute_hash()
            if candidate.startswith(target):
                return candidate
            self.nonce += 1

    def recompute_hash(self) -> str:
        return self._compute_hash()


# ─────────────────────────────────────────────
#  BLOCKCHAIN  (Integrity + Accountability)
# ─────────────────────────────────────────────

class Blockchain:
    DIFFICULTY = 3

    def __init__(self):
        self.chain: list[Block] = [self._genesis()]

    def _genesis(self) -> Block:
        genesis_tx = type('obj', (object,), {
            'to_dict': lambda self: {"data": "Genesis Block"},
            'is_valid': lambda self: True
        })()
        b = object.__new__(Block)
        b.index = 0
        b.timestamp = time.time()
        b.transactions = []
        b.previous_hash = "0" * 64
        b.difficulty = self.DIFFICULTY
        b.nonce = 0
        b.hash = hashlib.sha256(b"genesis").hexdigest()
        return b

    def add_block(self, transactions: list[Transaction]) -> Block:
        # Reject any block containing invalid (unsigned/tampered) transactions
        for tx in transactions:
            if not tx.is_valid():
                raise ValueError("Block rejected: contains invalid transaction signature.")
        block = Block(
            index=len(self.chain),
            transactions=transactions,
            previous_hash=self.chain[-1].hash,
            difficulty=self.DIFFICULTY
        )
        self.chain.append(block)
        return block

    def is_valid(self) -> tuple[bool, str]:
        """
        Validate every block and every transaction in the chain.
        Returns (True, "OK") or (False, reason).
        """
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            # 1. Hash integrity — recompute and compare
            if current.hash != current.recompute_hash():
                return False, f"Block {i}: hash mismatch — data was tampered!"

            # 2. Chain linkage — previous_hash must match
            if current.previous_hash != previous.hash:
                return False, f"Block {i}: broken chain link — previous hash mismatch!"

            # 3. Proof-of-Work — hash must meet difficulty
            if not current.hash.startswith("0" * self.DIFFICULTY):
                return False, f"Block {i}: proof-of-work invalid!"

            # 4. Transaction signatures — every tx must be authentic
            for j, tx in enumerate(current.transactions):
                if not tx.is_valid():
                    return False, f"Block {i}, Transaction {j}: invalid signature!"

        return True, "Chain is valid ✓"


# ─────────────────────────────────────────────
#  DEMO
# ─────────────────────────────────────────────

def divider(title=""):
    w = 60
    if title:
        print(f"\n{'─'*5} {title} {'─'*(w - len(title) - 7)}")
    else:
        print("─" * w)

def print_chain(bc: Blockchain):
    for b in bc.chain:
        print(f"  Block {b.index} | hash: {b.hash[:20]}... | txns: {len(b.transactions)}")

def run_demo():
    print("=" * 60)
    print("  CS166 Blockchain Demo — Team 10")
    print("  Properties: Integrity · Authenticity · Accountability")
    print("=" * 60)

    # ── Step 1: Create wallets ──────────────────────────────────
    divider("STEP 1: Create Wallets (Key Pairs)")
    alice = Wallet("Alice")
    bob   = Wallet("Bob")
    carol = Wallet("Carol")
    print(f"  Alice's address : {alice.address}")
    print(f"  Bob's address   : {bob.address}")
    print(f"  Carol's address : {carol.address}")

    # ── Step 2: Create signed transactions ─────────────────────
    divider("STEP 2: Create Signed Transactions (Authenticity)")
    tx1 = Transaction(alice, bob.address,   "Transfer: 50 tokens from Alice → Bob")
    tx2 = Transaction(bob,   carol.address, "Transfer: 20 tokens from Bob → Carol")
    tx3 = Transaction(carol, alice.address, "Transfer: 5 tokens from Carol → Alice")

    for tx in [tx1, tx2, tx3]:
        status = "✓ VALID" if tx.is_valid() else "✗ INVALID"
        print(f"  [{status}] {tx.data[:45]}")

    # ── Step 3: Mine blocks ─────────────────────────────────────
    divider("STEP 3: Mine Blocks (Proof-of-Work)")
    bc = Blockchain()
    print("  Mining block 1 ...", end=" ", flush=True)
    bc.add_block([tx1, tx2])
    print(f"mined! hash: {bc.chain[1].hash[:24]}...")

    print("  Mining block 2 ...", end=" ", flush=True)
    bc.add_block([tx3])
    print(f"mined! hash: {bc.chain[2].hash[:24]}...")

    divider("Chain State")
    print_chain(bc)

    # ── Step 4: Validate the healthy chain ──────────────────────
    divider("STEP 4: Validate Healthy Chain (Integrity)")
    valid, msg = bc.is_valid()
    print(f"  Result → {msg}")

    # ── Step 5: ATTACK — tamper with block data ─────────────────
    divider("STEP 5: ATTACK — Tamper Block 1 Data")
    original_data = bc.chain[1].transactions[0].data
    print(f"  Original data : \"{original_data}\"")
    bc.chain[1].transactions[0].data = "Transfer: 9999 tokens from Alice → Hacker"
    print(f"  Tampered data : \"{bc.chain[1].transactions[0].data}\"")

    # ── Step 6: Detect tampering ────────────────────────────────
    divider("STEP 6: DETECT Tampering")
    valid, msg = bc.is_valid()
    icon = "✓" if valid else "✗ ALERT"
    print(f"  Result → [{icon}] {msg}")

    # ── Step 7: ATTACK — forge a transaction signature ──────────
    divider("STEP 7: ATTACK — Forge a Transaction Signature")
    evil = Wallet("Hacker")
    fake_tx = Transaction(evil, alice.address, "Steal tokens")
    # Manually overwrite sender to impersonate Alice
    fake_tx.sender_address = alice.address
    fake_tx.sender_public_key = alice.public_key  # attacker doesn't have Alice's private key
    print(f"  Forged tx claims to be from Alice ({alice.address})")
    sig_valid = fake_tx.is_valid()
    print(f"  Signature check → {'✓ Valid (impossible without private key)' if sig_valid else '✗ INVALID — forgery detected!'}")

    # ── Summary ─────────────────────────────────────────────────
    divider("SUMMARY")
    print("  ✓ Integrity    — SHA-256 hashing detects any data modification")
    print("  ✓ Authenticity — ECDSA signatures prove transaction origin")
    print("  ✓ Accountability — every action is permanently recorded on-chain")
    print()

if __name__ == "__main__":
    run_demo()