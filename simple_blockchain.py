import hashlib
import time


class Block:
    """A single block in the chain."""

    def __init__(self, index, data, previous_hash):
        self.index = index
        self.timestamp = time.time()
        self.data = data
        self.previous_hash = previous_hash
        self.hash = self.compute_hash()

    def compute_hash(self):
        """Combine all block contents and run SHA-256 to get a fingerprint."""
        contents = f"{self.index}{self.timestamp}{self.data}{self.previous_hash}"
        return hashlib.sha256(contents.encode()).hexdigest()


class Blockchain:
    """An ordered list of blocks, linked by their hashes."""

    def __init__(self):
        #The first block (genesis) has no previous hash
        genesis = Block(0, "Genesis Block", "0")
        self.chain = [genesis]

    def add_block(self, data):
        """Create a new block that points to the latest block in the chain."""
        previous_block = self.chain[-1]
        new_block = Block(
            index=len(self.chain),
            data=data,
            previous_hash=previous_block.hash
        )
        self.chain.append(new_block)

    def is_valid(self):
        """Walk the chain and check every block is intact."""
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            # Check 1: Has the block's content been tampered with?
            if current.hash != current.compute_hash():
                return False, f"Block {i} has been tampered with!"

            # Check 2: Does this block correctly point to the previous one?
            if current.previous_hash != previous.hash:
                return False, f"Block {i} is no longer linked to Block {i-1}!"

        return True, "Chain is valid."


# ─────────────────────────────────────────────
#  DEMO
# ─────────────────────────────────────────────

def print_chain(blockchain):
    for block in blockchain.chain:
        print(f"  Block {block.index} | data: {block.data!r:35} | hash: {block.hash[:16]}...")


# Step 1: Build the chain
print("\n--- Building blockchain ---")
bc = Blockchain()
bc.add_block("Alice pays Bob $50")
bc.add_block("Bob pays Carol $20")
bc.add_block("Carol pays Dave $5")
print_chain(bc)

# Step 2: Validate the healthy chain
print("\n--- Validating chain ---")
valid, message = bc.is_valid()
print(f"  {message}")

# Step 3: Tamper with a block
print("\n--- Attacker tampers with Block 1 ---")
print(f"  Original: {bc.chain[1].data!r}")
bc.chain[1].data = "Alice pays Hacker $9999"
print(f"  Modified: {bc.chain[1].data!r}")

# Step 4: Detect the tampering
print("\n--- Validating chain again ---")
valid, message = bc.is_valid()
print(f"  {message}")



'''
This is missing:
-Digital Signature: to validate the person adding it is the person they say they are. 
-Proof-Of-Work: Additional computational puzzle (nonce) and prevent replay attacks.
'''



