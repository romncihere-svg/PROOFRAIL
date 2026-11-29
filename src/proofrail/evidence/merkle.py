"""BLAKE3 Merkle Tree Construction and Offline Inclusion Proof Verification."""

from __future__ import annotations

from dataclasses import dataclass

from proofrail.idempotency.jcs import blake3_hash


def hash_merkle_leaf(block_hash: str) -> str:
    """Domain-separated BLAKE3 leaf hash (0x00 || block_hash)."""
    return blake3_hash(b"\x00" + block_hash.encode("utf-8"))


def hash_merkle_node(left_hash: str, right_hash: str) -> str:
    """Domain-separated BLAKE3 internal node hash (0x01 || left || right)."""
    return blake3_hash(b"\x01" + left_hash.encode("utf-8") + right_hash.encode("utf-8"))


@dataclass(frozen=True)
class ProofElement:
    sibling_hash: str
    position: str  # "left" or "right"


class MerkleTree:
    """Immutable binary BLAKE3 Merkle tree over ordered evidence block hashes."""

    def __init__(self, block_hashes: list[str]) -> None:
        if not block_hashes:
            raise ValueError("Cannot construct MerkleTree over empty block list")
        self.raw_hashes = list(block_hashes)
        self.leaves = [hash_merkle_leaf(h) for h in block_hashes]
        self.levels: list[list[str]] = [self.leaves]

        current = list(self.leaves)
        while len(current) > 1:
            next_level: list[str] = []
            for idx in range(0, len(current), 2):
                left = current[idx]
                right = current[idx + 1] if idx + 1 < len(current) else current[idx]
                next_level.append(hash_merkle_node(left, right))
            self.levels.append(next_level)
            current = next_level

    @property
    def root(self) -> str:
        return self.levels[-1][0]

    def proof_for_index(self, leaf_index: int) -> list[ProofElement]:
        """Return inclusion path for leaf at `leaf_index`."""
        if leaf_index < 0 or leaf_index >= len(self.leaves):
            raise IndexError(f"leaf_index {leaf_index} out of bounds for {len(self.leaves)} leaves")
        proof: list[ProofElement] = []
        idx = leaf_index
        for level in self.levels[:-1]:
            is_right = idx % 2 == 1
            sibling_idx = idx - 1 if is_right else idx + 1
            sibling = level[sibling_idx] if sibling_idx < len(level) else level[idx]
            proof.append(
                ProofElement(
                    sibling_hash=sibling,
                    position="left" if is_right else "right",
                )
            )
            idx //= 2
        return proof


def verify_merkle_proof(
    block_hash: str,
    proof: list[ProofElement],
    expected_root: str,
) -> bool:
    """Verify an inclusion proof offline without database connectivity."""
    current = hash_merkle_leaf(block_hash)
    for step in proof:
        if step.position == "left":
            current = hash_merkle_node(step.sibling_hash, current)
        elif step.position == "right":
            current = hash_merkle_node(current, step.sibling_hash)
        else:
            return False
    return current == expected_root
