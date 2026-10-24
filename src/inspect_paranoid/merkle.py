"""RFC 6962 / RFC 9162 Merkle trees: roots, inclusion proofs and consistency proofs.

One tree construction serves three places: the run root over a run's sample heads, our own
tile log (`tlog.py`), and checking Rekor v2's inclusion proofs. Hashes are raw 32-byte digests;
hex is only for display and for the run manifest.
"""

import hashlib
from collections.abc import Sequence

EMPTY_ROOT: bytes = hashlib.sha256(b"").digest()


def leaf_hash(data: bytes) -> bytes:
    """RFC 6962 leaf hash: the data domain-separated by a 0x00 prefix."""
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 interior hash: the two child hashes under a 0x01 prefix."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(size: int) -> int:
    """The largest power of two strictly less than `size`."""
    return 1 << ((size - 1).bit_length() - 1)


def root_from_hashes(hashes: Sequence[bytes]) -> bytes:
    """The Merkle tree hash over leaf hashes (already passed through `leaf_hash`)."""
    if not hashes:
        return EMPTY_ROOT
    if len(hashes) == 1:
        return hashes[0]
    half = _split(len(hashes))
    return node_hash(root_from_hashes(hashes[:half]), root_from_hashes(hashes[half:]))


def root(leaves: Sequence[bytes]) -> bytes:
    """The Merkle tree hash over raw leaf data."""
    return root_from_hashes([leaf_hash(leaf) for leaf in leaves])


def inclusion_proof(hashes: Sequence[bytes], index: int) -> list[bytes]:
    """RFC 9162 §2.1.3.1 audit path for leaf `index`, leaf-first.

    Raises:
        IndexError: There is no leaf at that index.
    """
    if not 0 <= index < len(hashes):
        raise IndexError(f"no leaf at index {index} of {len(hashes)}")
    if len(hashes) == 1:
        return []
    half = _split(len(hashes))
    if index < half:
        return [*inclusion_proof(hashes[:half], index), root_from_hashes(hashes[half:])]
    return [
        *inclusion_proof(hashes[half:], index - half),
        root_from_hashes(hashes[:half]),
    ]


def root_from_inclusion(
    leaf: bytes, index: int, size: int, proof: Sequence[bytes]
) -> bytes:
    """RFC 9162 §2.1.3.2: the root that `proof` implies for leaf hash `leaf`.

    Raises:
        ValueError: The proof has the wrong length for this index and size.
    """
    if not 0 <= index < size:
        raise ValueError(f"index {index} outside a tree of size {size}")
    fn, sn = index, size - 1
    current = leaf
    for sibling in proof:
        if sn == 0:
            raise ValueError("inclusion proof is too long")
        if fn & 1 or fn == sn:
            current = node_hash(sibling, current)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            current = node_hash(current, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("inclusion proof is too short")
    return current


def verify_inclusion(
    leaf: bytes, index: int, size: int, proof: Sequence[bytes], root_hash: bytes
) -> bool:
    """Whether leaf hash `leaf` at `index` is in the tree of `size` with `root_hash`."""
    try:
        return root_from_inclusion(leaf, index, size, proof) == root_hash
    except ValueError:
        return False


def _subproof(hashes: Sequence[bytes], m: int, complete: bool) -> list[bytes]:
    n = len(hashes)
    if m == n:
        return [] if complete else [root_from_hashes(hashes)]
    half = _split(n)
    if m <= half:
        return [*_subproof(hashes[:half], m, complete), root_from_hashes(hashes[half:])]
    return [*_subproof(hashes[half:], m - half, False), root_from_hashes(hashes[:half])]


def consistency_proof(hashes: Sequence[bytes], old_size: int) -> list[bytes]:
    """RFC 9162 §2.1.4.1 proof that the first `old_size` leaves are a prefix of `hashes`.

    Raises:
        ValueError: `old_size` is not within the tree.
    """
    if not 0 <= old_size <= len(hashes):
        raise ValueError(f"old size {old_size} outside a tree of size {len(hashes)}")
    if old_size in (0, len(hashes)):
        return []
    return _subproof(hashes, old_size, True)


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """RFC 9162 §2.1.4.2: whether the tree of `new_size` extends the one of `old_size`."""
    if old_size > new_size:
        return False
    if old_size == new_size:
        return not proof and old_root == new_root
    if old_size == 0:
        return not proof
    path = list(proof)
    if old_size & (old_size - 1) == 0:
        # A power of two: the old root is itself a node of the new tree.
        path = [old_root, *path]
    if not path:
        return False
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root
