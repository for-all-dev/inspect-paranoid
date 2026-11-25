"""Merkle proofs over a tile log, reading only the tiles a proof needs.

A C2SP tlog-tiles log (ours, or Rekor v2 with its `api/v2/` prefix) stores, at tile level L,
the tree's nodes at height 8L in tiles of 256. Any complete subtree is the root of at most 256
consecutive hashes of one tile, so a consistency or inclusion proof for a tree of 10^8 leaves
costs O(log n) tile reads, never the leaves.

Nothing read here is trusted: a proof built from tiles is only as good as the check
`merkle.verify_consistency` / `merkle.verify_inclusion` makes of it against signed roots.
"""

from collections.abc import Callable

from inspect_paranoid import merkle
from inspect_paranoid.tlog import HASH, WIDTH, tile_path

HEIGHT: int = 8


def _split(size: int) -> int:
    """The largest power of two strictly less than `size` (size >= 2)."""
    return 1 << ((size - 1).bit_length() - 1)


class TileHashes:
    """Node hashes of a tile log at a fixed tree size, read lazily from tiles and cached."""

    def __init__(
        self, read: Callable[[str], bytes], size: int, prefix: str = ""
    ) -> None:
        self._read: Callable[[str], bytes] = read
        self.size: int = size
        self.prefix: str = prefix
        self._tiles: dict[tuple[int, int], list[bytes]] = {}

    def _tile(self, level: int, index: int) -> list[bytes]:
        key = (level, index)
        if key not in self._tiles:
            count = self.size >> (HEIGHT * level)
            width = min(WIDTH, count - index * WIDTH)
            if width <= 0:
                raise ValueError(
                    f"tile {level}/{index} is beyond tree size {self.size}"
                )
            data = self._read(self.prefix + tile_path(level, index, width))
            if len(data) != width * HASH:
                raise ValueError(
                    f"tile {level}/{index} holds {len(data)} bytes, not {width * HASH}"
                )
            self._tiles[key] = [data[i : i + HASH] for i in range(0, len(data), HASH)]
        return self._tiles[key]

    def node(self, height: int, index: int) -> bytes:
        """The hash of the complete subtree of `2**height` leaves starting at `index << height`.

        Raises:
            ValueError: The subtree is not complete at this tree size.
        """
        if (index + 1) << height > self.size:
            raise ValueError(f"node {height}/{index} is incomplete at size {self.size}")
        level, rest = divmod(height, HEIGHT)
        lo = index << rest
        tile = self._tile(level, lo // WIDTH)
        start = lo % WIDTH
        return merkle.root_from_hashes(tile[start : start + (1 << rest)])

    def range_hash(self, lo: int, hi: int) -> bytes:
        """The RFC 6962 hash of leaves [lo, hi), as the subtree of a tree split the RFC way."""
        size = hi - lo
        if size <= 0:
            raise ValueError(f"empty range [{lo}, {hi})")
        if size & (size - 1) == 0 and lo % size == 0:
            return self.node(size.bit_length() - 1, lo // size)
        k = _split(size)
        return merkle.node_hash(
            self.range_hash(lo, lo + k), self.range_hash(lo + k, hi)
        )

    def root(self) -> bytes:
        return self.range_hash(0, self.size) if self.size else merkle.EMPTY_ROOT

    def _subproof(self, m: int, lo: int, hi: int, complete: bool) -> list[bytes]:
        # RFC 6962 2.1.2 SUBPROOF(m, D[lo:hi], b), with m relative to lo.
        n = hi - lo
        if m == n:
            return [] if complete else [self.range_hash(lo, hi)]
        k = _split(n)
        if m <= k:
            return [
                *self._subproof(m, lo, lo + k, complete),
                self.range_hash(lo + k, hi),
            ]
        return [*self._subproof(m - k, lo + k, hi, False), self.range_hash(lo, lo + k)]

    def consistency_proof(self, old: int) -> list[bytes]:
        """The RFC 6962 proof that the tree at `old` leaves is a prefix of this one."""
        if not 0 < old <= self.size:
            raise ValueError(f"no consistency proof from {old} to {self.size}")
        return self._subproof(old, 0, self.size, True)

    def inclusion_proof(self, index: int) -> list[bytes]:
        """The RFC 6962 audit path for leaf `index`, leaf-side first."""
        if not 0 <= index < self.size:
            raise ValueError(f"leaf {index} is not in a tree of {self.size}")
        path: list[bytes] = []
        lo, hi = 0, self.size
        while hi - lo > 1:
            k = _split(hi - lo)
            if index < lo + k:
                path.append(self.range_hash(lo + k, hi))
                hi = lo + k
            else:
                path.append(self.range_hash(lo, lo + k))
                lo += k
        return path[::-1]
