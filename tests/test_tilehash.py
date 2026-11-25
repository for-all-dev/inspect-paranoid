"""Proofs built from tiles match the ones built from every leaf, and read few tiles."""

import random
from pathlib import Path

import pytest

from inspect_paranoid import merkle
from inspect_paranoid.note import Checkpoint
from inspect_paranoid.tilehash import TileHashes
from inspect_paranoid.tlog import TileLog, TileReader


def _olds(size: int, rng: random.Random) -> set[int]:
    edges = {1, 2, 3, size, size - 1, 255, 256, 257, 65535, 65536, 65537}
    edges |= {1 << k for k in range(size.bit_length())}
    edges |= {rng.randrange(1, size + 1) for _ in range(20)}
    return {m for m in edges if 0 < m <= size}


def test_proofs_from_tiles(tmp_path: Path) -> None:
    log = TileLog(tmp_path / "log", origin="example.test/log")
    rng = random.Random(7)
    total = 0
    for batch in (1, 1, 253, 1, 1, 254, 65024, 1, 1, 463):
        log.append([f"e{total + i}".encode() for i in range(batch)])
        total += batch
        reader = TileReader(tmp_path / "log")
        checkpoint = Checkpoint.parse(reader.checkpoint().text)
        hashes = reader.leaf_hashes(total)
        tiles = TileHashes(reader.read, total)
        assert tiles.root() == checkpoint.root
        for old in _olds(total, rng):
            proof = tiles.consistency_proof(old)
            assert proof == merkle.consistency_proof(hashes, old)
            assert merkle.verify_consistency(
                old,
                total,
                merkle.root_from_hashes(hashes[:old]),
                checkpoint.root,
                proof,
            )
        for index in {0, total - 1, *(rng.randrange(total) for _ in range(10))}:
            path = tiles.inclusion_proof(index)
            assert path == merkle.inclusion_proof(hashes, index)
            assert merkle.verify_inclusion(
                hashes[index], index, total, path, checkpoint.root
            )


def test_few_tile_reads(tmp_path: Path) -> None:
    log = TileLog(tmp_path / "log", origin="example.test/log")
    log.append([f"e{i}".encode() for i in range(66000)])
    reader = TileReader(tmp_path / "log")
    reads: list[str] = []

    def read(rel: str) -> bytes:
        reads.append(rel)
        return reader.read(rel)

    tiles = TileHashes(read, 66000)
    tiles.consistency_proof(40000)
    tiles.root()
    assert len(set(reads)) == len(reads) <= 10


def test_prefix_and_errors(tmp_path: Path) -> None:
    log = TileLog(tmp_path / "log", origin="example.test/log")
    log.append([b"a", b"b", b"c"])
    reader = TileReader(tmp_path)
    tiles = TileHashes(reader.read, 3, prefix="log/")
    assert tiles.root() == merkle.root([b"a", b"b", b"c"])
    with pytest.raises(ValueError):
        tiles.consistency_proof(4)
    with pytest.raises(ValueError):
        tiles.node(2, 0)
    short = TileHashes(lambda rel: b"x" * 31, 3)
    with pytest.raises(ValueError):
        short.root()
