"""The tile log: layout, rebuilding from tiles and entries, and tlog-witness cosigning."""

import shutil
from pathlib import Path

import pytest
from fake_witness import FakeWitness

from inspect_paranoid import merkle
from inspect_paranoid.note import Checkpoint
from inspect_paranoid.tlog import (
    TileLog,
    TileReader,
    WitnessKey,
    WitnessRefused,
    bundle,
    tile_path,
    unbundle,
)


def test_tile_paths() -> None:
    assert tile_path(0, 0) == "tile/0/000"
    assert tile_path(0, 1234067) == "tile/0/x001/x234/067"
    assert tile_path(1, 5, 7) == "tile/1/005.p/7"
    assert tile_path("entries", 256) == "tile/entries/256"
    assert tile_path(2, 1000) == "tile/2/x001/000"


def test_bundles() -> None:
    entries = [b"", b"a", b"x" * 300]
    assert unbundle(bundle(entries)) == entries
    with pytest.raises(ValueError):
        unbundle(bundle(entries)[:-1])
    with pytest.raises(ValueError):
        bundle([b"x" * 65536])


def test_appends_rebuild(tmp_path: Path) -> None:
    log = TileLog(tmp_path / "log", origin="example.test/log")
    appended: list[bytes] = []
    roots: dict[int, bytes] = {}
    for batch in (1, 255, 1, 300, 513, 66000):
        entries = [f"e{len(appended) + i}".encode() for i in range(batch)]
        log.append(entries)
        appended.extend(entries)
        reader = TileReader(tmp_path / "log")
        note = reader.checkpoint()
        checkpoint = Checkpoint.parse(note.text)
        assert note.verified_by(log.verifier)
        assert checkpoint.size == len(appended)
        assert list(reader.entries(checkpoint.size)) == appended
        hashes = reader.leaf_hashes(checkpoint.size)
        assert hashes == [merkle.leaf_hash(e) for e in appended]
        assert merkle.root_from_hashes(hashes) == checkpoint.root
        roots[checkpoint.size] = checkpoint.root
    sizes = sorted(roots)
    for old in sizes:
        proof = merkle.consistency_proof(hashes, old)
        assert merkle.verify_consistency(
            old, sizes[-1], roots[old], roots[sizes[-1]], proof
        )


def test_reopen(tmp_path: Path) -> None:
    first = TileLog(tmp_path / "log", origin="example.test/log")
    first.append([b"a"])
    again = TileLog(tmp_path / "log")
    assert again.verifier == first.verifier
    again.append([b"b"])
    with pytest.raises(ValueError):
        TileLog(tmp_path / "log", origin="other")


def test_witness_cosigns_and_refuses_a_fork(tmp_path: Path) -> None:
    log = TileLog(tmp_path / "log", origin="example.test/log")
    witness = FakeWitness(log.verifier)
    try:
        key = WitnessKey.parse(witness.spec)
        log = TileLog(tmp_path / "log", witnesses=[key])
        for batch in (3, 300, 1):
            _, _note = log.append([b"x"] * batch)
            assert TileReader(tmp_path / "log").checkpoint().cosigned_by(key.verifier)
        # Forgetting the cosigned size goes through the 409 path and still cosigns.
        (tmp_path / "log" / ".witnesses.json").unlink()
        log.append([b"y"])
        assert TileReader(tmp_path / "log").checkpoint().cosigned_by(key.verifier)
        # The same key over different entries forks the tree: the witness refuses it.
        (tmp_path / "fork").mkdir()
        shutil.copy(tmp_path / "log" / ".key", tmp_path / "fork" / ".key")
        fork = TileLog(tmp_path / "fork", witnesses=[key])
        with pytest.raises(WitnessRefused):
            fork.append([b"z"] * 400)
        assert (
            TileReader(tmp_path / "fork").checkpoint().cosigned_by(key.verifier) is None
        )
    finally:
        witness.close()
