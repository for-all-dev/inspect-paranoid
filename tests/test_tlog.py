"""The tile log: layout, rebuilding from tiles and entries, and tlog-witness cosigning."""

import shutil
from pathlib import Path

import pytest
from fake_witness import FakeWitness

from inspect_paranoid import merkle
from inspect_paranoid.note import Checkpoint, Note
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


def test_cosign_interval_and_the_cosigned_checkpoint(tmp_path: Path) -> None:
    """Rate-limited cosigning: later appends go uncosigned, `checkpoint.cosigned` still covers."""
    from inspect_paranoid.witness import Commitment
    from inspect_paranoid.witness.tlog import TileLogWitness

    log = TileLog(tmp_path / "log", origin="example.test/log")
    witness = FakeWitness(log.verifier)
    try:
        key = WitnessKey.parse(witness.spec)
        log = TileLog(tmp_path / "log", witnesses=[key], cosign_interval=3600)
        early = Commitment("run-a/eval/s/1", 1, "00" * 32).canonical()
        log.append([early])  # the first append is due
        log.append([Commitment("run-b/eval/s/1", 1, "11" * 32).canonical()])
        reader = TileReader(tmp_path / "log")
        assert reader.checkpoint().cosigned_by(key.verifier) is None
        cosigned = Note.parse(reader.read("checkpoint.cosigned"))
        assert Checkpoint.parse(cosigned.text).size == 1
        audit = TileLogWitness(
            str(tmp_path / "log"), vkey=log.verifier.vkey, cosigners=[key]
        )
        a = audit.find("run-a", [])
        assert len(a.found) == 1 and not a.unverifiable and not a.tamper, a
        b = audit.find("run-b", [])
        assert any("has not cosigned" in u for u in b.unverifiable), b
        log.append([b"forced"], cosign=True)
        assert not audit.find("run-b", []).unverifiable
        log.append([b"later"])
        log.cosign_now()
        assert TileReader(tmp_path / "log").checkpoint().cosigned_by(key.verifier)
    finally:
        witness.close()


def test_rewrite_contradicts_the_cosigned_checkpoint(tmp_path: Path) -> None:
    from inspect_paranoid.witness.tlog import TileLogWitness

    log = TileLog(tmp_path / "log", origin="example.test/log")
    witness = FakeWitness(log.verifier)
    try:
        key = WitnessKey.parse(witness.spec)
        TileLog(tmp_path / "log", witnesses=[key]).append([b"a", b"b"])
        cosigned = (tmp_path / "log" / "checkpoint.cosigned").read_bytes()
        for path in (tmp_path / "log").iterdir():
            if path.name not in (".key", "vkey"):
                shutil.rmtree(path) if path.is_dir() else path.unlink()
        TileLog(tmp_path / "log").append([b"a", b"x", b"y"])
        (tmp_path / "log" / "checkpoint.cosigned").write_bytes(cosigned)
        lookup = TileLogWitness(
            str(tmp_path / "log"), vkey=log.verifier.vkey, cosigners=[key]
        ).find("", [])
        assert any("rewritten after it was cosigned" in t for t in lookup.tamper)
    finally:
        witness.close()


def test_witness_quorum(tmp_path: Path) -> None:
    from inspect_paranoid.witness.tlog import TileLogWitness

    log = TileLog(tmp_path / "log", origin="example.test/log")
    up, down = (
        FakeWitness(log.verifier, "up.test"),
        FakeWitness(log.verifier, "down.test"),
    )
    try:
        keys = [WitnessKey.parse(up.spec), WitnessKey.parse(down.spec)]
        down.close()
        with pytest.raises(WitnessRefused):
            TileLog(tmp_path / "log", witnesses=keys, timeout=2).append([b"a"])

        def audit(quorum: int | None):
            return TileLogWitness(
                str(tmp_path / "log"),
                vkey=log.verifier.vkey,
                cosigners=keys,
                quorum=quorum,
            ).find("", [])

        assert any("down.test has not cosigned" in u for u in audit(None).unverifiable)
        one = audit(1)
        assert not one.unverifiable
        assert any("quorum 1 met; not cosigned by: down.test" in n for n in one.notes)
    finally:
        up.close()


def test_onboard_prints_a_log_list_entry(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from inspect_paranoid.cli import app

    log = TileLog(tmp_path / "log", origin="evals.example.org/paranoid")
    result = CliRunner().invoke(
        app,
        [
            "tlog",
            "onboard",
            str(tmp_path / "log"),
            "--contact",
            "ops@example.org",
            "--qpd",
            "288",
            "--list",
            "staging",
        ],
    )
    assert result.exit_code == 0, result.output
    entry = f"vkey {log.verifier.vkey}\nqpd 288\ncontact ops@example.org\n"
    assert entry in result.output
    assert "INSPECT_PARANOID_TLOG_COSIGN_INTERVAL=300" in result.output
    assert "WARNING" not in result.output
    bad = TileLog(tmp_path / "bad", origin="paranoid-local")
    result = CliRunner().invoke(
        app, ["tlog", "onboard", str(tmp_path / "bad"), "--contact", "x"]
    )
    assert "WARNING" in result.output and bad.origin in result.output
