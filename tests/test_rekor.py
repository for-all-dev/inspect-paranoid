"""The Rekor v2 witness against an in-process Rekor: receipts, the witness quorum, split views."""

import base64
import json
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
from fake_rekor import FakeRekor

from inspect_paranoid.note import Note, Verifier
from inspect_paranoid.tlog import TileLog
from inspect_paranoid.witness import Commitment, Receipt
from inspect_paranoid.witness.rekor import (
    KNOWN_WITNESSES,
    RekorWitness,
    cosignatures,
    quorum,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def rekor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeRekor]:
    fake = FakeRekor(tmp_path / "rekor")
    for key, value in fake.env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("INSPECT_PARANOID_REKOR_OFFLINE", raising=False)
    yield fake
    fake.close()


def publish(n: int = 3) -> list[Receipt]:
    witness = RekorWitness()
    witness.check()
    return witness.publish(
        [Commitment(f"run/eval/s{i}/1", i, f"{i:064x}") for i in range(n)]
    )


def test_receipts_verify_and_are_consistent(rekor: FakeRekor) -> None:
    receipts = publish()
    lookup = RekorWitness().find("run", receipts)
    assert len(lookup.found) == 3, lookup
    assert not lookup.tamper and not lookup.unverifiable, lookup
    assert all("2 pinned witness cosignatures" in f.detail for f in lookup.found)
    assert any("consistent with Rekor's current one" in n for n in lookup.notes)
    assert all(f.integrated_at for f in lookup.found)


def test_altered_receipt_is_tamper(rekor: FakeRekor) -> None:
    [receipt] = publish(1)
    receipt.commitment = {**receipt.commitment, "head": "ff" * 32}
    assert RekorWitness().find("run", [receipt]).tamper


def test_too_few_cosignatures_is_unverifiable(
    rekor: FakeRekor, monkeypatch: pytest.MonkeyPatch
) -> None:
    receipts = publish(1)
    monkeypatch.setenv("INSPECT_PARANOID_REKOR_QUORUM", "3")
    lookup = RekorWitness().find("run", receipts)
    assert not lookup.tamper
    assert any("fewer than 3" in u for u in lookup.unverifiable), lookup


def test_unpinned_log_is_unverifiable(
    rekor: FakeRekor, monkeypatch: pytest.MonkeyPatch
) -> None:
    receipts = publish(1)
    monkeypatch.setenv("INSPECT_PARANOID_REKOR_VKEY", "")
    lookup = RekorWitness().find("run", receipts)
    assert not lookup.tamper and not lookup.found
    assert any("no pinned key" in u for u in lookup.unverifiable)


def test_split_view_is_tamper(rekor: FakeRekor) -> None:
    """Rekor showed us one tree at publish time and shows everyone another now."""
    receipts = publish(2)
    fork = rekor.root.parent / "fork"
    fork.mkdir()
    shutil.copy(rekor.root / ".key", fork / ".key")
    TileLog(fork).append([f"other {i}".encode() for i in range(5)])
    rekor.root = fork
    lookup = RekorWitness().find("run", receipts)
    assert any("split view" in t for t in lookup.tamper), lookup


def test_offline_skips_the_split_view_check(
    rekor: FakeRekor, monkeypatch: pytest.MonkeyPatch
) -> None:
    receipts = publish(1)
    monkeypatch.setenv("INSPECT_PARANOID_REKOR_OFFLINE", "1")
    rekor.close()
    lookup = RekorWitness().find("run", receipts)
    assert lookup.found and not lookup.tamper
    assert any("split-view check skipped" in n for n in lookup.notes)


def test_unreachable_rekor_keeps_the_offline_verdict(rekor: FakeRekor) -> None:
    receipts = publish(1)
    rekor.close()
    lookup = RekorWitness().find("run", receipts)
    assert lookup.found and not lookup.tamper and not lookup.unverifiable
    assert any("split-view check skipped" in n for n in lookup.notes)


def test_a_timestamp_over_something_else_is_tamper(rekor: FakeRekor) -> None:
    [receipt] = publish(1)
    token = (FIXTURES / "tsa_response.der").read_bytes()
    receipt.extra["timestamp"] = base64.b64encode(token).decode()
    lookup = RekorWitness().find("run", [receipt])
    assert any("RFC 3161" in t for t in lookup.tamper), lookup


def test_real_rekor_checkpoint_meets_the_quorum(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The pinned public witnesses are the ones that cosigned a real Rekor v2 checkpoint."""
    monkeypatch.delenv("INSPECT_PARANOID_REKOR_WITNESSES", raising=False)
    monkeypatch.delenv("INSPECT_PARANOID_REKOR_QUORUM", raising=False)
    entry = json.loads((FIXTURES / "rekor2_entry.json").read_text())
    note = Note.parse(entry["inclusionProof"]["checkpoint"]["envelope"].encode())
    cosigned = cosignatures(note)
    assert len(cosigned) == len(KNOWN_WITNESSES) >= quorum()
    assert {Verifier.parse(v).name for v in KNOWN_WITNESSES} == set(cosigned)
