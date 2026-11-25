"""Scripted attacks on a paranoid run, and the verdict each one gets.

The attacker is host-side: it can rewrite the `.eval`, the manifest beside it, the file witness
and the tile log on disk, including the log's signing key. It cannot rewrite what an
independent tlog-witness cosigned (`FakeWitness`) or what Rekor holds.
"""

import json
import os
import shutil
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path

import pytest
from conftest import Run
from inspect_ai import eval as inspect_eval
from inspect_ai.event import ToolEvent
from inspect_ai.log import EvalLog, read_eval_log, write_eval_log
from tasks import arithmetic, mock_model

from inspect_paranoid.audit import TAMPER, Report, audit_eval_log, expected_commitments
from inspect_paranoid.hooks import EVENT, sample_session
from inspect_paranoid.projection import (
    eval_manifest,
    event_leaf,
    manifest_path_for,
    read_manifest,
    write_manifest,
)
from inspect_paranoid.tlog import TileLog, TileReader, WitnessKey
from inspect_paranoid.witness import Commitment, make_witness
from inspect_paranoid.witness.tlog import TileLogWitness


def audit(run: Run, *specs: str) -> Report:
    return audit_eval_log(run.log, [make_witness(s) for s in specs or run.witnesses])


def statuses(report: Report) -> dict[str, str]:
    return {layer.name: layer.status for layer in report.layers}


def rewrite(run: Run, mutate) -> EvalLog:
    log = read_eval_log(str(run.log), resolve_attachments=True)
    mutate(log)
    write_eval_log(log, str(run.log))
    return log


def forge_manifest(run: Run) -> None:
    """Rebuild the manifest so it agrees with the log as it now stands, receipts kept."""
    path = manifest_path_for(run.log)
    stored = read_manifest(path)
    forged = eval_manifest(read_eval_log(str(run.log), resolve_attachments=True))
    forged.receipts, forged.errors = stored.receipts, stored.errors
    write_manifest(forged, path)


def edit_tool_result(log: EvalLog) -> None:
    sample = next(s for s in log.samples or [] if s.id == "s1")
    tool = next(e for e in sample.events if isinstance(e, ToolEvent))
    tool.result = "4"


def every_commitment(log_path: Path) -> list[Commitment]:
    """What an attacker republishes so a rebuilt witness agrees with the forged log."""
    log = read_eval_log(str(log_path), resolve_attachments=True)
    commitments = list(expected_commitments(eval_manifest(log)).values())
    for sample in log.samples or []:
        session = sample_session(
            log.eval.run_id, log.eval.eval_id, str(sample.id), sample.epoch
        )
        commitments.extend(
            Commitment(f"{session}/1/{e.uuid}", i, event_leaf(e), kind=EVENT)
            for i, e in enumerate(sample.events, start=1)
        )
    return commitments


# --- honest runs ------------------------------------------------------------------------


def test_honest_run_is_ok(run: Run) -> None:
    report = audit(run)
    assert report.verdict == "OK", report.render()
    assert statuses(report)["lint"] == "ok", report.render()
    tlog = next(layer for layer in report.layers if layer.name == "witness:tlog")
    assert any("cosigned by witness.test" in d for d in tlog.detail)
    assert any("of 63 log events were witnessed in flight" in d for d in tlog.detail)


def test_honest_rewrite_is_ok(run: Run) -> None:
    """Reading and rewriting the log unchanged (as Inspect's own edit API does) is not tamper."""
    rewrite(run, lambda log: None)
    assert audit(run).verdict == "OK"


# --- attacks on the log -----------------------------------------------------------------


def test_edit_event_is_caught_everywhere(run: Run) -> None:
    rewrite(run, edit_tool_result)
    report = audit(run)
    assert report.verdict == "TAMPER"
    layers = statuses(report)
    assert (
        layers["manifest"] == layers["witness:tlog"] == layers["witness:file"] == TAMPER
    )
    assert any(
        "changed after it was witnessed" in d for l in report.layers for d in l.detail
    )


def test_drop_sample(run: Run) -> None:
    rewrite(run, lambda log: setattr(log, "samples", (log.samples or [])[:-1]))
    report = audit(run)
    assert statuses(report)["witness:tlog"] == TAMPER
    assert any("the sample is gone" in d for l in report.layers for d in l.detail)


def test_edit_and_forge_manifest(run: Run) -> None:
    """The manifest is rewritable by the same attacker, so only the witnesses object."""
    rewrite(run, edit_tool_result)
    forge_manifest(run)
    layers = statuses(audit(run))
    assert layers["manifest"] == "ok"
    assert layers["witness:tlog"] == layers["witness:file"] == TAMPER


def test_delete_manifest(run: Run) -> None:
    rewrite(run, edit_tool_result)
    manifest_path_for(run.log).unlink()
    layers = statuses(audit(run))
    assert layers["manifest"] == "absent"
    assert layers["witness:tlog"] == TAMPER


def test_killed_before_sample_end(run: Run) -> None:
    """With no sample head ever published, the events streamed in flight still catch an edit."""
    kept = [
        line
        for line in run.file.read_text().splitlines()
        if json.loads(line)["checkpoint"]["kind"] == EVENT
    ]
    run.file.write_text("\n".join(kept) + "\n")
    rewrite(run, edit_tool_result)
    forge_manifest(run)
    report = audit(run, f"file:{run.file}")
    assert statuses(report)["witness:file"] == TAMPER


# --- attacks on the tile log ------------------------------------------------------------


def test_rebuild_tlog_with_a_new_key(run: Run) -> None:
    """Throw the log away and build a fresh one agreeing with the edit: the pinned key objects."""
    rewrite(run, edit_tool_result)
    forge_manifest(run)
    shutil.rmtree(run.tlog)
    fresh = TileLog(run.tlog, origin="paranoid.test/log")
    fresh.append([c.canonical() for c in every_commitment(run.log)])
    report = audit(run, f"tlog:{run.tlog}")
    assert statuses(report)["witness:tlog"] == TAMPER
    assert any(
        "not signed by paranoid.test/log" in d for l in report.layers for d in l.detail
    )


def test_rebuild_tlog_with_the_stolen_key(run: Run) -> None:
    """Same key, rewritten entries: the witness will not cosign a tree that forks its history."""
    rewrite(run, edit_tool_result)
    forge_manifest(run)
    for path in run.tlog.iterdir():
        if path.name not in (".key", "vkey"):
            shutil.rmtree(path) if path.is_dir() else path.unlink()
    forged = TileLog(run.tlog, witnesses=[WitnessKey.parse(run.cosigner.spec)])
    with pytest.raises(Exception, match="422|409"):
        forged.append([c.canonical() for c in every_commitment(run.log)])
    report = audit(run, f"tlog:{run.tlog}")
    assert report.verdict == "UNVERIFIABLE", report.render()
    assert any("has not cosigned" in d for l in report.layers for d in l.detail)


def test_rebuild_tlog_with_the_stolen_key_and_no_cosigners_is_missed(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    """By design: a log nobody independent cosigns is worth what its key is worth."""
    monkeypatch.setenv("INSPECT_PARANOID_TLOG_WITNESSES", "")
    rewrite(run, edit_tool_result)
    forge_manifest(run)
    for path in run.tlog.iterdir():
        if path.name not in (".key", "vkey"):
            shutil.rmtree(path) if path.is_dir() else path.unlink()
    TileLogWitness(str(run.tlog), cosigners=[]).publish(every_commitment(run.log))
    assert audit(run, f"tlog:{run.tlog}").verdict == "OK"


def test_tampered_entry_bundle(run: Run) -> None:
    # Each append leaves the previous partial bundle behind; the widest is the live one.
    bundle = run.tlog / "tile" / "entries" / "000.p"
    target = max(bundle.iterdir(), key=lambda p: int(p.name))
    data = bytearray(target.read_bytes())
    at = data.index(b'"seq":') + 6
    data[at] = ord("9") if data[at] != ord("9") else ord("8")
    target.write_bytes(bytes(data))
    report = audit(run, f"tlog:{run.tlog}")
    assert statuses(report)["witness:tlog"] == TAMPER


# --- Rekor anchors on the tile log ------------------------------------------------------


@pytest.fixture
def anchored(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Run]:
    """The golden run, its tile log anchored in an in-process Rekor as at run end."""
    from fake_rekor import FakeRekor

    rekor = FakeRekor(tmp_path / "rekor")
    for key, value in rekor.env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("INSPECT_PARANOID_TLOG_ANCHOR", "rekor")
    receipt = TileLogWitness(str(run.tlog)).anchor(TileReader(run.tlog).checkpoint())
    path = manifest_path_for(run.log)
    manifest = read_manifest(path)
    manifest.receipts.append(asdict(receipt))
    write_manifest(manifest, path)
    yield run
    rekor.close()


def rebuild_with_stolen_key(run: Run, keep: tuple[str, ...] = ()) -> None:
    """Edit, forge the manifest, rebuild the tlog with its own key; nobody cosigns.

    The rebuild republishes a run-end commitment, so anchoring is off while it runs: re-anchoring
    is a separate attack (`test_reanchoring_the_rebuilt_log_is_missed_but_dated`).
    """
    rewrite(run, edit_tool_result)
    forge_manifest(run)
    for path in run.tlog.iterdir():
        if path.name not in (".key", "vkey", *keep):
            shutil.rmtree(path) if path.is_dir() else path.unlink()
    anchor = os.environ.pop("INSPECT_PARANOID_TLOG_ANCHOR", None)
    try:
        TileLogWitness(str(run.tlog), cosigners=[]).publish(every_commitment(run.log))
    finally:
        if anchor is not None:
            os.environ["INSPECT_PARANOID_TLOG_ANCHOR"] = anchor


def strip_anchor_receipts(run: Run) -> None:
    path = manifest_path_for(run.log)
    manifest = read_manifest(path)
    manifest.receipts = [r for r in manifest.receipts if "anchor" not in r["extra"]]
    write_manifest(manifest, path)


def test_anchored_honest_run_is_ok(anchored: Run) -> None:
    report = audit(anchored, f"tlog:{anchored.tlog}")
    assert report.verdict == "OK", report.render()
    assert any(
        "anchored in Rekor at size" in d for l in report.layers for d in l.detail
    )


def test_rebuild_with_the_stolen_key_contradicts_the_anchor(
    anchored: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INSPECT_PARANOID_TLOG_WITNESSES", "")
    rebuild_with_stolen_key(anchored, keep=("anchors.jsonl",))
    report = audit(anchored, f"tlog:{anchored.tlog}")
    assert report.verdict == "TAMPER", report.render()
    assert any(
        "rewritten after it was anchored" in d for l in report.layers for d in l.detail
    )


def test_anchor_in_the_manifest_survives_deleting_anchors_jsonl(
    anchored: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INSPECT_PARANOID_TLOG_WITNESSES", "")
    rebuild_with_stolen_key(anchored)
    assert audit(anchored, f"tlog:{anchored.tlog}").verdict == "TAMPER"


def test_dropping_every_anchor_is_unverifiable(
    anchored: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INSPECT_PARANOID_TLOG_WITNESSES", "")
    rebuild_with_stolen_key(anchored)
    strip_anchor_receipts(anchored)
    report = audit(anchored, f"tlog:{anchored.tlog}")
    assert report.verdict == "UNVERIFIABLE", report.render()
    assert any("no Rekor anchor covers" in d for l in report.layers for d in l.detail)


def test_reanchoring_the_rebuilt_log_is_missed_but_dated(
    anchored: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rekor takes anything: a rebuilt log anchored afresh passes; only the anchor's time tells."""
    monkeypatch.setenv("INSPECT_PARANOID_TLOG_WITNESSES", "")
    rebuild_with_stolen_key(anchored)
    strip_anchor_receipts(anchored)
    TileLogWitness(str(anchored.tlog), cosigners=[]).anchor(
        TileReader(anchored.tlog).checkpoint()
    )
    report = audit(anchored, f"tlog:{anchored.tlog}")
    assert report.verdict == "OK", report.render()
    assert any(", by 20" in d for l in report.layers for d in l.detail)


def test_run_end_anchors_the_tlog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_rekor import FakeRekor

    rekor = FakeRekor(tmp_path / "rekor")
    try:
        for key, value in rekor.env.items():
            monkeypatch.setenv(key, value)
        tlog = tmp_path / "tlog"
        monkeypatch.setenv("INSPECT_PARANOID", f"tlog:{tlog}")
        monkeypatch.setenv("INSPECT_PARANOID_TLOG_ANCHOR", "rekor")
        monkeypatch.delenv("INSPECT_PARANOID_TLOG_VKEY", raising=False)
        monkeypatch.delenv("INSPECT_PARANOID_TLOG_WITNESSES", raising=False)
        [log] = inspect_eval(
            arithmetic(samples=1),
            model=mock_model(1),
            log_dir=str(tmp_path / "logs"),
            display="none",
        )
        monkeypatch.setenv("INSPECT_PARANOID", "")
        assert log.location
        manifest = read_manifest(manifest_path_for(Path(log.location)))
        assert not manifest.errors, manifest.errors
        assert any("anchor" in r["extra"] for r in manifest.receipts)
        assert (tlog / "anchors.jsonl").exists()
        report = audit_eval_log(Path(log.location), [make_witness(f"tlog:{tlog}")])
        assert report.verdict == "OK", report.render()
    finally:
        rekor.close()


# --- strict mode ------------------------------------------------------------------------


def test_strict_mode_refuses_to_generate_unwitnessed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocked = tmp_path / "not-a-dir"
    blocked.write_text("a file where the witness wants a directory")
    monkeypatch.setenv("INSPECT_PARANOID", f"file:{blocked}/w.jsonl")
    monkeypatch.setenv("INSPECT_PARANOID_STRICT", "1")
    [log] = inspect_eval(
        arithmetic(samples=1),
        model=mock_model(1),
        log_dir=str(tmp_path / "logs"),
        display="none",
    )
    [sample] = log.samples or []
    assert sample.limit is not None and sample.limit.type == "custom"
    model_events = [e for e in sample.events if e.event == "model"]
    assert not model_events


# --- Rekor v2 (live) --------------------------------------------------------------------


@pytest.mark.skipif(
    not os.environ.get("INSPECT_PARANOID_LIVE"), reason="writes to public Rekor"
)
def test_rekor_receipts_verify_offline(run: Run) -> None:
    from inspect_paranoid.witness.rekor import RekorWitness

    witness = RekorWitness()
    witness.check()
    commitment = Commitment("live/test/s0/1", 3, "00" * 32)
    [receipt] = witness.publish([commitment])
    assert "timestamp" in receipt.extra, receipt.extra.get("timestamp_error")
    lookup = witness.find("live/test", [receipt])
    assert len(lookup.found) == 1 and not lookup.tamper and not lookup.unverifiable, (
        lookup
    )
    assert "RFC 3161 timestamp" in lookup.found[0].detail
    assert any("consistent with Rekor's current one" in n for n in lookup.notes), lookup
    receipt.commitment = {**receipt.commitment, "head": "11" * 32}
    assert witness.find("live/test", [receipt]).tamper
    assert witness.find("live/test", []).unverifiable


def test_messy_honest_run_is_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No false positive from retries, epochs, a limit, several scorers or the store."""
    from tasks import messy

    tlog = tmp_path / "tlog"
    monkeypatch.setenv("INSPECT_PARANOID", f"tlog:{tlog}")
    monkeypatch.delenv("INSPECT_PARANOID_TLOG_VKEY", raising=False)
    monkeypatch.delenv("INSPECT_PARANOID_TLOG_WITNESSES", raising=False)
    [log] = inspect_eval(
        messy(samples=2),
        model=mock_model(4),
        log_dir=str(tmp_path / "logs"),
        retry_on_error=1,
        message_limit=3,
        display="none",
    )
    monkeypatch.setenv("INSPECT_PARANOID", "")
    assert log.status == "success" and log.location
    samples = log.samples or []
    assert len(samples) == 4 and all(s.error_retries for s in samples)
    assert any(s.limit for s in samples)
    report = audit_eval_log(Path(log.location), [make_witness(f"tlog:{tlog}")])
    assert report.verdict == "OK", report.render()
    assert statuses(report)["lint"] == "ok", report.render()
    tlog_layer = next(layer for layer in report.layers if layer.name == "witness:tlog")
    assert any("events from retried attempts excused" in d for d in tlog_layer.detail)
