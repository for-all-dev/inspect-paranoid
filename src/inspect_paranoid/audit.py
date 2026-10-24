"""The auditor for an Inspect `.eval` log: recompute every commitment, compare with each layer.

The attacker is not the sandboxed agent (unless `sandbox=local`), which cannot reach the file,
but the host process, whoever can write the log store afterwards, or a dishonest harness. So
the manifest beside the log is a convenience: everyone the audit is about can rewrite it. The
witness is the layer that counts.

Verdicts, worst wins: TAMPER (some layer contradicts the log), UNVERIFIABLE (a layer could not
be checked: an unreachable witness, missing receipts), GAP (something was never witnessed), OK.
"""

from dataclasses import dataclass, field
from pathlib import Path

from inspect_ai.log import EvalLog, read_eval_log

from inspect_paranoid.hooks import EVENT, ROOT, sample_session
from inspect_paranoid.lint import lint_eval_log
from inspect_paranoid.projection import (
    Manifest,
    SampleHead,
    eval_manifest,
    event_leaf,
    manifest_path_for,
    read_manifest,
)
from inspect_paranoid.witness import Commitment, Receipt, Witness

OK: str = "ok"
GAP: str = "gap"
TAMPER: str = "tamper"
ABSENT: str = "absent"
UNVERIFIABLE: str = "unverifiable"
FINDINGS: str = "findings"

RANK: dict[str, int] = {
    TAMPER: 3,
    UNVERIFIABLE: 2,
    GAP: 1,
    ABSENT: 0,
    FINDINGS: 0,
    OK: 0,
}
EXIT_CODES: dict[str, int] = {"OK": 0, "TAMPER": 1, "GAP": 2, "UNVERIFIABLE": 3}


def _worse(left: str, right: str) -> str:
    return left if RANK[left] >= RANK[right] else right


@dataclass
class Layer:
    name: str
    status: str
    detail: list[str] = field(default_factory=list)


@dataclass
class Report:
    path: Path
    run_id: str
    layers: list[Layer]

    @property
    def verdict(self) -> str:
        worst = OK
        for layer in self.layers:
            worst = _worse(worst, layer.status)
        return worst.upper() if RANK[worst] else "OK"

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.verdict]

    def render(self) -> str:
        lines = [
            f"log     {self.path}",
            f"run     {self.run_id}",
            f"verdict {self.verdict}",
        ]
        for layer in self.layers:
            lines.append(f"  [{layer.status:>12}] {layer.name}")
            lines.extend(f"                 - {item}" for item in layer.detail)
        return "\n".join(lines)


def expected_commitments(manifest: Manifest) -> dict[str, Commitment]:
    """Every sample and root commitment the run should have published, by session."""
    prefix = f"{manifest.run_id}/{manifest.eval_id}"
    expected = {
        prefix: Commitment(prefix, len(manifest.samples), manifest.digest, kind=ROOT)
    }
    for sample in manifest.samples:
        session = sample_session(
            manifest.run_id, manifest.eval_id, sample.id, sample.epoch
        )
        expected[session] = Commitment(session, sample.seq, sample.digest)
    return expected


def audit_manifest(stored: Manifest, now: Manifest) -> Layer:
    """Compare the manifest written at run end against the recomputed one."""
    detail: list[str] = []
    recomputed = {(s.id, s.epoch): s for s in now.samples}
    for sample in stored.samples:
        current = recomputed.pop((sample.id, sample.epoch), None)
        if current is None:
            detail.append(f"sample {sample.id}/{sample.epoch} is no longer in the log")
        elif current.head != sample.head:
            detail.append(
                f"sample {sample.id}/{sample.epoch} events head {sample.head[:12]} is not the "
                f"recomputed {current.head[:12]}"
            )
        elif current.fields != sample.fields:
            detail.append(
                f"sample {sample.id}/{sample.epoch} fields (scores, messages, output, ...) "
                f"changed: {sample.fields[:12]} is now {current.fields[:12]}"
            )
    detail.extend(
        f"sample {s.id}/{s.epoch} is in the log but not the manifest"
        for s in recomputed.values()
    )
    if stored.root != now.root:
        detail.append(f"root {stored.root[:12]} is not the recomputed {now.root[:12]}")
    if stored.header != now.header:
        detail.append(
            f"header (eval spec, plan, results, reductions) {stored.header[:12]} is now "
            f"{now.header[:12]}"
        )
    if detail:
        return Layer("manifest", TAMPER, detail)
    notes = [f"{len(stored.samples)} heads and the root match"]
    notes.extend(f"the run recorded: {error}" for error in stored.errors)
    return Layer("manifest", GAP if stored.errors else OK, notes)


def _event_index(log: EvalLog) -> dict[str, tuple[int, dict[str, str]]]:
    """Per sample session: the attempt that produced the log's events, and event uuid -> leaf."""
    index: dict[str, tuple[int, dict[str, str]]] = {}
    for sample in log.samples or []:
        session = sample_session(
            log.eval.run_id, log.eval.eval_id, str(sample.id), sample.epoch
        )
        attempt = len(sample.error_retries or []) + 1
        index[session] = (attempt, {str(e.uuid): event_leaf(e) for e in sample.events})
    return index


def audit_witness(
    witness: Witness, log: EvalLog, now: Manifest, receipts: list[Receipt]
) -> Layer:
    """Compare what the witness holds for this run against the recomputed commitments."""
    name = f"witness:{witness.name}"
    prefix = f"{now.run_id}/{now.eval_id}"
    try:
        lookup = witness.find(prefix, receipts)
    except Exception as exc:  # noqa: BLE001 - an unreachable witness is not evidence
        return Layer(name, UNVERIFIABLE, [f"lookup failed: {exc!r}"])
    status = OK
    detail = list(lookup.notes)
    if lookup.tamper:
        status = TAMPER
        detail.extend(lookup.tamper)
    if lookup.unverifiable:
        status = _worse(status, UNVERIFIABLE)
        detail.extend(lookup.unverifiable)
    expected = expected_commitments(now)
    digests = {c.digest: session for session, c in expected.items()}
    events = _event_index(log)
    witnessed: set[str] = set()
    streamed: dict[str, set[str]] = {}
    abandoned = 0
    for entry in lookup.found:
        commitment = entry.commitment or {}
        session = str(commitment.get("session", ""))
        if commitment.get("kind") == EVENT:
            sample, _, rest = session.rpartition("/")
            sample, _, attempt = sample.rpartition("/")
            if sample not in events:
                status = TAMPER
                detail.append(
                    f"{entry.ref}: event {rest} of {sample} was witnessed, the sample is gone"
                )
                continue
            final, leaves = events[sample]
            if attempt.isdigit() and int(attempt) < final:
                abandoned += 1
                continue
            streamed.setdefault(sample, set()).add(rest)
            leaf = leaves.get(rest)
            if leaf is None:
                status = TAMPER
                detail.append(
                    f"{entry.ref}: event {rest} of {sample} was witnessed and is gone"
                )
            elif leaf != commitment.get("head"):
                status = TAMPER
                detail.append(
                    f"{entry.ref}: event {rest} of {sample} changed after it was witnessed"
                )
            continue
        if entry.digest in digests:
            witnessed.add(digests[entry.digest])
        else:
            status = TAMPER
            detail.append(
                f"{entry.ref}: witnessed {session} seq {commitment.get('seq')} head "
                f"{str(commitment.get('head'))[:12]}, which is not what the log now says"
            )
    if not lookup.found and status == OK:
        return Layer(
            name,
            GAP if witness.name != "terminal" else ABSENT,
            [*detail, "the witness holds nothing for this run"],
        )
    missing = sorted(set(expected) - witnessed)
    if missing and lookup.found:
        status = _worse(status, GAP)
        detail.append(
            f"{len(missing)} of {len(expected)} sample and root commitments never witnessed"
        )
        detail.extend(f"  unwitnessed: {session}" for session in missing[:10])
    detail.append(
        f"{len(witnessed)} of {len(expected)} sample and root commitments match the log"
    )
    if streamed or witness.streams:
        total = sum(len(leaves) for _, leaves in events.values())
        seen = sum(len(uuids) for uuids in streamed.values())
        detail.append(f"{seen} of {total} log events were witnessed in flight")
    if abandoned:
        detail.append(f"{abandoned} events from retried attempts excused")
    return Layer(name, status, detail)


def audit_eval_log(
    path: Path, witnesses: list[Witness], manifest_path: Path | None = None
) -> Report:
    """Recompute the heads and root for an `.eval` log and compare them against every layer."""
    log = read_eval_log(str(path), resolve_attachments=True)
    now = eval_manifest(log)
    layers = [
        Layer(
            "log",
            OK,
            [
                f"task {now.task}  model {now.model}  eval {now.eval_id}",
                f"{len(now.samples)} samples  root {now.root}",
            ],
        )
    ]
    stored_at = manifest_path or manifest_path_for(path)
    receipts: list[Receipt] = []
    if stored_at.exists():
        stored = read_manifest(stored_at)
        layers.append(audit_manifest(stored, now))
        receipts = [Receipt(**r) for r in stored.receipts]
    else:
        layers.append(Layer("manifest", ABSENT, [f"no manifest at {stored_at}"]))
    layers.extend(audit_witness(w, log, now, receipts) for w in witnesses)
    findings = lint_eval_log(log)
    layers.append(
        Layer(
            "lint",
            FINDINGS if findings else OK,
            [f"event {f.seq}: {f.rule} {f.message}" for f in findings]
            or ["no findings"],
        )
    )
    return Report(path=path, run_id=now.run_id, layers=layers)


def sample_heads(path: Path) -> tuple[Manifest, list[SampleHead]]:
    manifest = eval_manifest(read_eval_log(str(path), resolve_attachments=True))
    return manifest, manifest.samples
