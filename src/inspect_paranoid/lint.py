"""Internal-consistency lint for an inspect `.eval` log.

A tampered log has to stay self-consistent to pass: spans close, every tool call the model asked
for was executed, time runs forwards, and only declared scorers score. Findings carry the sample
key in the message, since one log holds many event streams.

Ported from control-tower's `integrity/eval_lint.py` without its eval-engine rules. Lint is
forensic: a finding is reported and never counts as tamper, since an honest Inspect release can
add event shapes the rules have not seen.
"""

from dataclasses import dataclass

from inspect_ai.event import (
    ModelEvent,
    SandboxEvent,
    ScoreEvent,
    SpanBeginEvent,
    SpanEndEvent,
    ToolEvent,
)
from inspect_ai.log import EvalLog, EvalSample

from inspect_paranoid.projection import sample_key


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    message: str
    seq: int | None


TIME_TOLERANCE_S: float = 0.5


def _declared_scorers(log: EvalLog) -> set[str]:
    declared = {scorer.name for scorer in log.eval.scorers or []}
    for score in (log.results.scores if log.results else None) or []:
        declared.add(score.name)
        declared.add(score.scorer)
    return declared


def lint_sample(sample: EvalSample, scorers: set[str]) -> list[Finding]:
    """Findings for one sample's event stream, in event order."""
    where = f"sample {sample.id}/{sample.epoch}"
    findings: list[Finding] = []
    events = list(sample.events)
    open_spans: dict[str, int] = {}
    offered: dict[str, int] = {}
    previous = None
    for seq, event in enumerate(events, start=1):
        # A sandbox call is logged when it ends but stamped when it began, and they run concurrently.
        if not isinstance(event, SandboxEvent):
            if (
                previous is not None
                and (previous - event.timestamp).total_seconds() > TIME_TOLERANCE_S
            ):
                findings.append(
                    Finding(
                        rule="time_regress",
                        message=f"{where}: {event.event} at {event.timestamp.isoformat()} "
                        f"precedes the previous event",
                        seq=seq,
                    )
                )
            previous = event.timestamp
        if isinstance(event, SpanBeginEvent):
            open_spans[event.id] = seq
        elif isinstance(event, SpanEndEvent):
            if open_spans.pop(event.id, None) is None:
                findings.append(
                    Finding(
                        rule="span_unbalanced",
                        message=f"{where}: span {event.id} ends without beginning",
                        seq=seq,
                    )
                )
        elif isinstance(event, ModelEvent):
            choices = event.output.choices
            calls = choices[0].message.tool_calls if choices else None
            for call in calls or []:
                offered.setdefault(call.id, seq)
        elif isinstance(event, ToolEvent):
            if event.id not in offered:
                findings.append(
                    Finding(
                        rule="tool_call_unoffered",
                        message=f"{where}: tool call {event.id} matches no tool_call in an "
                        f"earlier model output",
                        seq=seq,
                    )
                )
            # Bridged calls carry their result but no `completed`; `pending` marks one still running.
            if event.pending:
                findings.append(
                    Finding(
                        rule="tool_result_missing",
                        message=f"{where}: tool call {event.id} never completed",
                        seq=seq,
                    )
                )
        elif (
            isinstance(event, ScoreEvent)
            and scorers
            and event.scorer is not None
            and event.scorer not in scorers
        ):
            findings.append(
                Finding(
                    rule="scorer_undeclared",
                    message=f"{where}: scorer {event.scorer!r} is not declared by the log",
                    seq=seq,
                )
            )
    findings.extend(
        Finding(
            rule="span_unbalanced",
            message=f"{where}: span {span} begins without ending",
            seq=seq,
        )
        for span, seq in open_spans.items()
    )
    findings.sort(key=lambda finding: (finding.seq or 0, finding.rule))
    return findings


def lint_eval_log(log: EvalLog) -> list[Finding]:
    """Findings for every sample in the log, sample by sample."""
    scorers = _declared_scorers(log)
    return [
        finding
        for sample in sorted(log.samples or [], key=sample_key)
        for finding in lint_sample(sample, scorers)
    ]
