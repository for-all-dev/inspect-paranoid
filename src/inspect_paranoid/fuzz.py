"""Mutation-fuzz the auditor: change one field of a log, write it, audit it, and record the verdict.

Every leaf of the log's JSON is a candidate. Leaves are grouped into classes by path, with list
indices replaced by the element's kind (`events[tool]`, `messages[assistant]`, `content[text]`),
and a few concrete leaves per class are mutated. Lists of events, messages and samples are also
shrunk by one element. Each mutant is written with `write_eval_log`, read back exactly as an
auditor would, and audited for real, so the oracle is the product, not a model of it.

A class whose mutants all come back OK is a part of the log nobody commits to: an attacker can
change it and every layer agrees. That list is the point of the exercise.
"""

import re
import shutil
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from inspect_ai.log import EvalLog, read_eval_log, write_eval_log
from pydantic import ValidationError

from inspect_paranoid.audit import audit_eval_log
from inspect_paranoid.projection import manifest_path_for
from inspect_paranoid.witness import Witness

Path_ = tuple[str | int, ...]
ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
# Lists whose elements an attacker would delete outright.
SHRINKABLE = ("samples", "events", "messages", "input")
# Statuses of a mutant, besides the audit verdict.
UNCHANGED = "unchanged"  # writing and reading the log dropped or normalised the change
INVALID = "invalid"  # the mutant is not a valid log
LINT = "lint"  # every layer said OK, but the forensic lint noticed


def _kind(element: Any) -> str:
    if isinstance(element, dict):
        for key in ("event", "role", "type"):
            if isinstance(element.get(key), str):
                return element[key]
    return "*"


def _class(data: Any, path: Path_) -> str:
    out = ""
    node = data
    for step in path:
        if isinstance(step, int):
            out += f"[{_kind(node[step])}]"
        else:
            out += f".{step}" if out else str(step)
        node = node[step]
    return out


def _leaves(node: Any, path: Path_ = ()) -> Iterator[Path_]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, (*path, key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _leaves(value, (*path, index))
    elif node is not None:
        yield path


def _lists(node: Any, path: Path_ = ()) -> Iterator[Path_]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in SHRINKABLE and isinstance(value, list) and value:
                yield (*path, key)
            yield from _lists(value, (*path, key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _lists(value, (*path, index))


def _get(node: Any, path: Path_) -> Any:
    for step in path:
        node = node[step]
    return node


def _mutated(value: Any) -> Any:
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        return value * 2 + 1
    if isinstance(value, str):
        if ISO.match(value):
            try:
                return (
                    datetime.fromisoformat(value) + timedelta(seconds=1)
                ).isoformat()
            except ValueError:
                pass
        return value + "~"
    raise TypeError(type(value))


# Triage for a missed class, first match wins. The order is the order to fix them in.
SEVERITY: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "score",
        re.compile(
            r"^(results|reductions)\b|\.scores\b|events\[score\]\.(scorer|intermediate)"
        ),
    ),
    (
        "transcript",
        re.compile(
            r"^samples\[\*\]\.(messages|output|input|target|choices|metadata|store)\b"
        ),
    ),
    ("offered tools", re.compile(r"events\[model\]\.(tools|tool_choice|config)\b")),
    ("raw call", re.compile(r"events\[model\]\.call\b")),
    ("header", re.compile(r"^(eval|plan|tags|metadata|invalidated|status|error)\b")),
    (
        "volatile",
        re.compile(
            r"working_|_time\b|\.time$|completed|started_at|_at$|uuid|\.id$|usage|tokens|^stats\b|\.model$|message_id|turn_count|\.completion$"
        ),
    ),
)


def severity(cls: str) -> str:
    """Which kind of hole a missed class is; `volatile` ones are left out of the commitment on purpose."""
    for name, pattern in SEVERITY:
        if pattern.search(cls):
            return name
    return "other"


@dataclass
class Mutant:
    cls: str
    path: str
    status: str
    detail: str = ""


@dataclass
class Result:
    mutants: list[Mutant] = field(default_factory=list)

    def by_class(self) -> dict[str, str]:
        """Each class's outcome: the verdict all its mutants agree on, else `mixed:a,b`."""
        seen: dict[str, set[str]] = {}
        for m in self.mutants:
            seen.setdefault(m.cls, set()).add(m.status)
        out = {}
        for cls, statuses in sorted(seen.items()):
            real = statuses - {UNCHANGED, INVALID}
            if not real:
                out[cls] = min(statuses)
            elif len(real) == 1:
                out[cls] = real.pop()
            else:
                out[cls] = "mixed:" + ",".join(sorted(real))
        return out

    def missed(self) -> list[str]:
        return [cls for cls, status in self.by_class().items() if status == "OK"]

    def render(self) -> str:
        by_class = self.by_class()
        counts: dict[str, int] = {}
        for status in by_class.values():
            counts[status] = counts.get(status, 0) + 1
        lines = [
            f"{len(self.mutants)} mutants in {len(by_class)} classes: "
            + ", ".join(f"{n} {status}" for status, n in sorted(counts.items()))
        ]
        groups: dict[str, list[str]] = {}
        for cls in self.missed():
            groups.setdefault(severity(cls), []).append(cls)
        order = [name for name, _ in SEVERITY] + ["other"]
        for name in sorted(groups, key=order.index):
            lines.append(f"missed, {name} ({len(groups[name])}):")
            lines.extend(f"  {cls}" for cls in groups[name])
        return "\n".join(lines)


def _pick(paths: list[Path_], data: Any, per_class: int) -> list[tuple[str, Path_]]:
    """Up to `per_class` concrete paths per class, spread across the class's occurrences."""
    groups: dict[str, list[Path_]] = {}
    for path in paths:
        groups.setdefault(_class(data, path), []).append(path)
    picked = []
    for cls, members in groups.items():
        step = max(1, len(members) // per_class)
        picked.extend((cls, p) for p in members[::step][:per_class])
    return picked


def fuzz(
    log_path: Path,
    witnesses: list[Witness],
    per_class: int = 2,
    manifest_path: Path | None = None,
    progress: Any = None,
) -> Result:
    """Mutate `log_path` one field at a time and audit each mutant against `witnesses`.

    The baseline audit must be OK; otherwise every verdict below it would mean nothing.

    Raises:
        ValueError: The unmutated log does not audit OK.
    """
    manifest_path = manifest_path or manifest_path_for(log_path)
    baseline = audit_eval_log(log_path, witnesses, manifest_path)
    if baseline.verdict != "OK":
        raise ValueError(
            f"the unmutated log audits {baseline.verdict}:\n{baseline.render()}"
        )
    original = read_eval_log(str(log_path), resolve_attachments=True)
    data = original.model_dump(mode="json")
    work = Path(tempfile.mkdtemp(prefix="paranoid-fuzz-"))
    target = work / log_path.name
    jobs: list[tuple[str, Path_, str]] = [
        (cls, path, "edit") for cls, path in _pick(list(_leaves(data)), data, per_class)
    ]
    jobs.extend(
        (f"{_class(data, path)}[-1]", path, "drop")
        for _, path in _pick(list(_lists(data)), data, per_class)
    )
    result = Result()
    try:
        for n, (cls, path, op) in enumerate(jobs):
            if progress:
                progress(n, len(jobs))
            mutant = original.model_dump(mode="json")
            parent, key = _get(mutant, path[:-1]), path[-1]
            if op == "edit":
                parent[key] = _mutated(parent[key])
            else:
                parent[key] = parent[key][:-1]
            shown = ".".join(str(p) for p in path)
            try:
                log = EvalLog.model_validate(mutant)
                write_eval_log(log, str(target))
                back = read_eval_log(str(target), resolve_attachments=True).model_dump(
                    mode="json"
                )
            except (ValidationError, ValueError, TypeError, KeyError) as exc:
                result.mutants.append(Mutant(cls, shown, INVALID, type(exc).__name__))
                continue
            try:
                persisted = _get(back, path) != _get(data, path)
            except (KeyError, IndexError, TypeError):
                persisted = True  # the path is gone, which is itself a change
            if not persisted:
                result.mutants.append(Mutant(cls, shown, UNCHANGED))
                continue
            report = audit_eval_log(target, witnesses, manifest_path)
            flagged = [layer.name for layer in report.layers if layer.status != "ok"]
            status = report.verdict
            if status == "OK" and flagged:
                status = LINT
            result.mutants.append(Mutant(cls, shown, status, ",".join(flagged)))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return result
