"""The `ti-inspect-v1` projection of an Inspect log, the chain over its events, the manifest.

v0 was control-tower's `integrity/eval_log.py`, and committed to the sample events only.
`inspect-paranoid fuzz` showed that leaves most of what people read uncommitted: scores,
results, the sample's own messages and output, the tools offered to the model, the raw API call,
the eval header. v1 commits to all of them, in three parts:

- **events**: one canonical line per event, chained (below). v1 adds to the model event the
  offered `tools`, `tool_choice`, `config`, the answering `output_model` and a hash of the raw
  `call`; to the score event its
  `scorer` and `intermediate`; to a tool message its `tool_call_id`, `function` and `error`.
- **sample fields**: everything else on the sample, minus `SAMPLE_VOLATILE`, as one hash.
- **header**: the eval spec, plan, results and reductions, minus `HEADER_VOLATILE`, as one hash.

Sample fields and the header are deny-lists, so a field Inspect adds is covered the day it
appears; `exclude_defaults` keeps a new field at its default from changing old heads.
**Changing the projection invalidates every published head.** Treat it as a wire format.

An `.eval` is a zip the harness reassembles at run end, so its bytes are not a stable unit and a
byte-level prefix chain would not survive an honest write. The sample event is the unit: each event
projects to the fields below, one canonical JSON line, chained per sample as below.

## Projection

Every event carries `type` (the inspect event discriminator), `timestamp` and `span_id`, plus:

| event                    | fields                                                |
| ------------------------ | ----------------------------------------------------- |
| `model`                  | `model`, `input` messages, `output` message, `usage`  |
| `tool`                   | `id`, `function`, `arguments`, `result` text, `error` |
| `sandbox`                | `action`, `cmd`, `input`, `result`, `output`          |
| `score`                  | `target`, `value`, `answer`, `explanation`            |
| `span_begin`, `span_end` | `id`, `parent_id`, `name`, `span_type`                |
| `info`                   | `source`, `data`                                      |
| `store`, `state`         | `changes`                                             |
| anything else            | the whole `model_dump(exclude_none=True)`             |

`span_end` carries only `id`; the span's own inspect `type` field is projected as `span_type`, since
`type` already holds the event discriminator.

A message is `(role, text, tool_calls)` and a tool call is `(id, function, arguments)`: the parts a
reader of the transcript acts on. Fields inspect may add or rename are deliberately not projected,
so a version bump does not invalidate every head we ever published.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

from inspect_ai.event import (
    Event,
    InfoEvent,
    ModelEvent,
    SampleInitEvent,
    SandboxEvent,
    ScoreEvent,
    SpanBeginEvent,
    SpanEndEvent,
    StateEvent,
    StoreEvent,
    ToolEvent,
)
from inspect_ai.log import EvalLog, EvalSample
from inspect_ai.model import ChatMessage
from pydantic import BaseModel, Field

from inspect_paranoid import merkle

PROFILE: str = "ti-inspect-v1"
# Left out of the sample-fields hash: committed elsewhere (events), derived or storage detail
# (events_data, attachments, timelines), timing and usage, and what Inspect's own edit API
# changes (invalidation).
SAMPLE_VOLATILE: frozenset[str] = frozenset(
    {
        "events",
        "events_data",
        "attachments",
        "timelines",
        "uuid",
        "started_at",
        "completed_at",
        "total_time",
        "working_time",
        "model_usage",
        "role_usage",
        "invalidation",
    }
)
# Left out of the header hash: identities (already in every witness session), timing and usage
# (`stats`), and what Inspect's edit API rewrites with provenance (`tags`, `metadata`,
# `invalidated`, `log_updates`, `config_updates`).
HEADER_VOLATILE: frozenset[str] = frozenset({"run_id", "eval_id"})
# The ti chain: `head_i = sha256(head_{i-1} || sha256(line_i))`, seeded with this genesis.
GENESIS: str = hashlib.sha256(b"ti-chain-v0").hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _dump(value: Any, exclude: frozenset[str] = frozenset()) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(
            mode="json", exclude_none=True, exclude_defaults=True, exclude=set(exclude)
        )
    return value


def _message(message: ChatMessage) -> dict[str, Any]:
    calls = getattr(message, "tool_calls", None) or []
    projected: dict[str, Any] = {
        "role": message.role,
        "text": message.text,
        "tool_calls": [
            {"id": call.id, "function": call.function, "arguments": call.arguments}
            for call in calls
        ],
    }
    if message.role == "tool":
        projected["tool_call_id"] = message.tool_call_id
        projected["function"] = message.function
        projected["error"] = message.error.message if message.error else None
    return projected


def _fields(event: Event) -> dict[str, Any]:
    if isinstance(event, ModelEvent):
        choices = event.output.choices
        usage = event.output.usage
        return {
            "model": event.model,
            # Which model version actually answered, as the provider reported it.
            "output_model": event.output.model,
            "input": [_message(message) for message in event.input],
            "output": _message(choices[0].message) if choices else None,
            "usage": usage.model_dump(mode="json", exclude_none=True)
            if usage
            else None,
            "tools": [_dump(tool) for tool in event.tools],
            "tool_choice": _dump(event.tool_choice),
            "config": _dump(event.config),
            # The wire payload is large and provider-shaped, so it is committed by hash only.
            "call": _digest(
                {"request": event.call.request, "response": event.call.response}
            )
            if event.call
            else None,
        }
    if isinstance(event, ToolEvent):
        parts = event.result if isinstance(event.result, list) else [event.result]
        return {
            "id": event.id,
            "function": event.function,
            "arguments": event.arguments,
            "result": "".join(
                str(part)
                if isinstance(part, str | int | float | bool)
                else getattr(part, "text", "")
                for part in parts
            ),
            "error": event.error.message if event.error else None,
        }
    if isinstance(event, SandboxEvent):
        return {
            "action": event.action,
            "cmd": event.cmd,
            "input": event.input,
            "result": event.result,
            "output": event.output,
        }
    if isinstance(event, ScoreEvent):
        return {
            "target": event.target,
            "value": event.score.value,
            "answer": event.score.answer,
            "explanation": event.score.explanation,
            "scorer": event.scorer,
            "intermediate": event.intermediate,
        }
    if isinstance(event, SpanBeginEvent):
        return {
            "id": event.id,
            "parent_id": event.parent_id,
            "name": event.name,
            "span_type": event.type,
        }
    if isinstance(event, SpanEndEvent):
        return {"id": event.id}
    if isinstance(event, SampleInitEvent):
        # Inspect drops the sample's sandbox, files and setup when it writes the log.
        return {
            "sample": event.sample.model_dump(
                mode="json", include={"id", "input", "target", "choices", "metadata"}
            ),
            "state": event.state,
        }
    if isinstance(event, InfoEvent):
        return {"source": event.source, "data": event.data}
    if isinstance(event, StoreEvent | StateEvent):
        return {"changes": [change.model_dump(mode="json") for change in event.changes]}
    return event.model_dump(mode="json", exclude_none=True)


def canonical_event(event: Event) -> bytes:
    """One canonical JSON line for a sample event: the projection above, sorted and compact."""
    projected = {
        "type": event.event,
        "timestamp": event.timestamp.isoformat(),
        "span_id": event.span_id,
        **_fields(event),
    }
    line = json.dumps(
        projected, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return line.encode() + b"\n"


def event_leaf(event: Event) -> str:
    """The chain leaf for one event: the SHA-256 of its canonical line."""
    return hashlib.sha256(canonical_event(event)).hexdigest()


def extend_head(head: str, leaf: str) -> str:
    return hashlib.sha256(bytes.fromhex(head) + bytes.fromhex(leaf)).hexdigest()


def sample_key(sample: EvalSample) -> tuple[str, int]:
    """The pair that identifies a sample within its run."""
    return (str(sample.id), sample.epoch)


def sample_fields(sample: EvalSample) -> str:
    """The hash over everything on the sample except its events and `SAMPLE_VOLATILE`."""
    return _digest(_dump(sample, SAMPLE_VOLATILE))


def header_fields(log: EvalLog) -> str:
    """The hash over the eval spec, plan, results and reductions, minus `HEADER_VOLATILE`."""
    return _digest(
        {
            "status": log.status,
            "eval": _dump(log.eval, HEADER_VOLATILE),
            "plan": _dump(log.plan),
            "results": _dump(log.results),
            "reductions": [_dump(r) for r in log.reductions or []],
            "error": _dump(log.error),
        }
    )


def _combine(*hexes: str) -> str:
    return hashlib.sha256(b"".join(bytes.fromhex(h) for h in hexes)).hexdigest()


class SampleHead(BaseModel):
    """One sample's identity, the head of the chain over its events, and its fields' hash."""

    id: str
    epoch: int
    seq: int
    head: str
    fields: str

    @property
    def digest(self) -> str:
        """What a witness holds for the sample: `sha256(head || fields)`."""
        return _combine(self.head, self.fields)

    @property
    def leaf(self) -> str:
        """The run-tree leaf: the sample's digest bound to the sample it belongs to."""
        return f"{self.id}/{self.epoch} {self.digest}"

    @classmethod
    def of(cls, sample: EvalSample) -> "SampleHead":
        head = GENESIS
        for event in sample.events:
            head = extend_head(head, event_leaf(event))
        return cls(
            id=str(sample.id),
            epoch=sample.epoch,
            seq=len(sample.events),
            head=head,
            fields=sample_fields(sample),
        )


def run_root(samples: list[SampleHead]) -> str:
    """The RFC 6962 root over the samples' leaves, in the order given."""
    return merkle.root([sample.leaf.encode() for sample in samples]).hex()


class Manifest(BaseModel):
    """What a run commits to: a head per sample, and the RFC 6962 root over those heads.

    Witness sessions are `<run>/<eval>` for the task, whose head is `sha256(root || header)`,
    `<run>/<eval>/<id>/<epoch>` for a sample (`SampleHead.digest`), and
    `<run>/<eval>/<id>/<epoch>/<attempt>/<event uuid>` for a streamed event. `receipts` are what
    each witness handed back, kept for witnesses that cannot be searched.
    """

    @property
    def digest(self) -> str:
        """What a witness holds for the task: `sha256(root || header)`."""
        return _combine(self.root, self.header)

    profile: str = PROFILE
    run_id: str
    eval_id: str = ""
    task: str
    model: str
    samples: list[SampleHead]
    root: str
    header: str = ""
    receipts: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    @classmethod
    def over(
        cls,
        *,
        run_id: str,
        task: str,
        model: str,
        samples: list[SampleHead],
        **extra: Any,
    ) -> "Manifest":
        """Build a manifest for `samples`, ordered by `(id, epoch)`, and root the tree over them."""
        ordered = sorted(samples, key=lambda s: (s.id, s.epoch))
        return cls(
            run_id=run_id,
            task=task,
            model=model,
            samples=ordered,
            root=run_root(ordered),
            **extra,
        )


def eval_manifest(log: EvalLog) -> Manifest:
    """Recompute the manifest for a log read with `resolve_attachments=True`."""
    return Manifest.over(
        run_id=log.eval.run_id,
        eval_id=log.eval.eval_id,
        task=log.eval.task,
        model=log.eval.model,
        samples=[SampleHead.of(sample) for sample in log.samples or []],
        header=header_fields(log),
    )


def manifest_path_for(log_path: Path) -> Path:
    """Where the run hook writes the manifest for a log."""
    # Not `.json`: inspect reads every `.json` in a log dir as a log and fails on this one.
    return log_path.with_name(log_path.name + ".paranoid")


def write_manifest(manifest: Manifest, path: Path) -> None:
    path.write_text(manifest.model_dump_json(indent=2) + "\n", encoding="utf-8")


def read_manifest(path: Path) -> Manifest:
    """Raises pydantic.ValidationError when the file is not a manifest."""
    return Manifest.model_validate_json(path.read_bytes())
