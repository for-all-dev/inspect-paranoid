"""The `ti-inspect-v0` projection of Inspect sample events, the chain over it, the run manifest.

Ported byte for byte from control-tower's `integrity/eval_log.py`: a head computed here equals
one computed by `ct integrity eval-chain`. **Changing the projection invalidates every published
head.** Treat `canonical_event` as a wire format, not an implementation detail.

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

PROFILE: str = "ti-inspect-v0"
# The ti chain: `head_i = sha256(head_{i-1} || sha256(line_i))`, seeded with this genesis.
GENESIS: str = hashlib.sha256(b"ti-chain-v0").hexdigest()


def _message(message: ChatMessage) -> dict[str, Any]:
    calls = getattr(message, "tool_calls", None) or []
    return {
        "role": message.role,
        "text": message.text,
        "tool_calls": [
            {"id": call.id, "function": call.function, "arguments": call.arguments}
            for call in calls
        ],
    }


def _fields(event: Event) -> dict[str, Any]:
    if isinstance(event, ModelEvent):
        choices = event.output.choices
        usage = event.output.usage
        return {
            "model": event.model,
            "input": [_message(message) for message in event.input],
            "output": _message(choices[0].message) if choices else None,
            "usage": usage.model_dump(mode="json", exclude_none=True)
            if usage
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


class SampleHead(BaseModel):
    """One sample's identity and the head of the chain over its events."""

    id: str
    epoch: int
    seq: int
    head: str

    @property
    def leaf(self) -> str:
        """The run-tree leaf: the head bound to the sample it belongs to."""
        return f"{self.id}/{self.epoch} {self.head}"

    @classmethod
    def of(cls, sample: EvalSample) -> "SampleHead":
        head = GENESIS
        for event in sample.events:
            head = extend_head(head, event_leaf(event))
        return cls(
            id=str(sample.id), epoch=sample.epoch, seq=len(sample.events), head=head
        )


def run_root(samples: list[SampleHead]) -> str:
    """The RFC 6962 root over the samples' leaves, in the order given."""
    return merkle.root([sample.leaf.encode() for sample in samples]).hex()


class Manifest(BaseModel):
    """What a run commits to: a head per sample, and the RFC 6962 root over those heads.

    The witness session for a sample head is `<run_id>/<id>/<epoch>`, for a streamed event
    `<run_id>/<id>/<epoch>/<event uuid>`, and for the root `<run_id>`. `receipts` are what each
    witness handed back, kept for witnesses that cannot be searched.
    """

    profile: str = PROFILE
    run_id: str
    eval_id: str = ""
    task: str
    model: str
    samples: list[SampleHead]
    root: str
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
