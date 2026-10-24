"""The witness interface.

A witness is somewhere a commitment can be published that the writer of the log cannot rewrite.
A commitment binds `(session, seq, head)` and leaves out wall-clock time, so an auditor holding no
local state can recompute its digest. The encoding matches control-tower's `ct integrity`
checkpoints byte for byte, so either tool can audit the other's witness entries.
"""

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

SAMPLE: str = "checkpoint"
ROOT: str = "checkpoint"
EVENT: str = "event"


@dataclass(frozen=True, slots=True)
class Commitment:
    session: str
    seq: int
    head: str
    kind: str = "checkpoint"

    def canonical(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.canonical()).hexdigest()

    @classmethod
    def from_canonical(cls, data: bytes) -> "Commitment":
        return cls(**json.loads(data))


@dataclass(slots=True)
class Receipt:
    """What a witness hands back on publish; for Rekor v2 it is the only way to find the entry."""

    backend: str
    digest: str
    ref: str
    published_at: str
    commitment: dict[str, Any]
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Found:
    """An entry a witness holds, with the commitment it carries when the witness stores it."""

    backend: str
    ref: str
    digest: str
    commitment: dict[str, Any] | None
    integrated_at: str = ""
    detail: str = ""


@dataclass(slots=True)
class Lookup:
    """What a witness says about one run: its entries, plus anything wrong with the witness itself."""

    found: list[Found] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # The witness's own evidence contradicts itself: a bad signature, a root that does not rebuild.
    tamper: list[str] = field(default_factory=list)
    # What the witness holds cannot be checked: a key that is not pinned, too few cosignatures.
    unverifiable: list[str] = field(default_factory=list)


class Witness(Protocol):
    name: str
    # Whether the witness takes one commitment per sample event, not just per sample and run.
    streams: bool

    def check(self) -> None:
        """Raise if the witness cannot be published to right now."""
        ...

    def publish(self, commitments: list[Commitment]) -> list[Receipt]: ...

    def find(self, run_id: str, receipts: list[Receipt]) -> Lookup:
        """Every entry the witness holds for the run: session `run_id` or `run_id/...`.

        A searchable witness ignores `receipts`; one that cannot be searched (Rekor v2) verifies
        each receipt instead and returns only the ones that check out.

        Raises:
            Exception: The witness could not be reached; the audit reports it as unverifiable.
        """
        ...


def in_run(session: object, run_id: str) -> bool:
    return isinstance(session, str) and (
        session == run_id or session.startswith(run_id + "/")
    )
