"""A witness that appends commitments as JSONL to a path.

Only a witness across a trust boundary, such as the host writing outside the sandbox it runs.
Under the same uid and filesystem as the writer it is worth nothing.
"""

import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from inspect_paranoid.witness.base import Commitment, Found, Lookup, Receipt, in_run


class FileWitness:
    name: str = "file"
    streams: bool = True

    def __init__(self, path: Path) -> None:
        self.path: Path = path

    def check(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("ab"):
            pass

    def publish(self, commitments: list[Commitment]) -> list[Receipt]:
        now = datetime.now(UTC).isoformat()
        records: list[dict[str, Any]] = [
            {"ts": now, "digest": c.digest, "checkpoint": asdict(c)}
            for c in commitments
        ]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("ab") as handle:
            handle.write(
                b"".join(
                    json.dumps(r, sort_keys=True).encode() + b"\n" for r in records
                )
            )
        return [
            Receipt(self.name, r["digest"], str(self.path), now, r["checkpoint"])
            for r in records
        ]

    def find(self, run_id: str, receipts: list[Receipt]) -> Lookup:
        if not self.path.exists():
            return Lookup(notes=[f"{self.path} does not exist"])
        found = []
        for index, line in enumerate(self.path.read_bytes().splitlines(), start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            if in_run(record["checkpoint"].get("session"), run_id):
                found.append(
                    Found(
                        backend=self.name,
                        ref=f"{self.path}:{index}",
                        digest=record["digest"],
                        commitment=record["checkpoint"],
                        integrated_at=record["ts"],
                    )
                )
        return Lookup(found=found)
