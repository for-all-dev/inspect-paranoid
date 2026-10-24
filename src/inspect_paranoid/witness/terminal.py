"""A witness that prints each commitment to stderr.

On one machine under one uid the only thing the writer cannot rewrite is what already scrolled
past the human, so an audit against this backend can only say what to compare by hand.
"""

import sys
from dataclasses import asdict
from datetime import UTC, datetime
from typing import TextIO

from inspect_paranoid.witness.base import Commitment, Lookup, Receipt


class TerminalWitness:
    name: str = "terminal"
    streams: bool = False

    def __init__(self, stream: TextIO | None = None) -> None:
        self.stream: TextIO = stream if stream is not None else sys.stderr

    def check(self) -> None:
        return None

    def publish(self, commitments: list[Commitment]) -> list[Receipt]:
        now = datetime.now(UTC).isoformat()
        receipts = []
        for commitment in commitments:
            print(
                f"PARANOID {now} {commitment.digest} {commitment.canonical().decode()}",
                file=self.stream,
                flush=True,
            )
            receipts.append(
                Receipt(self.name, commitment.digest, "stderr", now, asdict(commitment))
            )
        return receipts

    def find(self, run_id: str, receipts: list[Receipt]) -> Lookup:
        printed = sum(1 for r in receipts if r.backend == self.name)
        return Lookup(notes=[f"{printed} digests went to a terminal; compare by hand"])
