"""A witness backed by our own tile log (`inspect_paranoid.tlog`).

Unlike Rekor v2 the log is ours, so it can be scanned: the auditor reads every entry and needs no
receipts. That makes hiding an honest entry impossible without rewriting the log, and rewriting
the log is what the checkpoint signature and the witness cosignatures make evident:

- the checkpoint must be signed by the log key, pinned with `vkey=` (else read from the log,
  which proves nothing against whoever runs it, and the audit says so);
- the entries must rebuild to the checkpoint's root;
- with `cosigners=`, each listed witness must have cosigned the checkpoint. A witness cosigns
  only a checkpoint consistent with every earlier one it cosigned, so a rewritten log cannot
  collect new cosignatures, and an old cosigned checkpoint does not match the rewritten entries.

Spec: `tlog:<dir or URL>`. Options come from the environment so a spec stays one token:
`INSPECT_PARANOID_TLOG_VKEY`, `INSPECT_PARANOID_TLOG_ORIGIN`, and
`INSPECT_PARANOID_TLOG_WITNESSES` (comma-separated `<vkey>@<url>` tlog-witness endpoints,
asked to cosign on every append and required on audit).
"""

import os
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from inspect_paranoid import merkle
from inspect_paranoid.note import Checkpoint, Verifier
from inspect_paranoid.tlog import TileLog, TileReader, WitnessKey
from inspect_paranoid.witness.base import Commitment, Found, Lookup, Receipt, in_run

VKEY_ENV: str = "INSPECT_PARANOID_TLOG_VKEY"
ORIGIN_ENV: str = "INSPECT_PARANOID_TLOG_ORIGIN"
WITNESSES_ENV: str = "INSPECT_PARANOID_TLOG_WITNESSES"


def _env_list(name: str) -> list[str]:
    return [
        item.strip() for item in os.environ.get(name, "").split(",") if item.strip()
    ]


class TileLogWitness:
    name: str = "tlog"
    streams: bool = True

    def __init__(
        self,
        location: str,
        vkey: str | None = None,
        cosigners: list[WitnessKey] | None = None,
    ) -> None:
        self.location: str = location
        self.remote: bool = "://" in location
        vkey = vkey or os.environ.get(VKEY_ENV)
        self.pinned: Verifier | None = Verifier.parse(vkey) if vkey else None
        self.cosigners: list[WitnessKey] = (
            cosigners
            if cosigners is not None
            else [WitnessKey.parse(spec) for spec in _env_list(WITNESSES_ENV)]
        )
        self._log: TileLog | None = None

    @property
    def log(self) -> TileLog:
        if self.remote:
            raise ValueError(
                f"cannot append to {self.location}; publish to a local directory"
            )
        if self._log is None:
            self._log = TileLog(
                Path(self.location).expanduser(),
                origin=os.environ.get(ORIGIN_ENV),
                witnesses=self.cosigners,
            )
            if self.pinned and self.pinned != self._log.verifier:
                raise ValueError(f"{self.location} is not signed by the pinned key")
        return self._log

    def check(self) -> None:
        self.log.checkpoint()

    def publish(self, commitments: list[Commitment]) -> list[Receipt]:
        first, note = self.log.append([c.canonical() for c in commitments])
        size = Checkpoint.parse(note.text).size
        now = datetime.now(UTC).isoformat()
        return [
            Receipt(
                backend=self.name,
                digest=c.digest,
                ref=f"{self.log.origin}@{first + i}",
                published_at=now,
                commitment=asdict(c),
                extra={"index": first + i, "size": size},
            )
            for i, c in enumerate(commitments)
        ]

    def find(self, run_id: str, receipts: list[Receipt]) -> Lookup:
        source = self.location if self.remote else Path(self.location).expanduser()
        reader = TileReader(source)
        lookup = Lookup()
        note = reader.checkpoint()
        verifier = self.pinned
        if verifier is None:
            verifier = Verifier.parse(reader.read("vkey").decode())
            lookup.notes.append(
                f"log key {verifier.vkey} read from the log itself, not pinned: this layer says "
                "nothing against whoever runs the log"
            )
        if not note.verified_by(verifier):
            lookup.tamper.append(f"the checkpoint is not signed by {verifier.name}")
            return lookup
        checkpoint = Checkpoint.parse(note.text)
        for cosigner in self.cosigners:
            at = note.cosigned_by(cosigner.verifier)
            if at is None:
                lookup.unverifiable.append(
                    f"{cosigner.verifier.name} has not cosigned the checkpoint at size "
                    f"{checkpoint.size}"
                )
            else:
                stamp = datetime.fromtimestamp(at, UTC).isoformat()
                lookup.notes.append(f"cosigned by {cosigner.verifier.name} at {stamp}")
        entries = list(reader.entries(checkpoint.size))
        rebuilt = merkle.root_from_hashes([merkle.leaf_hash(e) for e in entries])
        if rebuilt != checkpoint.root:
            lookup.tamper.append(
                f"the {checkpoint.size} entries do not rebuild to the signed root"
            )
            return lookup
        lookup.notes.append(
            f"{checkpoint.origin} size {checkpoint.size}, root rebuilt from entries"
        )
        for index, entry in enumerate(entries):
            try:
                commitment = Commitment.from_canonical(entry)
            except (ValueError, TypeError):
                lookup.notes.append(f"entry {index} is not a commitment; skipped")
                continue
            if in_run(commitment.session, run_id):
                lookup.found.append(
                    Found(
                        backend=self.name,
                        ref=f"{checkpoint.origin}@{index}",
                        digest=commitment.digest,
                        commitment=asdict(commitment),
                    )
                )
        return lookup
