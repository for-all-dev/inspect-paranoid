"""A witness backed by our own tile log (`inspect_paranoid.tlog`).

Unlike Rekor v2 the log is ours, so it can be scanned: the auditor reads every entry and needs no
receipts. That makes hiding an honest entry impossible without rewriting the log, and rewriting
the log is what the checkpoint signature, the witness cosignatures and the Rekor anchors make
evident:

- the checkpoint must be signed by the log key, pinned with `vkey=` (else read from the log,
  which proves nothing against whoever runs it, and the audit says so);
- the entries must rebuild to the checkpoint's root;
- with `cosigners=`, at least `quorum` of the listed witnesses (default all) must have cosigned
  a checkpoint covering the run: the current one, or `checkpoint.cosigned` when cosigning is
  rate-limited. A witness cosigns only a checkpoint consistent with every earlier one it
  cosigned, so a rewritten log cannot collect new cosignatures, and an old cosigned checkpoint
  does not match the rewritten entries;
- with anchoring on, every run end also logs the log's checkpoint to Rekor v2, and the receipt
  goes in `anchors.jsonl` and the run's manifest. Each anchored checkpoint the auditor can find
  must be a prefix of the log as it stands; with `INSPECT_PARANOID_TLOG_ANCHOR` set on audit, one
  must also cover the run. So a log rebuilt with its own stolen key, which no cosigner would
  catch if there are none, contradicts Rekor instead. What anchoring cannot stop is a rebuilt
  log anchored again afterwards: the audit prints when pinned witnesses saw each anchor, and that
  time has to be judged against when the run happened.

Spec: `tlog:<dir or URL>`. Options come from the environment so a spec stays one token:
`INSPECT_PARANOID_TLOG_VKEY`, `INSPECT_PARANOID_TLOG_ORIGIN`,
`INSPECT_PARANOID_TLOG_WITNESSES` (comma-separated `<vkey>@<url>` tlog-witness endpoints),
`INSPECT_PARANOID_TLOG_QUORUM` (how many must cosign; default all),
`INSPECT_PARANOID_TLOG_COSIGN_INTERVAL` (seconds between cosigning requests; run ends always ask),
`INSPECT_PARANOID_TLOG_ANCHOR` (`rekor` or `rekor:<url>`: anchor at run end, require on audit).
"""

import hashlib
import json
import os
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from inspect_paranoid import merkle
from inspect_paranoid.note import Checkpoint, Note, Verifier
from inspect_paranoid.tlog import TileLog, TileReader, WitnessKey
from inspect_paranoid.witness.base import Commitment, Found, Lookup, Receipt, in_run

VKEY_ENV: str = "INSPECT_PARANOID_TLOG_VKEY"
ORIGIN_ENV: str = "INSPECT_PARANOID_TLOG_ORIGIN"
WITNESSES_ENV: str = "INSPECT_PARANOID_TLOG_WITNESSES"
QUORUM_ENV: str = "INSPECT_PARANOID_TLOG_QUORUM"
INTERVAL_ENV: str = "INSPECT_PARANOID_TLOG_COSIGN_INTERVAL"
ANCHOR_ENV: str = "INSPECT_PARANOID_TLOG_ANCHOR"
ANCHORS: str = "anchors.jsonl"
COSIGNED: str = "checkpoint.cosigned"
# The kind of a run-end commitment (`hooks.ROOT`); importing hooks here would be circular.
ROOT_KIND: str = "root"


def _env_list(name: str) -> list[str]:
    return [
        item.strip() for item in os.environ.get(name, "").split(",") if item.strip()
    ]


def anchor_url() -> str | None:
    """The Rekor URL to anchor to ("" for the default), or None when anchoring is off."""
    value = os.environ.get(ANCHOR_ENV, "").strip()
    if value.lower() in ("", "0", "false", "no", "off"):
        return None
    kind, _, url = value.partition(":")
    if kind not in ("rekor", "1", "true", "yes", "on"):
        raise ValueError(f"{ANCHOR_ENV}={value!r}: expected rekor or rekor:<url>")
    return url


class TileLogWitness:
    name: str = "tlog"
    streams: bool = True

    def __init__(
        self,
        location: str,
        vkey: str | None = None,
        cosigners: list[WitnessKey] | None = None,
        quorum: int | None = None,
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
        configured = os.environ.get(QUORUM_ENV, "").strip()
        self.quorum: int = (
            quorum
            if quorum is not None
            else int(configured)
            if configured
            else len(self.cosigners)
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
                cosign_interval=float(os.environ.get(INTERVAL_ENV, "").strip() or 0),
            )
            if self.pinned and self.pinned != self._log.verifier:
                raise ValueError(f"{self.location} is not signed by the pinned key")
        return self._log

    def check(self) -> None:
        self.log.checkpoint()
        anchor_url()

    def publish(self, commitments: list[Commitment]) -> list[Receipt]:
        ends_run = any(c.kind == ROOT_KIND for c in commitments)
        first, note = self.log.append(
            [c.canonical() for c in commitments], cosign=True if ends_run else None
        )
        size = Checkpoint.parse(note.text).size
        now = datetime.now(UTC).isoformat()
        receipts = [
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
        url = anchor_url()
        if ends_run and url is not None:
            try:
                receipts.append(self.anchor(note, url or None))
            except Exception as exc:
                raise RuntimeError(
                    f"appended at {first}, but anchoring the checkpoint at size {size} in "
                    f"Rekor failed: {exc!r}"
                ) from exc
        return receipts

    def anchor(self, note: Note, url: str | None = None) -> Receipt:
        """Log `note` (a checkpoint of this log) to Rekor v2 and keep the receipt beside it."""
        from inspect_paranoid.witness.rekor import RekorWitness

        artifact = note.render()
        proven, evidence = RekorWitness(url).publish_artifact(artifact)
        anchor = {"note": artifact.decode(), **evidence}
        with (Path(self.location).expanduser() / ANCHORS).open("a") as handle:
            handle.write(json.dumps(anchor, sort_keys=True) + "\n")
        size = Checkpoint.parse(note.text).size
        return Receipt(
            backend=self.name,
            digest=hashlib.sha256(artifact).hexdigest(),
            ref=f"{self.log.origin}@size {size} -> {proven.checkpoint.origin}@{proven.index}",
            published_at=datetime.now(UTC).isoformat(),
            commitment={},
            extra={"anchor": anchor},
        )

    # --- auditing -----------------------------------------------------------------------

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
        entries = list(reader.entries(checkpoint.size))
        leaves = [merkle.leaf_hash(e) for e in entries]
        if merkle.root_from_hashes(leaves) != checkpoint.root:
            lookup.tamper.append(
                f"the {checkpoint.size} entries do not rebuild to the signed root"
            )
            return lookup
        lookup.notes.append(
            f"{checkpoint.origin} size {checkpoint.size}, root rebuilt from entries"
        )
        last = -1
        for index, entry in enumerate(entries):
            try:
                commitment = Commitment.from_canonical(entry)
            except (ValueError, TypeError):
                lookup.notes.append(f"entry {index} is not a commitment; skipped")
                continue
            if in_run(commitment.session, run_id):
                last = index
                lookup.found.append(
                    Found(
                        backend=self.name,
                        ref=f"{checkpoint.origin}@{index}",
                        digest=commitment.digest,
                        commitment=asdict(commitment),
                    )
                )
        # The run is covered by a checkpoint of at least this size.
        need = last + 1 if last >= 0 else checkpoint.size
        if self.cosigners:
            self._cosigned(reader, verifier, note, checkpoint, leaves, need, lookup)
        self._anchored(reader, verifier, checkpoint, leaves, need, receipts, lookup)
        return lookup

    def _prefix_matches(
        self, leaves: list[bytes], current: Checkpoint, other: Checkpoint
    ) -> bool:
        return (
            other.origin == current.origin
            and other.size <= current.size
            and merkle.root_from_hashes(leaves[: other.size]) == other.root
        )

    def _cosigned(
        self,
        reader: TileReader,
        verifier: Verifier,
        note: Note,
        checkpoint: Checkpoint,
        leaves: list[bytes],
        need: int,
        lookup: Lookup,
    ) -> None:
        """Count cosigners of a checkpoint that covers the run, and check it is a prefix."""
        candidates = [(note, checkpoint)]
        try:
            older = Note.parse(reader.read(COSIGNED))
        except FileNotFoundError:
            older = None
        if older is not None:
            if not older.verified_by(verifier):
                lookup.tamper.append(f"{COSIGNED} is not signed by {verifier.name}")
            else:
                cosigned = Checkpoint.parse(older.text)
                if not self._prefix_matches(leaves, checkpoint, cosigned):
                    lookup.tamper.append(
                        f"the cosigned checkpoint at size {cosigned.size} is not a prefix of "
                        "the log's entries: the log was rewritten after it was cosigned"
                    )
                elif cosigned.size >= need:
                    candidates.append((older, cosigned))
        signed: dict[str, tuple[int, int]] = {}
        for cosigner in self.cosigners:
            for candidate, at_size in candidates:
                at = candidate.cosigned_by(cosigner.verifier)
                if at is not None:
                    signed[cosigner.verifier.name] = (at, at_size.size)
                    break
        for name, (at, size) in sorted(signed.items()):
            stamp = datetime.fromtimestamp(at, UTC).isoformat()
            lookup.notes.append(f"cosigned by {name} at {stamp} (size {size})")
        missing = [
            c.verifier.name for c in self.cosigners if c.verifier.name not in signed
        ]
        if len(signed) < self.quorum:
            lookup.unverifiable.append(
                f"{len(signed)} of {len(self.cosigners)} witnesses cosigned a checkpoint "
                f"covering this run (size >= {need}), fewer than {self.quorum}; "
                + "; ".join(f"{name} has not cosigned" for name in missing)
            )
        elif missing:
            lookup.notes.append(
                f"quorum {self.quorum} met; not cosigned by: {', '.join(missing)}"
            )

    def _anchors(
        self, reader: TileReader, receipts: list[Receipt]
    ) -> list[dict[str, Any]]:
        found: dict[str, dict[str, Any]] = {}
        try:
            lines = reader.read(ANCHORS).decode().splitlines()
        except FileNotFoundError:
            lines = []
        for line in lines:
            if line.strip():
                anchor = json.loads(line)
                found[anchor["note"]] = anchor
        for receipt in receipts:
            anchor = (
                receipt.extra.get("anchor") if receipt.backend == self.name else None
            )
            if anchor:
                found[anchor["note"]] = anchor
        return list(found.values())

    def _anchored(
        self,
        reader: TileReader,
        verifier: Verifier,
        checkpoint: Checkpoint,
        leaves: list[bytes],
        need: int,
        receipts: list[Receipt],
        lookup: Lookup,
    ) -> None:
        """Every anchor must be a prefix of the log; with anchoring on, one must cover the run."""
        from inspect_paranoid.witness.rekor import Unpinned, verify_evidence
        from inspect_paranoid.witness.rekor import quorum as rekor_quorum

        required = os.environ.get(ANCHOR_ENV, "").strip().lower() not in (
            "",
            "0",
            "false",
            "no",
            "off",
        )
        covered = 0
        for anchor in self._anchors(reader, receipts):
            artifact = anchor["note"].encode()
            try:
                proven, notes = verify_evidence(artifact, anchor)
                anchored_note = Note.parse(artifact)
                anchored = Checkpoint.parse(anchored_note.text)
            except Unpinned as exc:
                lookup.unverifiable.append(f"anchor: {exc}")
                continue
            except (KeyError, ValueError) as exc:
                lookup.tamper.append(f"an anchor does not verify: {exc}")
                continue
            if not anchored_note.verified_by(verifier):
                lookup.tamper.append(
                    f"the checkpoint anchored at Rekor index {proven.index} is not signed by "
                    f"{verifier.name}"
                )
                continue
            if not self._prefix_matches(leaves, checkpoint, anchored):
                lookup.tamper.append(
                    f"the checkpoint at size {anchored.size} anchored in Rekor (index "
                    f"{proven.index}) is not a prefix of the log as it stands: the log was "
                    "rewritten after it was anchored"
                )
                continue
            if len(proven.cosigned) < rekor_quorum():
                lookup.unverifiable.append(
                    f"the anchor at size {anchored.size} is on a Rekor checkpoint with "
                    f"{len(proven.cosigned)} pinned witness cosignatures, fewer than "
                    f"{rekor_quorum()}"
                )
                continue
            covered = max(covered, anchored.size)
            lookup.notes.append(
                f"anchored in Rekor at size {anchored.size}: "
                + "; ".join([proven.describe(), *notes])
            )
        if required and covered < need:
            lookup.unverifiable.append(
                f"no Rekor anchor covers this run (needs size >= {need}, anchored up to "
                f"{covered})"
            )
