"""Rekor v2: publish each commitment as a `hashedrekord` v0.0.2 entry on Sigstore's public log.

Rekor v2 is a Tessera tile log with no search index, so an entry can only be found again from
its receipt: the `TransparencyLogEntry` the write returns, holding the log index, an inclusion
proof and the checkpoint that proof is against. Each receipt is complete offline evidence. The
auditor checks, with no call to Rekor:

- the entry body commits to `sha256(commitment)`, signed by the key the receipt names;
- the checkpoint is signed by the log's key (pinned below, or `INSPECT_PARANOID_REKOR_VKEY`);
- the inclusion proof puts the body at its index under that checkpoint's root;
- the checkpoint carries cosignatures from at least `INSPECT_PARANOID_REKOR_QUORUM` (default 2)
  of the pinned public witnesses. A cosignature's timestamp says the entry existed by then;
- the RFC 3161 timestamp, when the receipt has one, is from Sigstore's TSA over the entry's
  signature. Rekor v2 records no integrated time, so this and the cosignatures are the clock.

Then, online, it checks for a split view: Rekor's current checkpoint (signed and cosigned the
same way) must be an append-only extension of every receipt's checkpoint, proven with a
consistency proof built from the log's tiles. If Rekor cannot be reached the offline checks
still stand and the audit says the split-view check was skipped.
`INSPECT_PARANOID_REKOR_OFFLINE=1` skips it on purpose.

The weakness is the one in `logging-proxy/docs/research/integrity/rekor-versions.agents.md`:
without search the attack moves from rewriting to hiding. Whoever can rewrite the log can also
drop its receipts, leaving honest Rekor entries unfindable. Keep the receipts somewhere the
writer cannot reach, or use the tile-log witness, which can be scanned.

Entries are signed with an ECDSA P-256 key made in memory once per process.
"""

import base64
import hashlib
import json
import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from inspect_paranoid import merkle
from inspect_paranoid.note import Checkpoint, Note, Verifier
from inspect_paranoid.witness.base import Commitment, Found, Lookup, Receipt, in_run

DEFAULT_URL: str = "https://log2025-1.rekor.sigstore.dev"
URL_ENV: str = "INSPECT_PARANOID_REKOR_URL"
VKEY_ENV: str = "INSPECT_PARANOID_REKOR_VKEY"
WITNESSES_ENV: str = "INSPECT_PARANOID_REKOR_WITNESSES"
QUORUM_ENV: str = "INSPECT_PARANOID_REKOR_QUORUM"
OFFLINE_ENV: str = "INSPECT_PARANOID_REKOR_OFFLINE"
TSA_ENV: str = "INSPECT_PARANOID_REKOR_TSA"
DEFAULT_QUORUM: int = 2
# Rekor v2 serves its C2SP tlog-tiles API under this prefix: checkpoint, tile/, tile/entries/.
API: str = "api/v2/"
# From Sigstore's production TUF trusted root (checked 2026-10-24). Shards rotate yearly; add the
# next one's key through INSPECT_PARANOID_REKOR_VKEY (comma-separated) until it is listed here.
KNOWN_LOGS: tuple[str, ...] = (
    "log2025-1.rekor.sigstore.dev+cf119915+AbfK5adZJxsI323FwGD2AJJ9F4i89cfDuLdGJBIYntuO",
)
# The public witnesses that cosign Rekor v2's checkpoints, from each operator's own page
# (checked 2026-11-24 against the cosignatures in tests/fixtures/rekor2_entry.json).
# Add more through INSPECT_PARANOID_REKOR_WITNESSES (comma-separated vkeys).
KNOWN_WITNESSES: tuple[str, ...] = (
    # TrustFabric (Google), https://transparency.dev/witnesses/
    "staging.witness.transparency.goog/ring-any-bells+2e1a8dc9+BG5JTpLc3FJtwzgh1Uv+Qelz9qeOH2bfWjS1s0s+y4rL",
    # Mullvad VPN, https://witness.stagemole.eu/about
    "witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv",
    # IPng Networks, https://ipng.ch/s/ct/#witness
    "krabbel.ct.ipng.ch+4b10dbd8+BO4sLOtnhktlqMCejDx9C5LDd+/xZxbmBb6BP9ZD2Def",
    # Geomys, https://navigli.sunlight.geomys.org/
    "witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G",
)
KEY_DETAILS: str = "PKIX_ECDSA_P256_SHA_256"


class Unpinned(ValueError):
    """The evidence names a Rekor log whose key is not pinned: it cannot be checked, not wrong."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _env_list(name: str) -> list[str]:
    return [v.strip() for v in os.environ.get(name, "").split(",") if v.strip()]


def log_verifiers() -> dict[str, Verifier]:
    """Rekor v2 log keys by origin: the pinned shards, plus any named in the environment."""
    verifiers = (Verifier.parse(v) for v in (*KNOWN_LOGS, *_env_list(VKEY_ENV)))
    return {verifier.name: verifier for verifier in verifiers}


def witness_verifiers() -> list[Verifier]:
    """The public witnesses whose cosignatures on a Rekor checkpoint count toward the quorum."""
    return [Verifier.parse(v) for v in (*KNOWN_WITNESSES, *_env_list(WITNESSES_ENV))]


def quorum() -> int:
    return int(os.environ.get(QUORUM_ENV, "").strip() or DEFAULT_QUORUM)


def cosignatures(note: Note) -> dict[str, int]:
    """Valid cosignatures on `note` from pinned witnesses: name -> unix time cosigned."""
    found: dict[str, int] = {}
    for verifier in witness_verifiers():
        at = note.cosigned_by(verifier)
        if at is not None:
            found[verifier.name] = at
    return found


def signed_checkpoint(data: bytes) -> tuple[Note, Checkpoint]:
    """Parse a Rekor checkpoint note and check its log signature.

    Raises:
        Unpinned: The origin has no pinned key.
        ValueError: The note does not parse or is not signed by its log.
    """
    note = Note.parse(data)
    checkpoint = Checkpoint.parse(note.text)
    verifier = log_verifiers().get(checkpoint.origin)
    if verifier is None:
        raise Unpinned(f"no pinned key for the log {checkpoint.origin}")
    if not note.verified_by(verifier):
        raise ValueError(f"the checkpoint is not signed by {checkpoint.origin}")
    return note, checkpoint


@dataclass(frozen=True, slots=True)
class Proven:
    """What a verified Rekor entry establishes."""

    index: int
    checkpoint: Checkpoint
    note: Note
    # The entry's signature bytes: what the RFC 3161 timestamp is over.
    signature: bytes
    cosigned: dict[str, int] = field(default_factory=dict)

    @property
    def witnessed_at(self) -> datetime | None:
        """The earliest time a pinned witness vouched for a tree holding the entry."""
        if not self.cosigned:
            return None
        return datetime.fromtimestamp(min(self.cosigned.values()), UTC)

    def describe(self) -> str:
        when = self.witnessed_at
        stamp = f", by {when.isoformat()}" if when else ""
        return (
            f"tree size {self.checkpoint.size}, {len(self.cosigned)} pinned witness "
            f"cosignatures{stamp}"
        )


def verify_artifact(artifact: bytes, entry: dict[str, Any]) -> Proven:
    """Check a `TransparencyLogEntry` proves `artifact` is in a Rekor v2 log.

    Checks the body, its signature, the checkpoint's log signature and the inclusion proof. The
    cosignatures are returned, not judged: the quorum is the caller's policy.

    Raises:
        Unpinned: The checkpoint's log has no pinned key.
        ValueError: Any part of the entry does not check out.
    """
    try:
        canonical = base64.b64decode(entry["canonicalizedBody"])
        body = json.loads(canonical)
        if (body.get("kind"), body.get("apiVersion")) != ("hashedrekord", "0.0.2"):
            raise ValueError(
                f"unexpected entry kind {body.get('kind')} {body.get('apiVersion')}"
            )
        spec = body["spec"]["hashedRekordV002"]
        if (
            base64.b64decode(spec["data"]["digest"])
            != hashlib.sha256(artifact).digest()
        ):
            raise ValueError("the entry commits to a different digest")
        key = serialization.load_der_public_key(
            base64.b64decode(spec["signature"]["verifier"]["publicKey"]["rawBytes"])
        )
        signature = base64.b64decode(spec["signature"]["content"])
        proof = entry["inclusionProof"]
        index = int(entry["logIndex"])
        path = [base64.b64decode(h) for h in proof["hashes"]]
        envelope = proof["checkpoint"]["envelope"].encode()
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ValueError(f"malformed entry: {exc!r}") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise ValueError("the entry is not signed with an ECDSA key")  # noqa: TRY004
    try:
        key.verify(signature, artifact, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise ValueError("the entry's signature does not verify") from exc
    note, checkpoint = signed_checkpoint(envelope)
    # CLIENTS.md: take the index from the entry, size and root from the verified checkpoint.
    if not merkle.verify_inclusion(
        merkle.leaf_hash(canonical), index, checkpoint.size, path, checkpoint.root
    ):
        raise ValueError("the inclusion proof does not reach the checkpoint's root")
    return Proven(index, checkpoint, note, signature, cosignatures(note))


def verify_entry(commitment: Commitment, entry: dict[str, Any]) -> Proven:
    """`verify_artifact` for a commitment's canonical bytes."""
    return verify_artifact(commitment.canonical(), entry)


def verify_evidence(artifact: bytes, extra: dict[str, Any]) -> tuple[Proven, list[str]]:
    """Verify a stored Rekor receipt (`entry`, optional `timestamp`) for `artifact`.

    Returns what the entry proves and notes on the timestamp. A cosignature quorum shortfall is
    not raised: check `len(proven.cosigned) < quorum()`.

    Raises:
        Unpinned: The log has no pinned key.
        ValueError: The entry or its timestamp does not verify.
    """
    proven = verify_artifact(artifact, extra["entry"])
    notes: list[str] = []
    token = extra.get("timestamp")
    if token:
        from inspect_paranoid.timestamp import verify_timestamp

        try:
            at = verify_timestamp(base64.b64decode(token), proven.signature)
        except ValueError as exc:
            raise ValueError(f"the RFC 3161 timestamp does not verify: {exc}") from exc
        notes.append(f"RFC 3161 timestamp {at.isoformat()}")
    elif extra.get("timestamp_error"):
        notes.append(f"no RFC 3161 timestamp: {extra['timestamp_error']}")
    return proven, notes


class RekorWitness:
    name: str = "rekor"
    streams: bool = False

    def __init__(self, url: str | None = None, timeout: float = 60.0) -> None:
        self.url: str = (url or os.environ.get(URL_ENV) or DEFAULT_URL).rstrip("/")
        self._key: ec.EllipticCurvePrivateKey = ec.generate_private_key(ec.SECP256R1())
        self._client: httpx.Client = httpx.Client(base_url=self.url, timeout=timeout)

    # --- reading the log ----------------------------------------------------------------

    def read(self, rel: str) -> bytes:
        """One file of Rekor's tile API. Raises FileNotFoundError on 404."""
        response = self._client.get(f"/{API}{rel}")
        if response.status_code == 404:
            raise FileNotFoundError(rel)
        response.raise_for_status()
        return response.content

    def current(self) -> tuple[Note, Checkpoint]:
        return signed_checkpoint(self.read("checkpoint"))

    def check(self) -> None:
        try:
            self.current()
        except ValueError as exc:
            raise ValueError(
                f"{self.url}/{API}checkpoint is not signed by a pinned Rekor v2 key: {exc}"
            ) from exc

    # --- writing ------------------------------------------------------------------------

    def _request(self, artifact: bytes, signature: bytes) -> dict[str, Any]:
        public = self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {
            "hashedRekordRequestV002": {
                "digest": _b64(hashlib.sha256(artifact).digest()),
                "signature": {
                    "content": _b64(signature),
                    "verifier": {
                        "publicKey": {"rawBytes": _b64(public)},
                        "keyDetails": KEY_DETAILS,
                    },
                },
            }
        }

    def publish_artifact(self, artifact: bytes) -> tuple[Proven, dict[str, Any]]:
        """Log `artifact`, verify the receipt, timestamp the entry's signature.

        Returns what the entry proves and the evidence to store (`entry`, and `timestamp` or
        `timestamp_error`). A TSA failure does not undo the Rekor entry; it is recorded.
        """
        signature = self._key.sign(artifact, ec.ECDSA(hashes.SHA256()))
        response = self._client.post(
            f"/{API}log/entries", json=self._request(artifact, signature)
        )
        if response.status_code not in (200, 201):
            raise RuntimeError(
                f"rekor write failed: {response.status_code} {response.text[:300]}"
            )
        entry = response.json()
        proven = verify_artifact(artifact, entry)
        extra: dict[str, Any] = {"entry": entry}
        if os.environ.get(TSA_ENV, "1").strip().lower() not in (
            "0",
            "false",
            "no",
            "off",
        ):
            from inspect_paranoid.timestamp import request_timestamp

            try:
                extra["timestamp"] = _b64(request_timestamp(proven.signature))
            except Exception as exc:  # noqa: BLE001 - the entry stands without a timestamp
                extra["timestamp_error"] = repr(exc)
        return proven, extra

    def _publish_one(self, commitment: Commitment) -> Receipt:
        proven, extra = self.publish_artifact(commitment.canonical())
        return Receipt(
            backend=self.name,
            digest=commitment.digest,
            ref=f"{proven.checkpoint.origin}@{proven.index}",
            published_at=datetime.now(UTC).isoformat(),
            commitment=asdict(commitment),
            extra={**extra, "cosigners": sorted(proven.cosigned)},
        )

    def publish(self, commitments: list[Commitment]) -> list[Receipt]:
        # The write returns only once a checkpoint covers the entry, so parallel writes batch.
        with ThreadPoolExecutor(max_workers=min(8, max(1, len(commitments)))) as pool:
            return list(pool.map(self._publish_one, commitments))

    # --- auditing -----------------------------------------------------------------------

    def consistent(self, checkpoints: list[Checkpoint], lookup: Lookup) -> None:
        """Check Rekor's current checkpoint extends each of `checkpoints` (no split view)."""
        if os.environ.get(OFFLINE_ENV, "").strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        ):
            lookup.notes.append(f"split-view check skipped ({OFFLINE_ENV})")
            return
        try:
            note, current = self.current()
        except (httpx.HTTPError, OSError) as exc:
            lookup.notes.append(
                f"split-view check skipped: Rekor's current checkpoint unreachable: {exc!r}"
            )
            return
        except ValueError as exc:
            lookup.tamper.append(f"Rekor's current checkpoint does not verify: {exc}")
            return
        cosigned = cosignatures(note)
        if len(cosigned) < quorum():
            lookup.unverifiable.append(
                f"Rekor's current checkpoint at size {current.size} has {len(cosigned)} pinned "
                f"witness cosignatures, fewer than {quorum()}"
            )
        distinct = {(c.origin, c.size, c.root) for c in checkpoints}
        checked = 0
        for origin, size, root in sorted(distinct):
            if origin != current.origin:
                lookup.notes.append(
                    f"split-view check skipped for {origin}: {self.url} is {current.origin}"
                )
                continue
            if size > current.size:
                lookup.unverifiable.append(
                    f"a receipt's checkpoint at size {size} is ahead of Rekor's current "
                    f"{current.size}"
                )
                continue
            try:
                ok = self._extends(current, size, root)
            except (httpx.HTTPError, OSError, ValueError) as exc:
                lookup.notes.append(
                    f"split-view check for size {size} skipped: tiles unreadable: {exc!r}"
                )
                continue
            if not ok:
                lookup.tamper.append(
                    f"split view: Rekor's checkpoint at size {size} that a receipt holds is "
                    f"not consistent with its current checkpoint at size {current.size}"
                )
            else:
                checked += 1
        if checked:
            lookup.notes.append(
                f"{checked} receipt checkpoints are consistent with Rekor's current one "
                f"(size {current.size}, {len(cosigned)} pinned witness cosignatures)"
            )

    def _extends(self, current: Checkpoint, size: int, root: bytes) -> bool:
        if size == current.size:
            return root == current.root
        from inspect_paranoid.tilehash import TileHashes

        read: Callable[[str], bytes] = self.read
        proof = TileHashes(read, current.size).consistency_proof(size)
        return merkle.verify_consistency(size, current.size, root, current.root, proof)

    def find(self, run_id: str, receipts: list[Receipt]) -> Lookup:
        lookup = Lookup()
        mine = [
            r
            for r in receipts
            if r.backend == self.name and in_run(r.commitment.get("session"), run_id)
        ]
        if not mine:
            lookup.unverifiable.append(
                "no Rekor receipts for this run; Rekor v2 cannot be searched, so whatever it "
                "holds cannot be found"
            )
            return lookup
        checkpoints: list[Checkpoint] = []
        short = 0
        stamped = 0
        for receipt in mine:
            commitment = Commitment(**receipt.commitment)
            try:
                proven, notes = verify_evidence(commitment.canonical(), receipt.extra)
            except Unpinned as exc:
                lookup.unverifiable.append(f"receipt {receipt.ref}: {exc}")
                continue
            except (KeyError, ValueError) as exc:
                lookup.tamper.append(f"receipt {receipt.ref} does not verify: {exc}")
                continue
            checkpoints.append(proven.checkpoint)
            short += len(proven.cosigned) < quorum()
            stamped += bool(receipt.extra.get("timestamp"))
            lookup.found.append(
                Found(
                    backend=self.name,
                    ref=receipt.ref,
                    digest=commitment.digest,
                    commitment=receipt.commitment,
                    integrated_at=(
                        proven.witnessed_at.isoformat() if proven.witnessed_at else ""
                    ),
                    detail="; ".join([proven.describe(), *notes]),
                )
            )
        lookup.notes.append(
            f"{len(lookup.found)} receipts verified offline against pinned Rekor v2 keys, "
            f"{stamped} with an RFC 3161 timestamp"
        )
        times = [f.integrated_at for f in lookup.found if f.integrated_at]
        if times:
            lookup.notes.append(
                f"pinned witnesses vouched for the entries by {max(times)}"
            )
        if short:
            lookup.unverifiable.append(
                f"{short} receipts are on checkpoints with fewer than {quorum()} pinned "
                "witness cosignatures"
            )
        if checkpoints:
            self.consistent(checkpoints, lookup)
        return lookup
