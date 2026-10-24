"""Rekor v2: publish each commitment as a `hashedrekord` v0.0.2 entry on Sigstore's public log.

Rekor v2 is a Tessera tile log with no search index, so an entry can only be found again from
its receipt: the `TransparencyLogEntry` the write returns, holding the log index, an inclusion
proof and the checkpoint that proof is against. Each receipt is complete offline evidence. The
auditor checks, with no call to Rekor:

- the entry body commits to `sha256(commitment)`, signed by the key the receipt names;
- the checkpoint is signed by the log's key (pinned below, or `INSPECT_PARANOID_REKOR_VKEY`);
- the inclusion proof puts the body at its index under that checkpoint's root.

The weakness is the one in `logging-proxy/docs/research/integrity/rekor-versions.agents.md`:
without search the attack moves from rewriting to hiding. Whoever can rewrite the log can also
drop its receipts, leaving honest Rekor entries unfindable. Keep the receipts somewhere the
writer cannot reach, or use the tile-log witness, which can be scanned.

Entries are signed with an ECDSA P-256 key made in memory once per process. Rekor v2 returns no
integrated time; an RFC 3161 timestamp is not requested yet.
"""

import base64
import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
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
# From Sigstore's production TUF trusted root (checked 2026-10-24). Shards rotate yearly; add the
# next one's key through INSPECT_PARANOID_REKOR_VKEY (comma-separated) until it is listed here.
KNOWN_LOGS: tuple[str, ...] = (
    "log2025-1.rekor.sigstore.dev+cf119915+AbfK5adZJxsI323FwGD2AJJ9F4i89cfDuLdGJBIYntuO",
)
KEY_DETAILS: str = "PKIX_ECDSA_P256_SHA_256"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def log_verifiers() -> dict[str, Verifier]:
    """Rekor v2 log keys by origin: the pinned shards, plus any named in the environment."""
    extra = [v for v in os.environ.get(VKEY_ENV, "").split(",") if v.strip()]
    verifiers = (Verifier.parse(vkey) for vkey in (*KNOWN_LOGS, *extra))
    return {verifier.name: verifier for verifier in verifiers}


def verify_entry(
    commitment: Commitment, entry: dict[str, Any]
) -> tuple[Checkpoint, Note]:
    """Check a `TransparencyLogEntry` proves `commitment` is in a Rekor v2 log.

    Raises:
        ValueError: Any part of the entry does not check out.
    """
    body = json.loads(base64.b64decode(entry["canonicalizedBody"]))
    if (body.get("kind"), body.get("apiVersion")) != ("hashedrekord", "0.0.2"):
        raise ValueError(
            f"unexpected entry kind {body.get('kind')} {body.get('apiVersion')}"
        )
    spec = body["spec"]["hashedRekordV002"]
    artifact = commitment.canonical()
    if base64.b64decode(spec["data"]["digest"]) != hashlib.sha256(artifact).digest():
        raise ValueError("the entry commits to a different digest")
    key = serialization.load_der_public_key(
        base64.b64decode(spec["signature"]["verifier"]["publicKey"]["rawBytes"])
    )
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise ValueError("the entry is not signed with an ECDSA key")  # noqa: TRY004
    try:
        key.verify(
            base64.b64decode(spec["signature"]["content"]),
            artifact,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as exc:
        raise ValueError("the entry's signature does not verify") from exc
    proof = entry["inclusionProof"]
    note = Note.parse(proof["checkpoint"]["envelope"].encode())
    checkpoint = Checkpoint.parse(note.text)
    verifier = log_verifiers().get(checkpoint.origin)
    if verifier is None:
        raise ValueError(f"no pinned key for the log {checkpoint.origin}")
    if not note.verified_by(verifier):
        raise ValueError(f"the checkpoint is not signed by {checkpoint.origin}")
    leaf = merkle.leaf_hash(base64.b64decode(entry["canonicalizedBody"]))
    path = [base64.b64decode(h) for h in proof["hashes"]]
    # CLIENTS.md: take the index from the entry, size and root from the verified checkpoint.
    if not merkle.verify_inclusion(
        leaf, int(entry["logIndex"]), checkpoint.size, path, checkpoint.root
    ):
        raise ValueError("the inclusion proof does not reach the checkpoint's root")
    return checkpoint, note


class RekorWitness:
    name: str = "rekor"
    streams: bool = False

    def __init__(self, url: str | None = None, timeout: float = 60.0) -> None:
        self.url: str = (url or os.environ.get(URL_ENV) or DEFAULT_URL).rstrip("/")
        self._key: ec.EllipticCurvePrivateKey = ec.generate_private_key(ec.SECP256R1())
        self._client: httpx.Client = httpx.Client(base_url=self.url, timeout=timeout)

    def check(self) -> None:
        response = self._client.get("/checkpoint")
        response.raise_for_status()
        note = Note.parse(response.content)
        checkpoint = Checkpoint.parse(note.text)
        verifier = log_verifiers().get(checkpoint.origin)
        if verifier is None or not note.verified_by(verifier):
            raise ValueError(
                f"{self.url}/checkpoint is not signed by a pinned Rekor v2 key"
            )

    def _request(self, artifact: bytes) -> dict[str, Any]:
        public = self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {
            "hashedRekordRequestV002": {
                "digest": _b64(hashlib.sha256(artifact).digest()),
                "signature": {
                    "content": _b64(
                        self._key.sign(artifact, ec.ECDSA(hashes.SHA256()))
                    ),
                    "verifier": {
                        "publicKey": {"rawBytes": _b64(public)},
                        "keyDetails": KEY_DETAILS,
                    },
                },
            }
        }

    def _publish_one(self, commitment: Commitment) -> Receipt:
        response = self._client.post(
            "/api/v2/log/entries", json=self._request(commitment.canonical())
        )
        if response.status_code not in (200, 201):
            raise RuntimeError(
                f"rekor write failed: {response.status_code} {response.text[:300]}"
            )
        entry = response.json()
        checkpoint, note = verify_entry(commitment, entry)
        return Receipt(
            backend=self.name,
            digest=commitment.digest,
            ref=f"{checkpoint.origin}@{entry['logIndex']}",
            published_at=datetime.now(UTC).isoformat(),
            commitment=asdict(commitment),
            extra={"entry": entry, "cosigners": [s.name for s in note.signatures[1:]]},
        )

    def publish(self, commitments: list[Commitment]) -> list[Receipt]:
        # The write returns only once a checkpoint covers the entry, so parallel writes batch.
        with ThreadPoolExecutor(max_workers=min(8, max(1, len(commitments)))) as pool:
            return list(pool.map(self._publish_one, commitments))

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
        for receipt in mine:
            commitment = Commitment(**receipt.commitment)
            try:
                checkpoint, note = verify_entry(commitment, receipt.extra["entry"])
            except (KeyError, ValueError) as exc:
                lookup.tamper.append(f"receipt {receipt.ref} does not verify: {exc}")
                continue
            lookup.found.append(
                Found(
                    backend=self.name,
                    ref=receipt.ref,
                    digest=commitment.digest,
                    commitment=receipt.commitment,
                    detail=f"tree size {checkpoint.size}, {len(note.signatures) - 1} cosignatures",
                )
            )
        lookup.notes.append(
            f"{len(lookup.found)} receipts verified offline against pinned Rekor v2 keys"
        )
        return lookup
