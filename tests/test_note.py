"""Signed notes, checkpoints and cosignatures (c2sp.org/signed-note, tlog-checkpoint, tlog-cosignature)."""

import base64
import hashlib
import json
from pathlib import Path

import pytest

from inspect_paranoid import merkle
from inspect_paranoid.note import (
    COSIGNATURE_V1,
    ED25519,
    Checkpoint,
    Note,
    Signer,
    Verifier,
)

REKOR = (
    "log2025-1.rekor.sigstore.dev+cf119915+AbfK5adZJxsI323FwGD2AJJ9F4i89cfDuLdGJBIYntuO"
)


def test_keys_round_trip() -> None:
    for _ in range(20):  # base64 material containing '+' once broke skey parsing
        signer = Signer.generate("example.test/log")
        assert Verifier.parse(signer.verifier.vkey) == signer.verifier
        assert Signer.parse(signer.skey).verifier == signer.verifier
    public = signer.verifier.public
    expected = hashlib.sha256(b"example.test/log\n\x01" + public).digest()[:4]
    assert signer.verifier.id == expected


def test_vkey_with_wrong_id_is_rejected() -> None:
    name, _hex_id, material = REKOR.split("+")
    with pytest.raises(ValueError, match="wrong key id"):
        Verifier.parse(f"{name}+00000000+{material}")


def test_note_signature() -> None:
    signer = Signer.generate("example.test/log")
    text = Checkpoint("example.test/log", 1, merkle.leaf_hash(b"x")).text
    note = Note.parse(signer.note(text).render())
    assert note.text == text and note.verified_by(signer.verifier)
    assert not note.verified_by(Signer.generate("example.test/log").verifier)
    edited = Note(text.replace(b"\n1\n", b"\n2\n"), note.signatures)
    assert not edited.verified_by(signer.verifier)


def test_cosignature() -> None:
    log = Signer.generate("example.test/log")
    witness = Signer.generate("witness.test", kind=COSIGNATURE_V1)
    text = Checkpoint("example.test/log", 5, merkle.leaf_hash(b"y")).text
    note = log.note(text).with_signatures(witness.cosign(text, at=1_700_000_000))
    assert note.cosigned_by(witness.verifier) == 1_700_000_000
    assert note.verified_by(log.verifier)
    assert Note(text + b"x\n", note.signatures).cosigned_by(witness.verifier) is None
    as_log_key = Verifier(witness.verifier.name, ED25519, witness.verifier.public)
    assert not note.verified_by(as_log_key)
    assert note.with_signatures(witness.cosign(text)).signatures == note.signatures


def test_rekor_v2_checkpoint() -> None:
    entry = json.loads(
        (Path(__file__).parent / "fixtures" / "rekor2_entry.json").read_text()
    )
    note = Note.parse(entry["inclusionProof"]["checkpoint"]["envelope"].encode())
    assert note.verified_by(Verifier.parse(REKOR))
    assert Checkpoint.parse(note.text).origin == "log2025-1.rekor.sigstore.dev"
    assert len(note.signatures) > 1  # cosigned by public witnesses


@pytest.mark.parametrize(
    "text",
    [
        b"origin\n01\n" + base64.b64encode(bytes(32)) + b"\n",
        b"origin\n1\n" + base64.b64encode(bytes(31)) + b"\n",
        b"origin\n1\n",
        b"origin\n1\n" + base64.b64encode(bytes(32)),
    ],
)
def test_bad_checkpoints(text: bytes) -> None:
    with pytest.raises(ValueError):
        Checkpoint.parse(text)
