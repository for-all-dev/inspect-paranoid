"""The Merkle tree against a naive transcription of RFC 6962 §2.1, and a real Rekor v2 proof."""

import base64
import hashlib
import json
from pathlib import Path

import pytest

from inspect_paranoid import merkle
from inspect_paranoid.note import Checkpoint, Note


def mth(d: list[bytes]) -> bytes:
    if not d:
        return hashlib.sha256(b"").digest()
    if len(d) == 1:
        return hashlib.sha256(b"\x00" + d[0]).digest()
    k = 1 << ((len(d) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + mth(d[:k]) + mth(d[k:])).digest()


def path(m: int, d: list[bytes]) -> list[bytes]:
    if len(d) == 1:
        return []
    k = 1 << ((len(d) - 1).bit_length() - 1)
    return [*path(m, d[:k]), mth(d[k:])] if m < k else [*path(m - k, d[k:]), mth(d[:k])]


def subproof(m: int, d: list[bytes], b: bool) -> list[bytes]:
    if m == len(d):
        return [] if b else [mth(d)]
    k = 1 << ((len(d) - 1).bit_length() - 1)
    if m <= k:
        return [*subproof(m, d[:k], b), mth(d[k:])]
    return [*subproof(m - k, d[k:], False), mth(d[:k])]


DATA = [f"leaf {i}".encode() for i in range(70)]
HASHES = [merkle.leaf_hash(x) for x in DATA]


def test_empty_root() -> None:
    assert merkle.root([]) == hashlib.sha256(b"").digest()


@pytest.mark.parametrize("n", range(1, 71))
def test_root_and_inclusion_match_rfc(n: int) -> None:
    root = mth(DATA[:n])
    assert merkle.root(DATA[:n]) == root
    for m in range(n):
        proof = merkle.inclusion_proof(HASHES[:n], m)
        assert proof == path(m, DATA[:n])
        assert merkle.verify_inclusion(HASHES[m], m, n, proof, root)
        assert (
            not merkle.verify_inclusion(HASHES[m], (m + 1) % n, n, proof, root)
            or n == 1
        )
        assert not merkle.verify_inclusion(HASHES[m], m, n, [*proof, root], root)
        if proof:
            assert not merkle.verify_inclusion(HASHES[m], m, n, proof[:-1], root)
            bad = bytearray(proof[0])
            bad[0] ^= 1
            assert not merkle.verify_inclusion(
                HASHES[m], m, n, [bytes(bad), *proof[1:]], root
            )


@pytest.mark.parametrize("n", range(1, 41))
def test_consistency_matches_rfc(n: int) -> None:
    for m in range(n + 1):
        proof = merkle.consistency_proof(HASHES[:n], m)
        expected = [] if m in (0, n) else subproof(m, DATA[:n], True)
        assert proof == expected
        old, new = mth(DATA[:m]), mth(DATA[:n])
        assert merkle.verify_consistency(m, n, old, new, proof)
        if 0 < m < n:
            assert not merkle.verify_consistency(m, n, new, old, proof)
            assert not merkle.verify_consistency(n, m, old, new, proof)
            for i in range(len(proof)):
                bad = list(proof)
                bad[i] = bytes([bad[i][0] ^ 1]) + bad[i][1:]
                assert not merkle.verify_consistency(m, n, old, new, bad)


def test_rekor_v2_inclusion_proof() -> None:
    entry = json.loads(
        (Path(__file__).parent / "fixtures" / "rekor2_entry.json").read_text()
    )
    note = Note.parse(entry["inclusionProof"]["checkpoint"]["envelope"].encode())
    checkpoint = Checkpoint.parse(note.text)
    body = base64.b64decode(entry["canonicalizedBody"])
    proof = [base64.b64decode(h) for h in entry["inclusionProof"]["hashes"]]
    index = int(entry["logIndex"])
    assert merkle.verify_inclusion(
        merkle.leaf_hash(body), index, checkpoint.size, proof, checkpoint.root
    )
    assert not merkle.verify_inclusion(
        merkle.leaf_hash(body + b" "), index, checkpoint.size, proof, checkpoint.root
    )
