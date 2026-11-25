"""RFC 3161 timestamps: a recorded Sigstore TSA response verifies offline, and only for its data."""

import os
from datetime import UTC
from pathlib import Path

import pytest

from inspect_paranoid.timestamp import request_timestamp, verify_timestamp

DATA = b"inspect-paranoid timestamp fixture\n"
TOKEN = (Path(__file__).parent / "fixtures" / "tsa_response.der").read_bytes()


def test_recorded_timestamp_verifies() -> None:
    at = verify_timestamp(TOKEN, DATA)
    assert at.tzinfo == UTC and at.year >= 2026


def test_other_data_is_refused() -> None:
    with pytest.raises(ValueError):
        verify_timestamp(TOKEN, DATA + b"x")


@pytest.mark.parametrize(
    "token",
    [
        TOKEN[:-8] + bytes(b ^ 0xFF for b in TOKEN[-8:]),  # the signature's tail
        TOKEN[:100],
        b"not a timestamp",
    ],
)
def test_broken_tokens_are_refused(token: bytes) -> None:
    with pytest.raises(ValueError):
        verify_timestamp(token, DATA)


@pytest.mark.skipif(
    not os.environ.get("INSPECT_PARANOID_LIVE"), reason="calls the public TSA"
)
def test_live_roundtrip() -> None:
    token = request_timestamp(b"live")
    assert verify_timestamp(token, b"live").year >= 2026
