"""RFC 3161 timestamps from Sigstore's public TSA: an independent clock for Rekor v2 entries.

Rekor v2 records no integrated time, so an entry on its own says nothing about when. A timestamp
token over the entry's signature says the signature (and so the signed commitment) existed by
the token's time, signed by a TSA whose chain is pinned here. Verification is offline.

The chain is Sigstore's production TSA from sigstore/root-signing `targets/trusted_root.json`
(`timestampAuthorities[0]`, valid from 2025-07-04; checked 2026-11-24). Point
`INSPECT_PARANOID_TSA_CERTS` at a PEM bundle (leaf first, root last) to use another TSA, with
`INSPECT_PARANOID_TSA_URL` for its endpoint.
"""

import base64
import os
from datetime import UTC, datetime
from pathlib import Path

import httpx
from cryptography import x509
from rfc3161_client import (
    TimestampRequestBuilder,
    VerifierBuilder,
    decode_timestamp_response,
)

TSA_URL: str = "https://timestamp.sigstore.dev/api/v1/timestamp"
URL_ENV: str = "INSPECT_PARANOID_TSA_URL"
CERTS_ENV: str = "INSPECT_PARANOID_TSA_CERTS"
# Leaf (CN=sigstore-tsa), then the self-signed root (CN=sigstore-tsa-selfsigned).
SIGSTORE_CHAIN: tuple[str, ...] = (
    (
        "MIICEDCCAZagAwIBAgIUOhNULwyQYe68wUMvy4qOiyojiwwwCgYIKoZIzj0EAwMwOTEVMBMGA1UEChMMc2lnc3RvcmUu"
        "ZGV2MSAwHgYDVQQDExdzaWdzdG9yZS10c2Etc2VsZnNpZ25lZDAeFw0yNTA0MDgwNjU5NDNaFw0zNTA0MDYwNjU5NDNa"
        "MC4xFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEVMBMGA1UEAxMMc2lnc3RvcmUtdHNhMHYwEAYHKoZIzj0CAQYFK4EEACID"
        "YgAE4ra2Z8hKNig2T9kFjCAToGG30jky+WQv3BzL+mKvh1SKNR/UwuwsfNCg4sryoYAd8E6isovVA3M4aoNdm9QDi50Z"
        "8nTEyvqgfDPtTIwXItfiW/AFf1V7uwkbkAoj0xxco2owaDAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0OBBYEFIn9eUOHz9Bl"
        "RsMCRscsc1t9tOsDMB8GA1UdIwQYMBaAFJjsAe9/u1H/1JUeb4qImFMHic6/MBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMI"
        "MAoGCCqGSM49BAMDA2gAMGUCMDtpsV/6KaO0qyF/UMsX2aSUXKQFdoGTptQGc0ftq1csulHPGG6dsmyMNd3JB+G3EQIx"
        "AOajvBcjpJmKb4Nv+2Taoj8Uc5+b6ih6FXCCKraSqupe07zqswMcXJTe1cExvHvvlw=="
    ),
    (
        "MIIB9zCCAXygAwIBAgIUV7f0GLDOoEzIh8LXSW80OJiUp14wCgYIKoZIzj0EAwMwOTEVMBMGA1UEChMMc2lnc3RvcmUu"
        "ZGV2MSAwHgYDVQQDExdzaWdzdG9yZS10c2Etc2VsZnNpZ25lZDAeFw0yNTA0MDgwNjU5NDNaFw0zNTA0MDYwNjU5NDNa"
        "MDkxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEgMB4GA1UEAxMXc2lnc3RvcmUtdHNhLXNlbGZzaWduZWQwdjAQBgcqhkjO"
        "PQIBBgUrgQQAIgNiAAQUQNtfRT/ou3YATa6wB/kKTe70cfJwyRIBovMnt8RcJph/COE82uyS6FmppLLL1VBPGcPfpQPY"
        "JNXzWwi8icwhKQ6W/Qe2h3oebBb2FHpwNJDqo+TMaC/tdfkv/ElJB72jRTBDMA4GA1UdDwEB/wQEAwIBBjASBgNVHRMB"
        "Af8ECDAGAQH/AgEAMB0GA1UdDgQWBBSY7AHvf7tR/9SVHm+KiJhTB4nOvzAKBggqhkjOPQQDAwNpADBmAjEAwGEGrfGZ"
        "R1cen1R8/DTVMI943LssZmJRtDp/i7SfGHmGRP6gRbuj9vOK3b67Z0QQAjEAuT2H673LQEaHTcyQSZrkp4mX7WwkmF+s"
        "VbkYY5mXN+RMH13KUEHHOqASaemYWK/E"
    ),
)


def chain() -> list[x509.Certificate]:
    """The pinned TSA chain, leaf first, root last."""
    bundle = os.environ.get(CERTS_ENV, "").strip()
    if bundle:
        return x509.load_pem_x509_certificates(Path(bundle).expanduser().read_bytes())
    return [x509.load_der_x509_certificate(base64.b64decode(c)) for c in SIGSTORE_CHAIN]


def _verifier(nonce: int | None = None) -> VerifierBuilder:
    certs = chain()
    builder = (
        VerifierBuilder().tsa_certificate(certs[0]).add_root_certificate(certs[-1])
    )
    for middle in certs[1:-1]:
        builder = builder.add_intermediate_certificate(middle)
    return builder.nonce(nonce) if nonce is not None else builder


def verify_timestamp(token: bytes, data: bytes, nonce: int | None = None) -> datetime:
    """Verify a DER TimeStampResp over `data` offline; return when the TSA says it saw it.

    Raises:
        ValueError: The token does not decode, was not granted, is not signed by the pinned
            chain, or is over other data.
    """
    try:
        response = decode_timestamp_response(token)
        _verifier(nonce).build().verify_message(response, data)
        at = response.tst_info.gen_time
    except ValueError:
        raise
    except Exception as exc:  # the library raises several unrelated types
        raise ValueError(f"{type(exc).__name__}: {exc}") from exc
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def request_timestamp(
    data: bytes, url: str | None = None, timeout: float = 30.0
) -> bytes:
    """Ask the TSA to timestamp sha256(`data`); return the verified DER TimeStampResp.

    Raises:
        RuntimeError: The TSA could not be reached or refused.
        ValueError: The TSA's answer does not verify.
    """
    request = TimestampRequestBuilder().data(data).nonce(nonce=True)
    built = request.cert_request(cert_request=True).build()
    try:
        response = httpx.post(
            url or os.environ.get(URL_ENV) or TSA_URL,
            content=built.as_bytes(),
            headers={"Content-Type": "application/timestamp-query"},
            timeout=timeout,
        )
    except httpx.HTTPError as exc:
        raise RuntimeError(f"TSA unreachable: {exc!r}") from exc
    if response.status_code != 200:
        raise RuntimeError(f"TSA refused: {response.status_code} {response.text[:200]}")
    verify_timestamp(response.content, data, nonce=built.nonce)
    return response.content
