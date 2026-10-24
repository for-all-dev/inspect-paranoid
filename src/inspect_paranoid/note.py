"""C2SP signed notes, checkpoints and cosignatures, Ed25519 only.

- c2sp.org/signed-note: text, a blank line, then `— <name> <base64(key id || sig)>` lines.
- c2sp.org/tlog-checkpoint: the text is `<origin>\\n<size>\\n<base64 root>\\n[extensions]`.
- c2sp.org/tlog-cosignature: a witness signs `cosignature/v1\\ntime <t>\\n` + the checkpoint
  text, and the signature is `<8-byte big-endian t> || <ed25519 sig>` under key type 0x04.

This is the format Tessera logs, Rekor v2 and the public witness network all speak, so one
verifier checks our own log and Rekor's checkpoints alike.
"""

import base64
import hashlib
import struct
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

ED25519: int = 0x01
COSIGNATURE_V1: int = 0x04
DASH: str = "—"


def key_id(name: str, kind: int, public: bytes) -> bytes:
    """The 4-byte key id: `SHA-256(name || 0x0A || type || public key)[:4]`."""
    return hashlib.sha256(name.encode() + b"\n" + bytes([kind]) + public).digest()[:4]


def _raw(public: Ed25519PublicKey) -> bytes:
    return public.public_bytes(Encoding.Raw, PublicFormat.Raw)


@dataclass(frozen=True, slots=True)
class Verifier:
    """A named Ed25519 public key, as a note verifier key `name+hex(id)+base64(type||key)`."""

    name: str
    kind: int
    public: bytes

    @property
    def id(self) -> bytes:
        return key_id(self.name, self.kind, self.public)

    @property
    def vkey(self) -> str:
        material = base64.b64encode(bytes([self.kind]) + self.public).decode()
        return f"{self.name}+{self.id.hex()}+{material}"

    @classmethod
    def parse(cls, vkey: str) -> "Verifier":
        """Parse a vkey string.

        Raises:
            ValueError: The string is malformed, of an unsupported type, or its id is wrong.
        """
        name, sep, rest = vkey.strip().partition("+")
        hex_id, sep2, material = rest.partition("+")
        if not (sep and sep2 and name and len(hex_id) == 8):
            raise ValueError(f"malformed verifier key {vkey!r}")
        raw = base64.b64decode(material)
        kind, public = raw[0], raw[1:]
        if kind not in (ED25519, COSIGNATURE_V1) or len(public) != 32:
            raise ValueError(f"unsupported verifier key type {kind:#x} in {vkey!r}")
        verifier = cls(name=name, kind=kind, public=public)
        if verifier.id.hex() != hex_id:
            raise ValueError(f"verifier key {vkey!r} has the wrong key id")
        return verifier

    def _verify(self, signature: bytes, message: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(self.public).verify(signature, message)
        except InvalidSignature:
            return False
        return True


@dataclass(frozen=True, slots=True)
class Signer:
    """A named Ed25519 private key that signs notes (`kind=0x01`) or cosigns (`0x04`)."""

    name: str
    private: Ed25519PrivateKey
    kind: int = ED25519

    @classmethod
    def generate(cls, name: str, kind: int = ED25519) -> "Signer":
        return cls(name=name, private=Ed25519PrivateKey.generate(), kind=kind)

    @property
    def verifier(self) -> Verifier:
        return Verifier(self.name, self.kind, _raw(self.private.public_key()))

    @property
    def skey(self) -> str:
        """`PRIVATE+KEY+name+hex(id)+base64(type||seed)`, the Go `x/mod/sumdb/note` encoding."""
        seed = self.private.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )
        material = base64.b64encode(bytes([self.kind]) + seed).decode()
        return f"PRIVATE+KEY+{self.name}+{self.verifier.id.hex()}+{material}"

    @classmethod
    def parse(cls, skey: str) -> "Signer":
        """Parse an skey string written by `skey`.

        Raises:
            ValueError: The string is malformed or does not match its key id.
        """
        parts = skey.strip().split("+", 4)
        if len(parts) != 5 or parts[:2] != ["PRIVATE", "KEY"]:
            raise ValueError("malformed signer key")
        _, _, name, hex_id, material = parts
        raw = base64.b64decode(material)
        signer = cls(
            name=name,
            private=Ed25519PrivateKey.from_private_bytes(raw[1:]),
            kind=raw[0],
        )
        if signer.verifier.id.hex() != hex_id:
            raise ValueError("signer key has the wrong key id")
        return signer

    def sign(self, text: bytes) -> str:
        """One signature line over note `text`."""
        sig = self.private.sign(text)
        return (
            f"{DASH} {self.name} {base64.b64encode(self.verifier.id + sig).decode()}\n"
        )

    def note(self, text: bytes) -> "Note":
        """`text` as a note signed by this key alone."""
        return Note.parse(text + b"\n" + self.sign(text).encode())

    def cosign(self, checkpoint_text: bytes, at: int | None = None) -> str:
        """One cosignature/v1 line over a checkpoint's text, timestamped `at` (unix seconds)."""
        at = int(time.time()) if at is None else at
        sig = self.private.sign(cosigned_message(checkpoint_text, at))
        blob = self.verifier.id + struct.pack(">Q", at) + sig
        return f"{DASH} {self.name} {base64.b64encode(blob).decode()}\n"


def cosigned_message(checkpoint_text: bytes, at: int) -> bytes:
    return b"cosignature/v1\ntime " + str(at).encode() + b"\n" + checkpoint_text


@dataclass(frozen=True, slots=True)
class Signature:
    name: str
    id: bytes
    sig: bytes

    @property
    def line(self) -> str:
        return f"{DASH} {self.name} {base64.b64encode(self.id + self.sig).decode()}\n"


@dataclass(frozen=True, slots=True)
class Note:
    text: bytes
    signatures: tuple[Signature, ...] = ()

    @classmethod
    def parse(cls, data: bytes) -> "Note":
        """Split a signed note into its text and signature lines.

        Raises:
            ValueError: There is no signature block, or a signature line is malformed.
        """
        cut = data.rfind(b"\n\n")
        if cut == -1:
            raise ValueError("note has no signature block")
        text, block = data[: cut + 1], data[cut + 2 :]
        signatures: list[Signature] = []
        for line in block.decode().splitlines():
            if not line.startswith(f"{DASH} "):
                raise ValueError(f"malformed signature line {line!r}")
            _, name, blob = line.split(" ")
            raw = base64.b64decode(blob)
            if len(raw) < 5:
                raise ValueError(f"short signature in {line!r}")
            signatures.append(Signature(name=name, id=raw[:4], sig=raw[4:]))
        return cls(text=text, signatures=tuple(signatures))

    def render(self) -> bytes:
        return self.text + b"\n" + "".join(s.line for s in self.signatures).encode()

    def verified_by(self, verifier: Verifier) -> bool:
        """Whether a signature line verifies under `verifier` (a log key, type 0x01)."""
        return any(
            s.name == verifier.name
            and s.id == verifier.id
            and verifier._verify(s.sig, self.text)
            for s in self.signatures
        )

    def cosigned_by(self, verifier: Verifier) -> int | None:
        """The timestamp of a valid cosignature/v1 from `verifier` (type 0x04), else None."""
        for s in self.signatures:
            if s.name != verifier.name or s.id != verifier.id or len(s.sig) != 72:
                continue
            (at,) = struct.unpack(">Q", s.sig[:8])
            if verifier._verify(s.sig[8:], cosigned_message(self.text, at)):
                return at
        return None

    def with_signatures(self, lines: str) -> "Note":
        """This note with the signature lines in `lines` added, duplicates by key dropped."""
        added = (
            Note.parse(b"x\n\n" + lines.encode()).signatures if lines.strip() else ()
        )
        seen = {(s.name, s.id) for s in self.signatures}
        extra = tuple(s for s in added if (s.name, s.id) not in seen)
        return Note(self.text, self.signatures + extra)


@dataclass(frozen=True, slots=True)
class Checkpoint:
    """A tlog-checkpoint body: the log's origin, its size and its root hash."""

    origin: str
    size: int
    root: bytes
    extensions: tuple[str, ...] = field(default=())

    @property
    def text(self) -> bytes:
        lines = [self.origin, str(self.size), base64.b64encode(self.root).decode()]
        return ("\n".join([*lines, *self.extensions]) + "\n").encode()

    @classmethod
    def parse(cls, text: bytes) -> "Checkpoint":
        """Parse a checkpoint's note text.

        Raises:
            ValueError: The text is not a checkpoint.
        """
        lines = text.decode().split("\n")
        if len(lines) < 4 or lines[-1] != "":
            raise ValueError("checkpoint text needs origin, size and root lines")
        origin, size, root_b64, *extensions = lines[:-1]
        if not size.isdigit() or (size != "0" and size.startswith("0")):
            raise ValueError(f"bad checkpoint size {size!r}")
        root = base64.b64decode(root_b64, validate=True)
        if len(root) != 32:
            raise ValueError("checkpoint root is not 32 bytes")
        return cls(
            origin=origin, size=int(size), root=root, extensions=tuple(extensions)
        )
