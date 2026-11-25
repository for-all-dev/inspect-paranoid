"""Our own transparency log, in the C2SP tlog-tiles layout Tessera's POSIX driver writes.

The directory is a static site: serve it (or sync it to a bucket) and any tlog-tiles client,
including Tessera's own tools, can read it.

    checkpoint                    signed note, plus any witness cosignatures
    tile/<L>/<N>[.p/<W>]          256 hashes per full tile; level 0 holds leaf hashes
    tile/entries/<N>[.p/<W>]      uint16-length-prefixed entries, 256 per full bundle

    checkpoint.cosigned           the last checkpoint witnesses cosigned, when cosigning is rate-limited
    anchors.jsonl                 Rekor v2 receipts for anchored checkpoints (`witness/tlog.py`)

Files starting with `.` are private state and are never served: the signing key (`.key`), the
lock, and the last size each witness cosigned (`.witnesses.json`). `vkey` is the public key.

A log we write ourselves can be rewritten by us, so on its own it is worth what the manifest is
worth. What makes it a witness is c2sp.org/tlog-witness: independent witnesses cosign each
checkpoint only after checking it extends the last one they cosigned, so a rewrite or a split
view stops getting cosignatures. `TileLog(witnesses=...)` asks for those on every append, or,
with `cosign_interval`, at most once per that many seconds: public witnesses take a fixed number
of add-checkpoint requests per day (witness-network.org's `qpd`). A checkpoint not cosigned is
still covered later: the next cosigned checkpoint extends it, and `checkpoint.cosigned` keeps the
last one that was.
"""

import base64
import fcntl
import json
import os
import threading
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

import httpx

from inspect_paranoid import merkle
from inspect_paranoid.note import Checkpoint, Note, Signer, Verifier

WIDTH: int = 256
HASH: int = 32


def tile_path(level: int | str, index: int, width: int = WIDTH) -> str:
    """`tile/<L>/<N>[.p/<W>]` with `<N>` in `x`-prefixed 3-digit groups (c2sp.org/tlog-tiles)."""
    digits = f"{index:d}"
    digits = "0" * (-len(digits) % 3) + digits
    groups = [digits[i : i + 3] for i in range(0, len(digits), 3)]
    encoded = "/".join([*(f"x{g}" for g in groups[:-1]), groups[-1]])
    suffix = "" if width == WIDTH else f".p/{width}"
    return f"tile/{level}/{encoded}{suffix}"


def bundle(entries: Sequence[bytes]) -> bytes:
    out = bytearray()
    for entry in entries:
        if len(entry) > 0xFFFF:
            raise ValueError(
                f"entry of {len(entry)} bytes exceeds the uint16 length prefix"
            )
        out += len(entry).to_bytes(2, "big") + entry
    return bytes(out)


def unbundle(data: bytes) -> list[bytes]:
    entries: list[bytes] = []
    at = 0
    while at < len(data):
        length = int.from_bytes(data[at : at + 2], "big")
        entries.append(data[at + 2 : at + 2 + length])
        at += 2 + length
    if at != len(data):
        raise ValueError("entry bundle is truncated")
    return entries


def _levels(leaves: Sequence[bytes]) -> list[list[bytes]]:
    """Hashes per tile level: level 0 the leaf hashes, level L+1 the roots of full level-L tiles."""
    levels = [list(leaves)]
    while len(levels[-1]) >= WIDTH:
        below = levels[-1]
        levels.append(
            [
                merkle.root_from_hashes(below[i : i + WIDTH])
                for i in range(0, len(below) - WIDTH + 1, WIDTH)
            ]
        )
    return levels


def _range_root(levels: list[list[bytes]], lo: int, hi: int) -> bytes:
    """The RFC 6962 hash of leaves [lo, hi), reusing stored full-tile roots where aligned."""
    size = hi - lo
    if size == 1:
        return levels[0][lo]
    level, span = 0, 1
    while span * WIDTH <= size and lo % (span * WIDTH) == 0 and level + 1 < len(levels):
        level, span = level + 1, span * WIDTH
    if span == size and level:
        return levels[level][lo // span]
    half = 1 << ((size - 1).bit_length() - 1)
    return merkle.node_hash(
        _range_root(levels, lo, lo + half), _range_root(levels, lo + half, hi)
    )


def tree_root(levels: list[list[bytes]]) -> bytes:
    size = len(levels[0])
    return _range_root(levels, 0, size) if size else merkle.EMPTY_ROOT


@dataclass(frozen=True, slots=True)
class WitnessKey:
    """A tlog-witness to ask for cosignatures: where it listens and the key it cosigns with."""

    url: str
    verifier: Verifier

    @classmethod
    def parse(cls, spec: str) -> "WitnessKey":
        """`<vkey>@<url>`, e.g. `witness.example+1a2b3c4d+BA...@https://witness.example/`."""
        vkey, sep, url = spec.partition("@")
        if not sep:
            raise ValueError(f"witness spec {spec!r} needs <vkey>@<url>")
        return cls(url=url.rstrip("/"), verifier=Verifier.parse(vkey))


class WitnessRefused(RuntimeError):
    pass


class TileLog:
    """An append-only tile log in `root`, signed by the key in `root/.key`."""

    def __init__(
        self,
        root: Path,
        origin: str | None = None,
        witnesses: Sequence[WitnessKey] = (),
        timeout: float = 20.0,
        cosign_interval: float = 0.0,
    ) -> None:
        self.root: Path = root
        self.witnesses: tuple[WitnessKey, ...] = tuple(witnesses)
        self.cosign_interval: float = cosign_interval
        self._cosigned_at: float = float("-inf")
        self._timeout: float = timeout
        self._mutex: threading.Lock = threading.Lock()
        self._levels: list[list[bytes]] | None = None
        self._cached_size: int = -1
        root.mkdir(parents=True, exist_ok=True)
        key_file = root / ".key"
        if key_file.exists():
            self.signer: Signer = Signer.parse(key_file.read_text())
            if origin and origin != self.signer.name:
                raise ValueError(
                    f"{root} is the log {self.signer.name!r}, not {origin!r}"
                )
        else:
            self.signer = Signer.generate(origin or f"inspect-paranoid/{root.name}")
            fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write(self.signer.skey + "\n")
            (root / "vkey").write_text(self.signer.verifier.vkey + "\n")
        if not (root / "checkpoint").exists():
            empty = Checkpoint(self.origin, 0, merkle.EMPTY_ROOT)
            self._write("checkpoint", self.signer.note(empty.text).render())

    @property
    def origin(self) -> str:
        return self.signer.name

    @property
    def verifier(self) -> Verifier:
        return self.signer.verifier

    # --- reading our own state ----------------------------------------------------------

    def _write(self, rel: str, data: bytes) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)

    def checkpoint(self) -> tuple[Note, Checkpoint]:
        note = Note.parse((self.root / "checkpoint").read_bytes())
        if not note.verified_by(self.verifier):
            raise ValueError(f"{self.root}/checkpoint is not signed by {self.origin}")
        return note, Checkpoint.parse(note.text)

    def _load(self, size: int) -> list[list[bytes]]:
        if self._levels is not None and self._cached_size == size:
            return self._levels
        reader = TileReader(self.root)
        self._levels = _levels(reader.leaf_hashes(size))
        self._cached_size = size
        return self._levels

    # --- appending ----------------------------------------------------------------------

    def append(
        self, entries: Sequence[bytes], cosign: bool | None = None
    ) -> tuple[int, Note]:
        """Append `entries`, sign a new checkpoint, gather cosignatures; return the first index.

        `cosign=None` asks the witnesses unless one was asked less than `cosign_interval` seconds
        ago; `True` always asks, `False` never does.

        A witness that refuses or cannot be reached does not undo the append: the entries are in
        the log and the checkpoint is signed. Its refusal is raised after every witness was asked.
        """
        if not entries:
            raise ValueError("nothing to append")
        with self._mutex, (self.root / ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            _, current = self.checkpoint()
            levels = self._load(current.size)
            old = current.size
            leaves = [*levels[0], *(merkle.leaf_hash(e) for e in entries)]
            self._write_entries(old, entries)
            levels = _levels(leaves)
            self._write_tiles(levels, old)
            checkpoint = Checkpoint(self.origin, len(leaves), tree_root(levels))
            note = self.signer.note(checkpoint.text)
            self._write("checkpoint", note.render())
            self._levels, self._cached_size = levels, len(leaves)
            due = time.monotonic() - self._cosigned_at >= self.cosign_interval
            errors: list[str] = []
            if self.witnesses and (cosign if cosign is not None else due):
                note, errors = self._cosign_and_write(note, levels)
        if errors:
            raise WitnessRefused("; ".join(errors))
        return old, note

    def cosign_now(self) -> Note:
        """Ask the witnesses to cosign the current checkpoint, appending nothing."""
        with self._mutex, (self.root / ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            _, current = self.checkpoint()
            levels = self._load(current.size)
            note = self.signer.note(current.text)
            note, errors = self._cosign_and_write(note, levels)
        if errors:
            raise WitnessRefused("; ".join(errors))
        return note

    def _cosign_and_write(
        self, note: Note, levels: list[list[bytes]]
    ) -> tuple[Note, list[str]]:
        self._cosigned_at = time.monotonic()
        note, errors = self._cosign(note, levels)
        self._write("checkpoint", note.render())
        if len(note.signatures) > 1:
            self._write("checkpoint.cosigned", note.render())
        return note, errors

    def _write_entries(self, old: int, entries: Sequence[bytes]) -> None:
        reader = TileReader(self.root)
        first = old // WIDTH
        pending = list(reader.bundle(first, old % WIDTH)) if old % WIDTH else []
        pending.extend(entries)
        index = first
        while pending:
            chunk, pending = pending[:WIDTH], pending[WIDTH:]
            self._write(tile_path("entries", index, len(chunk)), bundle(chunk))
            index += 1

    def _write_tiles(self, levels: list[list[bytes]], old: int) -> None:
        span = 1
        for level, hashes in enumerate(levels):
            start = (old // span) // WIDTH
            for index in range(start, (len(hashes) + WIDTH - 1) // WIDTH):
                chunk = hashes[index * WIDTH : (index + 1) * WIDTH]
                self._write(tile_path(level, index, len(chunk)), b"".join(chunk))
            span *= WIDTH

    # --- witnesses ----------------------------------------------------------------------

    def _state(self) -> dict[str, int]:
        path = self.root / ".witnesses.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def _cosign(self, note: Note, levels: list[list[bytes]]) -> tuple[Note, list[str]]:
        state = self._state()
        errors: list[str] = []
        for witness in self.witnesses:
            name = witness.verifier.name
            try:
                lines, size = self._add_checkpoint(
                    witness, note, levels, state.get(name, 0)
                )
            except Exception as exc:  # noqa: BLE001 - one witness failing must not stop the rest
                errors.append(f"{name}: {exc}")
                continue
            cosigned = note.with_signatures(lines)
            if cosigned.cosigned_by(witness.verifier) is None:
                errors.append(f"{name}: returned no valid cosignature")
                continue
            note, state[name] = cosigned, size
        self._write(".witnesses.json", json.dumps(state, sort_keys=True).encode())
        return note, errors

    def _add_checkpoint(
        self, witness: WitnessKey, note: Note, levels: list[list[bytes]], old: int
    ) -> tuple[str, int]:
        size = len(levels[0])
        for _ in range(2):
            proof = merkle.consistency_proof(levels[0], old) if old <= size else []
            body = f"old {old}\n" + "".join(
                base64.b64encode(h).decode() + "\n" for h in proof
            )
            response = httpx.post(
                f"{witness.url}/add-checkpoint",
                content=body.encode() + b"\n" + note.render(),
                timeout=self._timeout,
            )
            if response.status_code == 409:
                # The witness has cosigned a different size than we remember; retry from it.
                old = int(response.text.strip())
                continue
            if response.status_code != 200:
                raise WitnessRefused(f"{response.status_code} {response.text[:200]}")
            return response.text, size
        raise WitnessRefused("witness kept reporting a different old size")


class TileReader:
    """Read a tile log from a directory or an HTTP(S) URL prefix."""

    def __init__(self, source: Path | str, timeout: float = 30.0) -> None:
        self.source: Path | str = source
        self._client: httpx.Client | None = (
            httpx.Client(timeout=timeout, follow_redirects=True)
            if isinstance(source, str) and "://" in source
            else None
        )

    def read(self, rel: str) -> bytes:
        """Raises FileNotFoundError when the path is not in the log."""
        if self._client is not None:
            response = self._client.get(f"{str(self.source).rstrip('/')}/{rel}")
            if response.status_code == 404:
                raise FileNotFoundError(rel)
            response.raise_for_status()
            return response.content
        return (Path(self.source) / rel).read_bytes()

    def checkpoint(self) -> Note:
        return Note.parse(self.read("checkpoint"))

    def _hashes(self, level: int, index: int, width: int) -> list[bytes]:
        data = self.read(tile_path(level, index, width))
        if len(data) != width * HASH:
            raise ValueError(
                f"tile {level}/{index} holds {len(data)} bytes, not {width * HASH}"
            )
        return [data[i : i + HASH] for i in range(0, len(data), HASH)]

    def leaf_hashes(self, size: int) -> list[bytes]:
        hashes: list[bytes] = []
        for index in range((size + WIDTH - 1) // WIDTH):
            width = min(WIDTH, size - index * WIDTH)
            hashes.extend(self._hashes(0, index, width))
        return hashes

    def bundle(self, index: int, width: int) -> list[bytes]:
        entries = unbundle(self.read(tile_path("entries", index, width)))
        if len(entries) != width:
            raise ValueError(
                f"entry bundle {index} holds {len(entries)} entries, not {width}"
            )
        return entries

    def entries(self, size: int) -> Iterator[bytes]:
        for index in range((size + WIDTH - 1) // WIDTH):
            yield from self.bundle(index, min(WIDTH, size - index * WIDTH))
