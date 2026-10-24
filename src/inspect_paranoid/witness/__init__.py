"""Witness backends, named by a spec string: `terminal`, `file:<path>`, `tlog:<dir|url>`, `rekor`."""

from pathlib import Path

from inspect_paranoid.witness.base import Commitment, Found, Lookup, Receipt, Witness

KNOWN: tuple[str, ...] = ("terminal", "file:<path>", "tlog:<dir|url>", "rekor[:<url>]")

__all__ = [
    "Commitment",
    "Found",
    "Lookup",
    "Receipt",
    "Witness",
    "make_witness",
    "parse_specs",
]


def make_witness(spec: str) -> Witness:
    """Build the witness named by `spec`.

    Raises:
        ValueError: The spec names no known backend.
    """
    kind, _, arg = spec.strip().partition(":")
    if kind == "terminal" and not arg:
        from inspect_paranoid.witness.terminal import TerminalWitness

        return TerminalWitness()
    if kind == "file" and arg:
        from inspect_paranoid.witness.file import FileWitness

        return FileWitness(Path(arg).expanduser())
    if kind == "tlog" and arg:
        from inspect_paranoid.witness.tlog import TileLogWitness

        return TileLogWitness(arg)
    if kind == "rekor":
        from inspect_paranoid.witness.rekor import RekorWitness

        return RekorWitness(arg or None)
    raise ValueError(f"unknown witness {spec!r}; known: {', '.join(KNOWN)}")


def parse_specs(specs: str) -> list[str]:
    return [spec.strip() for spec in specs.split(",") if spec.strip()]
