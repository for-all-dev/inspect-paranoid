"""`inspect-paranoid`: run Inspect in paranoid mode, and audit what it wrote."""

import os
import shutil
import sys
from pathlib import Path
from typing import Annotated

import typer

from inspect_paranoid.audit import audit_eval_log, sample_heads
from inspect_paranoid.hooks import DEFAULT_WITNESSES, ENABLE_ENV, STRICT_ENV
from inspect_paranoid.witness import make_witness, parse_specs

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__doc__)
tlog_app = typer.Typer(no_args_is_help=True, help="Our own C2SP tile log.")
app.add_typer(tlog_app, name="tlog")

HOOK_NAME: str = "inspect_paranoid/paranoid"
WitnessOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--witness",
        "-w",
        help="Witness spec: terminal, file:PATH, tlog:DIR|URL, rekor.",
    ),
]


def _specs(witness: list[str] | None) -> list[str]:
    specs = [s for item in witness or [] for s in parse_specs(item)]
    if specs:
        return specs
    value = os.environ.get(ENABLE_ENV, "").strip()
    if value and value.lower() not in (
        "1",
        "true",
        "yes",
        "on",
        "0",
        "false",
        "no",
        "off",
    ):
        return parse_specs(value)
    return parse_specs(DEFAULT_WITNESSES)


@app.command(
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def eval(
    ctx: typer.Context,
    witness: WitnessOpt = None,
    strict: Annotated[
        bool,
        typer.Option(help="Refuse model calls once a commitment fails to publish."),
    ] = False,
) -> None:
    """`inspect eval` with paranoid mode on: everything after the options goes to Inspect.

    Fails closed before Inspect starts: every witness must be reachable, and Inspect is told
    (INSPECT_REQUIRED_HOOKS) to refuse to run if this package's hook is not installed.
    """
    specs = _specs(witness)
    for spec in specs:
        try:
            make_witness(spec).check()
        except Exception as exc:
            typer.echo(f"paranoid: witness {spec} is not usable: {exc}", err=True)
            raise typer.Exit(3) from exc
    os.environ[ENABLE_ENV] = ",".join(specs)
    if strict:
        os.environ[STRICT_ENV] = "1"
    required = [h for h in os.environ.get("INSPECT_REQUIRED_HOOKS", "").split(",") if h]
    os.environ["INSPECT_REQUIRED_HOOKS"] = ",".join(
        dict.fromkeys([*required, HOOK_NAME])
    )
    inspect = shutil.which("inspect") or str(Path(sys.executable).with_name("inspect"))
    os.execv(inspect, [inspect, "eval", *ctx.args])


@app.command()
def audit(
    log: Path,
    witness: WitnessOpt = None,
    manifest: Annotated[
        Path | None, typer.Option(help="Manifest; defaults to LOG.paranoid")
    ] = None,
) -> None:
    """Recompute a log's commitments and report which layers disagree.

    Exit 0 OK, 1 TAMPER, 2 GAP, 3 UNVERIFIABLE.
    """
    report = audit_eval_log(log, [make_witness(s) for s in _specs(witness)], manifest)
    typer.echo(report.render())
    raise typer.Exit(report.exit_code)


@app.command()
def chain(log: Path) -> None:
    """Print each sample's event count and chain head, then the root over them."""
    manifest, heads = sample_heads(log)
    for head in heads:
        typer.echo(f"{head.id}/{head.epoch}  events={head.seq}  head={head.head}")
    typer.echo(f"root {manifest.root}")


@app.command()
def lint(log: Path) -> None:
    """Internal-consistency findings for a log; exit 1 when there are any."""
    from inspect_ai.log import read_eval_log

    from inspect_paranoid.lint import lint_eval_log

    findings = lint_eval_log(read_eval_log(str(log), resolve_attachments=True))
    for f in findings:
        typer.echo(f"event {f.seq}: {f.rule} {f.message}")
    raise typer.Exit(1 if findings else 0)


@app.command()
def fuzz(
    log: Path,
    witness: WitnessOpt = None,
    per_class: Annotated[int, typer.Option(help="Mutants per field class.")] = 2,
    manifest: Annotated[
        Path | None, typer.Option(help="Manifest; defaults to LOG.paranoid")
    ] = None,
    json_out: Annotated[
        Path | None, typer.Option("--json", help="Write every mutant here.")
    ] = None,
) -> None:
    """Change one field of LOG at a time and audit each mutant; list what nobody catches.

    LOG must audit OK first. Exit 1 when any non-volatile class is missed.
    """
    import json
    from dataclasses import asdict

    from inspect_paranoid.fuzz import fuzz as run_fuzz
    from inspect_paranoid.fuzz import severity

    def progress(n: int, total: int) -> None:
        if n % 50 == 0:
            typer.echo(f"  mutant {n}/{total}", err=True)

    witnesses = [make_witness(s) for s in _specs(witness)]
    result = run_fuzz(
        log, witnesses, per_class=per_class, manifest_path=manifest, progress=progress
    )
    typer.echo(result.render())
    if json_out:
        json_out.write_text(
            json.dumps([asdict(m) for m in result.mutants], indent=2) + "\n"
        )
    holes = [cls for cls in result.missed() if severity(cls) != "volatile"]
    raise typer.Exit(1 if holes else 0)


@tlog_app.command("init")
def tlog_init(
    directory: Path,
    origin: Annotated[
        str | None, typer.Option(help="Log origin; the key name.")
    ] = None,
) -> None:
    """Create a tile log (or open an existing one) and print its verifier key."""
    from inspect_paranoid.tlog import TileLog

    typer.echo(TileLog(directory, origin=origin).verifier.vkey)


@tlog_app.command("verify")
def tlog_verify(
    source: str,
    vkey: Annotated[str | None, typer.Option(help="Pinned log verifier key.")] = None,
    cosigner: Annotated[
        list[str] | None, typer.Option(help="Required cosigner, <vkey>@<url>.")
    ] = None,
) -> None:
    """Check a tile log: signature, cosignatures, and entries rebuilding to the root."""
    from inspect_paranoid.tlog import WitnessKey
    from inspect_paranoid.witness.tlog import TileLogWitness

    witness = TileLogWitness(
        source, vkey=vkey, cosigners=[WitnessKey.parse(c) for c in cosigner or []]
    )
    lookup = witness.find("", [])
    for line in [*lookup.notes, *lookup.unverifiable, *lookup.tamper]:
        typer.echo(line)
    raise typer.Exit(1 if lookup.tamper else 3 if lookup.unverifiable else 0)
