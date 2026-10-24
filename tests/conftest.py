import os
import shutil
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from inspect_ai import eval as inspect_eval

sys.path.insert(0, str(Path(__file__).parent))

from fake_witness import FakeWitness
from tasks import arithmetic, mock_model

from inspect_paranoid.tlog import TileLog

SAMPLES = 3


@dataclass
class Run:
    """An honest paranoid run: the log, its witnesses, and the env an audit needs."""

    root: Path
    log: Path
    tlog: Path
    file: Path
    cosigner: FakeWitness
    env: dict[str, str]

    @property
    def witnesses(self) -> list[str]:
        return [f"tlog:{self.tlog}", f"file:{self.file}"]


def _honest_run(base: Path) -> Iterator[Run]:
    tlog_dir, file_path = base / "tlog", base / "witness.jsonl"
    log_key = TileLog(tlog_dir, origin="paranoid.test/log").verifier
    cosigner = FakeWitness(log_key)
    env = {
        "INSPECT_PARANOID": f"tlog:{tlog_dir},file:{file_path}",
        "INSPECT_PARANOID_TLOG_VKEY": log_key.vkey,
        "INSPECT_PARANOID_TLOG_WITNESSES": cosigner.spec,
    }
    saved = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        [log] = inspect_eval(
            arithmetic(samples=SAMPLES),
            model=mock_model(SAMPLES),
            log_dir=str(base / "logs"),
            max_samples=1,
            display="none",
        )
        os.environ["INSPECT_PARANOID"] = ""
        assert log.status == "success" and log.location
        yield Run(base, Path(log.location), tlog_dir, file_path, cosigner, env)
    finally:
        cosigner.close()
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@pytest.fixture(scope="session")
def golden(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Run]:
    yield from _honest_run(tmp_path_factory.mktemp("golden"))


@pytest.fixture
def run(golden: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    """A private copy of the golden run that a test may tamper with."""
    copy = tmp_path / "run"
    shutil.copytree(golden.root, copy)
    for key, value in golden.env.items():
        monkeypatch.setenv(key, value.replace(str(golden.root), str(copy)))
    monkeypatch.setenv("INSPECT_PARANOID", "")
    return Run(
        root=copy,
        log=copy / golden.log.relative_to(golden.root),
        tlog=copy / "tlog",
        file=copy / "witness.jsonl",
        cosigner=golden.cosigner,
        env=golden.env,
    )
