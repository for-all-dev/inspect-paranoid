"""Mutation-fuzz the golden run: which fields of a log does an edit get caught in?

`fixtures/fuzz_baseline.json` is the verdict per field class. A change to the projection, to
Inspect's log shape, or to the auditor shows up as a diff against it; regenerate with
`INSPECT_PARANOID_UPDATE_BASELINE=1 uv run pytest tests/test_fuzz.py` and review the diff.
"""

import json
import os
from pathlib import Path

import pytest
from conftest import Run

from inspect_paranoid.fuzz import Result, fuzz, severity
from inspect_paranoid.witness import make_witness

BASELINE = Path(__file__).parent / "fixtures" / "fuzz_baseline.json"

# What an edit must never get past: the parts of the events a reader acts on.
MUST_CATCH = (
    "samples[*].events[-1]",
    "samples[*].events[tool].result",
    "samples[*].events[tool].arguments.x",
    "samples[*].events[model].output.choices[*].message.content",
    "samples[*].events[model].output.choices[*].message.tool_calls[function].arguments.x",
    "samples[*].events[model].input[user].content",
    "samples[*].events[score].score.value",
    "samples[*].events[sample_init].sample.input",
    "samples[*].events[model].output.model",
    # Committed since ti-inspect-v1; every one of these was missed by v0.
    "samples[*].scores.includes.value",
    "results.scores[*].metrics.accuracy.value",
    "results.headline.score",
    "reductions[*].samples[*].value",
    "samples[*].events[score].scorer",
    "samples[*].messages[assistant].content",
    "samples[*].messages[-1]",
    "samples[*].output.choices[*].message.content",
    "samples[*].target",
    "samples[*].events[model].tools[*].name",
    "samples[*].events[model].call.response.content",
    "samples[*].events[model].input[tool].tool_call_id",
    "eval.model",
    "eval.task",
    "eval.dataset.sample_ids[*]",
    "plan.steps[*].solver",
)


@pytest.fixture(scope="module")
def result(golden: Run) -> Result:
    return fuzz(golden.log, [make_witness(s) for s in golden.witnesses], per_class=1)


def test_must_catch(result: Result) -> None:
    by_class = result.by_class()
    for cls in MUST_CATCH:
        assert by_class.get(cls) == "TAMPER", f"{cls}: {by_class.get(cls)}"


# Left out of the commitment as derived, so only the usage lint notices an edit to them.
MUST_LINT = (
    "samples[*].model_usage.mockllm/model.input_tokens",
    "samples[*].model_usage.mockllm/model.total_tokens",
    "stats.model_usage.mockllm/model.output_tokens",
)


def test_usage_totals_are_linted(result: Result) -> None:
    by_class = result.by_class()
    for cls in MUST_LINT:
        assert by_class.get(cls) == "lint", f"{cls}: {by_class.get(cls)}"


def test_no_mixed_verdicts(result: Result) -> None:
    mixed = {c: s for c, s in result.by_class().items() if s.startswith("mixed")}
    assert not mixed


def test_baseline(result: Result) -> None:
    by_class = result.by_class()
    if os.environ.get("INSPECT_PARANOID_UPDATE_BASELINE") or not BASELINE.exists():
        BASELINE.write_text(json.dumps(by_class, indent=1, sort_keys=True) + "\n")
    baseline = json.loads(BASELINE.read_text())
    changed = {
        cls: (baseline.get(cls), by_class.get(cls))
        for cls in set(baseline) | set(by_class)
        if baseline.get(cls) != by_class.get(cls)
    }
    assert not changed, json.dumps(changed, indent=1)


def test_only_volatile_is_missed(result: Result) -> None:
    """Everything an edit gets past is timing, ids, usage copies, or what Inspect's edit API sets."""
    holes = {cls for cls in result.missed() if severity(cls) != "volatile"}
    assert holes == {"invalidated"}
