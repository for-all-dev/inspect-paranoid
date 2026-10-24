"""A small task that exercises model, tool, store and score events, with no API key."""

from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import ModelOutput, get_model
from inspect_ai.scorer import includes, match
from inspect_ai.solver import generate, solver, use_tools
from inspect_ai.tool import tool
from inspect_ai.util import store


@tool
def add():
    async def execute(x: int, y: int) -> str:
        """Add two numbers.

        Args:
            x: First number.
            y: Second number.
        """
        return str(x + y)

    return execute


def mock_model(samples: int):
    outputs = []
    for _ in range(samples):
        outputs.append(
            ModelOutput.for_tool_call(
                "mockllm/model", "add", {"x": 1, "y": 2}, tool_call_id=None
            )
        )
        outputs.append(ModelOutput.from_content("mockllm/model", "The answer is 3."))
    return get_model("mockllm/model", custom_outputs=outputs)


@task
def arithmetic(samples: int = 3):
    return Task(
        dataset=[
            Sample(id=f"s{i}", input="What is 1 + 2? Use the add tool.", target="3")
            for i in range(samples)
        ],
        solver=[use_tools(add()), generate()],
        scorer=includes(),
    )


_failed_once: set[str] = set()


@solver
def flaky():
    """Fails each sample's first attempt, so `retry_on_error` leaves error_retries behind."""

    async def solve(state, generate):
        key = f"{state.sample_id}/{state.epoch}"
        if key not in _failed_once:
            _failed_once.add(key)
            raise RuntimeError("transient failure")
        store().set("seen", key)
        return state

    return solve


@task
def messy(samples: int = 2):
    """Epochs, retries, a message limit on one sample, two scorers, and a store write."""
    return Task(
        dataset=[
            Sample(id=f"m{i}", input="What is 1 + 2? Use the add tool.", target="3")
            for i in range(samples)
        ],
        solver=[flaky(), use_tools(add()), generate()],
        scorer=[includes(), match()],
        epochs=2,
    )
