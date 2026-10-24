"""Paranoid mode: witness every sample event as it happens, every sample as it ends, every run.

Inert unless `INSPECT_PARANOID` is set. Its value is a comma-separated list of witness specs
(`terminal`, `file:<path>`, `tlog:<dir>`, `rekor`), or `1` for `DEFAULT_WITNESSES`.

What gets published, under these witness sessions:

| when                | session                                  | head                             |
| ------------------- | ---------------------------------------- | -------------------------------- |
| each sample event   | `<run>/<eval>/<id>/<epoch>/<attempt>/<event uuid>` | the event's canonical leaf |
| each sample end     | `<run>/<eval>/<id>/<epoch>`              | sha256(event chain head, sample fields) |
| each task end       | `<run>/<eval>`                           | sha256(RFC 6962 root over samples, header) |

Events go only to witnesses that take them (`streams`: the tile log and the file witness), in
batches from a background thread, so publishing never blocks the sample. They close the window a
sample-end head leaves open: an attacker who kills the run mid-sample and edits the buffer would
otherwise face no commitment at all. They are keyed by event uuid, not position, because Inspect
hands a hook events in completion order and writes them in creation order.

`INSPECT_PARANOID_STRICT=1` fails closed: if the start-of-run witness check failed, or any
publish for a sample failed, the sample's next model call raises a limit error, so the agent
cannot carry on over a history nobody witnessed. Hook errors are otherwise swallowed by Inspect;
`LimitExceededError` is the one exception it lets through.
"""

import logging
import os
import queue
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from anyio import to_thread
from inspect_ai.hooks import (
    BeforeModelGenerate,
    Hooks,
    RunEnd,
    RunStart,
    SampleAttemptStart,
    SampleEnd,
    SampleEvent,
    SampleStart,
    hooks,
)
from inspect_ai.util import LimitExceededError

from inspect_paranoid.projection import (
    Manifest,
    SampleHead,
    event_leaf,
    header_fields,
    manifest_path_for,
    write_manifest,
)
from inspect_paranoid.witness import (
    Commitment,
    Receipt,
    Witness,
    make_witness,
    parse_specs,
)

logger = logging.getLogger(__name__)

ENABLE_ENV: str = "INSPECT_PARANOID"
STRICT_ENV: str = "INSPECT_PARANOID_STRICT"
STREAM_ENV: str = "INSPECT_PARANOID_STREAM"
DEFAULT_WITNESSES: str = "tlog:~/.local/state/inspect-paranoid/tlog"
FLUSH_TIMEOUT_S: float = 60.0
# Kinds of commitment. Sample and root heads keep ct's `checkpoint` kind.
EVENT: str = "event"
ROOT: str = "root"


def _truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def witness_specs() -> list[str]:
    value = os.environ.get(ENABLE_ENV, "").strip()
    if value.lower() in ("", "0", "false", "no", "off"):
        return []
    return parse_specs(
        DEFAULT_WITNESSES if value.lower() in ("1", "true", "yes", "on") else value
    )


def sample_session(run_id: str, eval_id: str, id: str, epoch: int) -> str:
    return f"{run_id}/{eval_id}/{id}/{epoch}"


@dataclass
class _Sample:
    session: str
    attempt: int = 1
    arrived: int = 0
    failures: list[str] = field(default_factory=list)


class _Streamer:
    """One thread per streaming witness, publishing whatever has queued up as one batch."""

    def __init__(self, witness: Witness, failed: Callable[[str, str], None]) -> None:
        self.witness: Witness = witness
        self._failed = failed
        self._queue: queue.Queue[tuple[str, Commitment] | None] = queue.Queue()
        self._thread = threading.Thread(
            target=self._run, name=f"paranoid-{witness.name}", daemon=True
        )
        self._thread.start()

    def put(self, sample: str, commitment: Commitment) -> None:
        self._queue.put((sample, commitment))

    def close(self) -> None:
        self._queue.put(None)

    def _run(self) -> None:
        while True:
            first = self._queue.get()
            if first is None:
                self._queue.task_done()
                return
            batch = [first]
            while len(batch) < 4096:
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
                if item is None:
                    self._queue.put(None)
                    self._queue.task_done()
                    break
                batch.append(item)
            try:
                self.witness.publish([commitment for _, commitment in batch])
            except Exception as exc:  # noqa: BLE001 - a failing witness must not stop the run
                for sample in {sample for sample, _ in batch}:
                    self._failed(
                        sample,
                        f"{self.witness.name}: streaming publish failed: {exc!r}",
                    )
            finally:
                for _ in batch:
                    self._queue.task_done()

    def flush(self, timeout: float) -> bool:
        done = threading.Event()
        threading.Thread(
            target=lambda: (self._queue.join(), done.set()), daemon=True
        ).start()
        return done.wait(timeout)


@hooks(
    name="paranoid",
    description="Witnesses every sample event, sample head and run root to the backends named by "
    "INSPECT_PARANOID, so a later edit to the log is evident.",
)
class ParanoidHooks(Hooks):
    def __init__(self) -> None:
        self._config: tuple[tuple[str, ...], str] | None = None
        self.witnesses: list[Witness] = []
        self.streamers: list[_Streamer] = []
        self.run_errors: dict[str, list[str]] = {}
        # Keyed by Inspect's per-execution sample uuid.
        self.samples: dict[str, _Sample] = {}
        # Per eval: the sample heads (a sample ends once; the last end wins) and the receipts.
        self.heads: dict[str, dict[tuple[str, int], SampleHead]] = {}
        self.receipts: dict[str, list[Receipt]] = {}
        self._lock = threading.Lock()

    def enabled(self) -> bool:
        return bool(os.environ.get(ENABLE_ENV, "").strip()) and bool(witness_specs())

    # --- run ----------------------------------------------------------------------------

    async def on_run_start(self, data: RunStart) -> None:
        errors = self.run_errors.setdefault(data.run_id, [])
        config = (tuple(witness_specs()), os.environ.get(STREAM_ENV, "1").strip())
        if config != self._config:
            # One hook instance lives for the whole process; rebuild if the configuration moved.
            for streamer in self.streamers:
                streamer.close()
            self.witnesses, self.streamers, self._config = [], [], config
            try:
                self.witnesses = [make_witness(spec) for spec in config[0]]
            except ValueError as exc:
                errors.append(str(exc))
                logger.error("paranoid: %s", exc)
                return
            if config[1] != "0":
                self.streamers = [
                    _Streamer(w, self._sample_failed)
                    for w in self.witnesses
                    if w.streams
                ]
        for witness in self.witnesses:
            try:
                await to_thread.run_sync(witness.check)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{witness.name}: unreachable at run start: {exc!r}")
                logger.error("paranoid: witness %s unreachable: %r", witness.name, exc)

    async def on_run_end(self, data: RunEnd) -> None:
        for streamer in self.streamers:
            flushed = await to_thread.run_sync(streamer.flush, FLUSH_TIMEOUT_S)
            if not flushed:
                logger.error(
                    "paranoid: %s did not drain its event queue", streamer.witness.name
                )
        errors = self.run_errors.pop(data.run_id, [])
        for log in data.logs:
            eval_id = log.eval.eval_id
            heads = list(self.heads.pop(eval_id, {}).values())
            manifest = Manifest.over(
                run_id=log.eval.run_id,
                eval_id=eval_id,
                task=log.eval.task,
                model=log.eval.model,
                samples=heads,
                errors=list(errors),
                header=header_fields(log),
            )
            root = Commitment(
                session=f"{manifest.run_id}/{eval_id}",
                seq=len(manifest.samples),
                head=manifest.digest,
                kind=ROOT,
            )
            receipts = self.receipts.pop(eval_id, [])
            for witness in self.witnesses:
                try:
                    receipts.extend(await to_thread.run_sync(witness.publish, [root]))
                except Exception as exc:  # noqa: BLE001
                    manifest.errors.append(
                        f"{witness.name}: root publish failed: {exc!r}"
                    )
            manifest.receipts = [asdict(r) for r in receipts]
            # A log location can be a remote URI (s3://); only a local one has a beside.
            if log.location and "://" not in log.location:
                write_manifest(manifest, manifest_path_for(Path(log.location)))
            for error in manifest.errors:
                logger.warning("paranoid: %s", error)

    # --- samples ------------------------------------------------------------------------

    def _sample_failed(self, sample_uuid: str, error: str) -> None:
        with self._lock:
            state = self.samples.get(sample_uuid)
            if state is not None:
                state.failures.append(error)
        logger.error("paranoid: %s", error)

    async def on_sample_start(self, data: SampleStart) -> None:
        summary = data.summary
        self.samples[data.sample_id] = _Sample(
            session=sample_session(
                data.run_id, data.eval_id, str(summary.id), summary.epoch
            )
        )

    async def on_sample_attempt_start(self, data: SampleAttemptStart) -> None:
        state = self.samples.get(data.sample_id)
        if state is None:
            summary = data.summary
            state = self.samples[data.sample_id] = _Sample(
                session=sample_session(
                    data.run_id, data.eval_id, str(summary.id), summary.epoch
                )
            )
        state.attempt = data.attempt

    async def on_sample_event(self, data: SampleEvent) -> None:
        state = self.samples.get(data.sample_id)
        if state is None or not self.streamers:
            return
        event = data.event
        state.arrived += 1
        commitment = Commitment(
            session=f"{state.session}/{state.attempt}/{event.uuid}",
            seq=state.arrived,
            head=event_leaf(event),
            kind=EVENT,
        )
        for streamer in self.streamers:
            streamer.put(data.sample_id, commitment)

    async def on_sample_end(self, data: SampleEnd) -> None:
        head = SampleHead.of(data.sample)
        self.heads.setdefault(data.eval_id, {})[(head.id, head.epoch)] = head
        commitment = Commitment(
            session=sample_session(data.run_id, data.eval_id, head.id, head.epoch),
            seq=head.seq,
            head=head.digest,
        )
        receipts = self.receipts.setdefault(data.eval_id, [])
        for witness in self.witnesses:
            try:
                receipts.extend(await to_thread.run_sync(witness.publish, [commitment]))
            except Exception as exc:  # noqa: BLE001
                self.run_errors.setdefault(data.run_id, []).append(
                    f"{witness.name}: head of {commitment.session} not published: {exc!r}"
                )
        self.samples.pop(data.sample_id, None)

    async def on_before_model_generate(self, data: BeforeModelGenerate) -> None:
        if not _truthy(STRICT_ENV):
            return
        reasons = list(self.run_errors.get(data.run_id or "", []))
        state = self.samples.get(data.sample_id or "")
        if state is not None:
            reasons.extend(state.failures)
        if reasons:
            raise LimitExceededError(
                "custom",
                value=len(reasons),
                limit=0,
                message=f"paranoid: refusing to generate over an unwitnessed history: {reasons[0]}",
            )
