# inspect-paranoid

`inspect eval --paranoid`: an [Inspect](https://inspect.aisi.org.uk/extensions.html) extension
that makes eval logs **tamper-evident**. It never makes them tamper-proof: anyone with write
access can still change a `.eval` file. What changes is that the edit now contradicts something
the editor cannot reach, so an auditor can say which layers disagree.

It packages the `.eval` half of control-tower's `integrity` module and the `ti` spec
(`../trajectory-integrity/docs/SPEC.md`) as a standalone Inspect hook. It adds two witnesses that
work after Rekor v1: **Rekor v2**, and **our own C2SP tile log** in the layout Tessera writes,
cosigned by tlog-witnesses.

```sh
uv add inspect-paranoid            # installing registers the hook; it is inert until enabled

# run: preflights every witness, then execs `inspect eval` with the hook required
uv run inspect-paranoid eval -w tlog:~/.local/state/inspect-paranoid/tlog -w rekor task.py --model ...

# or, without the wrapper (e.g. in .env, which Inspect loads)
INSPECT_PARANOID=tlog:./.paranoid/tlog,rekor INSPECT_REQUIRED_HOOKS=inspect_paranoid/paranoid inspect eval task.py

# audit later: exit 0 OK, 1 TAMPER, 2 GAP, 3 UNVERIFIABLE
uv run inspect-paranoid audit logs/<log>.eval -w tlog:./.paranoid/tlog -w rekor
uv run inspect-paranoid chain logs/<log>.eval     # per-sample heads and the run root
uv run inspect-paranoid tlog verify ./.paranoid/tlog --vkey <vkey> --cosigner <vkey>@<url>
uv run inspect-paranoid fuzz logs/<log>.eval -w tlog:./.paranoid/tlog   # what would an edit get past?
```

An extension cannot add a flag to `inspect eval`, so `--paranoid` is spelled
`inspect-paranoid eval` or `INSPECT_PARANOID=...`. `INSPECT_REQUIRED_HOOKS` makes Inspect
refuse to start if the package isn't installed. Without it, a missing install would silently
turn paranoid mode off.

## What is committed, and when

Each sample event is projected to one canonical JSON line (the `ti-inspect-v0` projection,
byte-identical to control-tower's, so heads computed by either tool match). The commitments are:

| when | witness session | head | witnesses |
| --- | --- | --- | --- |
| every sample event, as it completes | `<run>/<eval>/<id>/<epoch>/<attempt>/<event uuid>` | sha256 of its line | `tlog`, `file` |
| sample end | `<run>/<eval>/<id>/<epoch>` | ti chain over the sample's events | all |
| run end, per task | `<run>/<eval>` | RFC 6962 root over the sample heads | all |

At run end a manifest goes beside the log as `<log>.eval.paranoid` (not `.json`, which Inspect
would read as a log). It holds the heads, the root, every receipt and every publish error. It is
a convenience: whoever the audit is about can rewrite it.

Streamed events cover the window a sample-end head leaves open. Without them, an attacker who
kills the run mid-sample and edits the buffer faces no commitment at all. They are keyed by event
uuid, not position, because hooks see events in completion order while the log stores them in
creation order. Inspect emits the `init` span and `sample_init` before a hook can subscribe, so
those three events per sample are covered only by the sample head. A retried attempt's events
are tagged with its attempt number and excused once the log shows a later attempt.

`INSPECT_PARANOID_STRICT=1` (`--strict`) fails closed. If the start-of-run witness check failed,
or any publish for a sample failed, the sample's next model call raises a limit error, so the
agent never acts on top of a history nobody witnessed. Inspect swallows every other hook
exception; `LimitExceededError` is the one it lets through.

## Witnesses

| spec | what it is | what it is worth |
| --- | --- | --- |
| `tlog:<dir>` | our own [C2SP tlog-tiles](https://c2sp.org/tlog-tiles) log: static files, Ed25519 [signed-note](https://c2sp.org/signed-note) checkpoints, Tessera's POSIX layout | Scannable, so honest entries cannot be hidden. On its own it is worth what its key is worth. With `INSPECT_PARANOID_TLOG_WITNESSES=<vkey>@<url>,...`, every append asks independent [tlog-witnesses](https://c2sp.org/tlog-witness) to cosign, and they refuse a rewritten or forked tree. Pin the key with `INSPECT_PARANOID_TLOG_VKEY`. |
| `rekor` | Sigstore's public Rekor v2 (`log2025-1.rekor.sigstore.dev`), `hashedrekord` v0.0.2 entries | Public and cosigned by the witness network. Each receipt is verified offline: entry body, entry signature, log checkpoint signature against a pinned key, and the inclusion proof. Rekor v2 cannot be searched, so whoever can drop the receipts can hide the entries. |
| `file:<path>` | JSONL | Only across a trust boundary. |
| `terminal` | stderr | The human is the index. |

Rekor v1 is gone on purpose. v1 is in maintenance mode, and the logging-proxy research note
(`rekor-versions.agents.md`) decided against keeping v1 evidence. v2 drops the search index that
beacon discovery needed, which is why the tile log exists: it can be scanned like v1 could be
searched, and cosigning makes up for us holding its key.

## The red-team table

`tests/test_redteam.py` runs every attack against a real witnessed `eval()` (mockllm, tools, 3
samples). The attacker is host-side and can rewrite the `.eval`, the manifest, the file witness
and the tile log on disk, including the log's signing key. It cannot rewrite what an
independent witness cosigned or what Rekor holds.

| attack | verdict | caught by |
| --- | --- | --- |
| honest read-and-rewrite of the log | OK | (no false positive) |
| edit a tool result | TAMPER | manifest, tlog, file (sample head and the streamed event) |
| drop a sample | TAMPER | witnesses |
| edit, then forge the manifest to agree | TAMPER | witnesses only |
| edit, then delete the manifest | TAMPER | witnesses |
| killed before sample end (no sample heads), then edit | TAMPER | streamed events only |
| rebuild the tlog with a new key | TAMPER | pinned log key |
| rebuild the tlog with the stolen key, cosigner required | UNVERIFIABLE | the witness refuses to cosign the fork |
| rebuild the tlog with the stolen key, no cosigner | **OK: missed by design** | nothing; an uncosigned log is worth its key |
| corrupt an entry bundle | TAMPER | entries don't rebuild to the signed root |
| strict mode, witness unreachable | sample stopped before its first model call | |
| Rekor: altered receipt / no receipts | TAMPER / UNVERIFIABLE | offline proof check (live test, `INSPECT_PARANOID_LIVE=1`) |

## Mutation fuzzing, and what it found

`inspect-paranoid fuzz LOG` changes one field of a log at a time (every field class, plus
dropping the last element of each events/messages/samples list). It writes each mutant, reads it
back and audits it for real. `tests/test_fuzz.py` runs it on the golden run and diffs the result
against `tests/fixtures/fuzz_baseline.json`.

On the golden run, 310 classes: 96 caught, 177 missed, 33 invalid, 2 GAP (`run_id`/`eval_id`).
Every part of the **events** a reader acts on is caught. **Nothing outside the events is
committed**, and that is most of what people read:

| missed | classes | examples |
| --- | --- | --- |
| score | 24 | `results.*` (headline metric), `reductions.*`, `samples[*].scores.*`, `events[score].scorer` |
| transcript copy | 26 | `samples[*].messages`, `output`, `input`, `target`: the copies the viewer shows |
| offered tools | 6 | `events[model].tools`: which tools the model was told it had |
| raw call | 22 | `events[model].call.request/response`: the wire payload |
| header | 55 | `eval.task`, `eval.model`, `model_args`, `scorers`, `dataset.sample_ids`, `plan` |
| volatile | 42 | timings, uuids, usage copies: left out on purpose |

So an attacker can change a sample's score, or the headline accuracy, and every layer says OK.
Fixing it means committing to these fields too, which is a profile change (see below).

## Not done yet

- **Witness onboarding.** Public witnesses only cosign logs they follow, so the tile log needs to
  be listed (e.g. with the Armored Witness or Geomys networks). Tests use an in-process tlog-witness.
- **Anchoring the tile log in Rekor v2**, so a log with no cosigners still can't be quietly rebuilt.
- **Rekor v2 extras:** RFC 3161 timestamps (v2 has no integrated time), checking a receipt's
  checkpoint against the shard's current one (split view), and checking the witness
  cosignatures already on Rekor's checkpoints. Today they are counted, not verified.
- **In-sandbox agent transcripts** (control-tower's `capture.py`, Claude Code JSONL polled
  through the sandbox API) and the dual record. Those are R0 objects; this package covers the R2
  `.eval` log.
- **`eval-retry`** reuses an eval id under a new run id; samples carried over from the first run
  are witnessed under the old run.
- **Commit beyond the events** (the fuzz findings above): scores, results, the sample's own
  message and output copies, offered tools and the eval header.
- **Lint is forensic**, as in control-tower: it reports findings and never raises the verdict.

## Layout

`merkle.py` (RFC 6962/9162 trees and proofs), `note.py` (signed notes, checkpoints,
cosignatures), `tlog.py` (tile log writer, reader, tlog-witness client), `projection.py`
(canonical events, ti chain, manifest), `witness/`, `hooks.py`, `audit.py`, `lint.py`, `cli.py`.
