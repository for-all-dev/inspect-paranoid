"""A minimal Rekor v2 in-process: our own tile log behind Rekor's write API and tile paths.

POST /api/v2/log/entries logs a `hashedRekordRequestV002` and returns a `TransparencyLogEntry`
whose checkpoint is cosigned by `FakeWitness`es; GET /api/v2/<path> serves the tiles. Point
`RekorWitness` at it with `env` (log key, witness keys, quorum, no TSA).
"""

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fake_witness import FakeWitness

from inspect_paranoid import merkle
from inspect_paranoid.tilehash import TileHashes
from inspect_paranoid.tlog import TileLog, TileReader, WitnessKey


class FakeRekor:
    def __init__(
        self, root: Path, witnesses: int = 2, origin: str = "rekor.test"
    ) -> None:
        self.root = root
        log = TileLog(root, origin=origin)
        self.witnesses = [
            FakeWitness(log.verifier, f"w{i}.rekor.test") for i in range(witnesses)
        ]
        self.log = TileLog(
            root, witnesses=[WitnessKey.parse(w.spec) for w in self.witnesses]
        )
        self.lock = threading.Lock()
        rekor = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def _reply(self, code: int, body: bytes = b"") -> None:
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                rel = self.path.removeprefix("/api/v2/")
                path = rekor.root / rel
                if rel.startswith(".") or not path.is_file():
                    return self._reply(404)
                self._reply(200, path.read_bytes())

            def do_POST(self) -> None:
                if self.path != "/api/v2/log/entries":
                    return self._reply(404)
                request = json.loads(
                    self.rfile.read(int(self.headers["Content-Length"]))
                )
                self._reply(201, json.dumps(rekor.add(request)).encode())

        self.closed = False
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}"

    @property
    def env(self) -> dict[str, str]:
        return {
            "INSPECT_PARANOID_REKOR_URL": self.url,
            "INSPECT_PARANOID_REKOR_VKEY": self.log.verifier.vkey,
            "INSPECT_PARANOID_REKOR_WITNESSES": ",".join(
                w.signer.verifier.vkey for w in self.witnesses
            ),
            "INSPECT_PARANOID_REKOR_QUORUM": str(len(self.witnesses)),
            "INSPECT_PARANOID_REKOR_TSA": "0",
        }

    def add(self, request: dict) -> dict:
        spec = request["hashedRekordRequestV002"]
        body = {
            "apiVersion": "0.0.2",
            "kind": "hashedrekord",
            "spec": {
                "hashedRekordV002": {
                    "data": {"algorithm": "SHA2_256", "digest": spec["digest"]},
                    "signature": spec["signature"],
                }
            },
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        with self.lock:
            index, note = self.log.append([canonical])
        size = index + 1
        tiles = TileHashes(TileReader(self.root).read, size)
        assert tiles.root() == merkle.root_from_hashes(
            TileReader(self.root).leaf_hashes(size)
        )
        return {
            "logIndex": str(index),
            "kindVersion": {"kind": "hashedrekord", "version": "0.0.2"},
            "canonicalizedBody": base64.b64encode(canonical).decode(),
            "inclusionProof": {
                "logIndex": str(index),
                "treeSize": str(size),
                "hashes": [
                    base64.b64encode(h).decode() for h in tiles.inclusion_proof(index)
                ],
                "checkpoint": {"envelope": note.render().decode()},
            },
        }

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.server.shutdown()
        self.server.server_close()
        for witness in self.witnesses:
            witness.close()
