"""A minimal c2sp.org/tlog-witness server, standing in for an independent public witness."""

import base64
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from inspect_paranoid import merkle
from inspect_paranoid.note import COSIGNATURE_V1, Checkpoint, Note, Signer, Verifier


class FakeWitness:
    def __init__(self, log_key: Verifier, name: str = "witness.test") -> None:
        self.log_key = log_key
        self.signer = Signer.generate(name, kind=COSIGNATURE_V1)
        self.size, self.root = 0, merkle.EMPTY_ROOT
        witness = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def _reply(self, code: int, body: bytes = b"") -> None:
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                head, _, note_bytes = body.partition(b"\n\n")
                lines = head.decode().split("\n")
                old = int(lines[0].removeprefix("old "))
                proof = [base64.b64decode(line) for line in lines[1:] if line]
                note = Note.parse(note_bytes)
                if not note.verified_by(witness.log_key):
                    return self._reply(403)
                checkpoint = Checkpoint.parse(note.text)
                if old != witness.size:
                    return self._reply(409, f"{witness.size}\n".encode())
                if old and not merkle.verify_consistency(
                    old, checkpoint.size, witness.root, checkpoint.root, proof
                ):
                    return self._reply(422)
                witness.size, witness.root = checkpoint.size, checkpoint.root
                self._reply(200, witness.signer.cosign(note.text).encode())

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def spec(self) -> str:
        return f"{self.signer.verifier.vkey}@http://127.0.0.1:{self.server.server_port}"

    def close(self) -> None:
        self.server.shutdown()
