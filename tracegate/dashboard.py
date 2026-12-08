"""Read-only SOC dashboard. A separate process that only reads the audit log, so it can never slow or alter decisions."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tracegate.audit import verify

PAGE = Path(__file__).with_name("dashboard.html")


def serve(log: Path, host: str, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/":
                body, kind = PAGE.read_bytes(), "text/html; charset=utf-8"
            elif self.path == "/events":
                lines = log.read_text(encoding="utf-8").splitlines()[-500:] if log.exists() else []
                body, kind = ("[" + ",".join(x for x in lines if x.endswith("}")) + "]").encode(), "application/json"
            elif self.path == "/verify":
                ok, message, _ = verify(log)
                body, kind = json.dumps({"ok": ok, "message": message}).encode(), "application/json"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:
            pass

    print(f"SOC dashboard     http://{host}:{port}", flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()
