"""
Lightweight local HTTP server to view the live NIDS SOC Dashboard & JSON API.

Usage:
    python dashboard.py --port 8080
"""

from __future__ import annotations

import argparse
import json
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def make_handler(root: Path):
    reports_dir = root / "reports"
    logs_dir = root / "logs"

    class DashboardHandler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(reports_dir), **kwargs)

        def do_GET(self) -> None:
            if self.path == "/":
                self.path = "/ids_dashboard.html"
                return super().do_GET()
            if self.path == "/api/alerts":
                jsonl = logs_dir / "alerts.jsonl"
                records = (
                    [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
                    if jsonl.exists()
                    else []
                )
                payload = json.dumps({"count": len(records), "alerts": records}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path == "/api/blocked":
                bfile = logs_dir / "blocked_ips.json"
                payload = bfile.read_bytes() if bfile.exists() else b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            return super().do_GET()

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            print(f"[Dashboard] {format % args}")

    return DashboardHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve the CodeAlpha NIDS SOC Dashboard.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    root = Path(__file__).parent
    server = ThreadingHTTPServer((args.host, args.port), make_handler(root))
    print(f"[+] Serving NIDS SOC Dashboard at http://{args.host}:{args.port}/ (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dashboard stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
