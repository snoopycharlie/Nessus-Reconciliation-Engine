"""
Local SOC Dashboard API & Static File Server
============================================

Zero-dependency HTTP server (Python stdlib only).

Endpoints:
    GET  /                 -> frontend/index.html
    GET  /api/state        -> backend/output/final_state.json
    GET  /api/audit        -> backend/output/audit_log.json
    POST /api/replay       -> {"event_id": "..."} -> event trace JSON
    GET  /frontend/<path>  -> static assets from frontend/

Security:
    - Binds strictly to 127.0.0.1:8000 (localhost only)
    - Path traversal defense: resolved file path must be inside frontend/ root
    - POST body size limit: 10 MB
    - JSON Content-Type validation on POST /api/replay
    - CORS: Access-Control-Allow-Origin: * (local dev, not internet-facing)

Usage:
    python backend/app/server.py
    # Then open http://127.0.0.1:8000 in your browser
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------

_HERE = Path(__file__).resolve().parent                    # backend/app/
_PROJECT_ROOT = _HERE.parent.parent                        # nessus-reconciliation-engine/
_FRONTEND_ROOT = _PROJECT_ROOT / "frontend"
_OUTPUT_DIR = _PROJECT_ROOT / "backend" / "output"
_STATE_FILE = _OUTPUT_DIR / "final_state.json"
_AUDIT_FILE = _OUTPUT_DIR / "audit_log.json"

if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

HOST = "127.0.0.1"
PORT = 8000
MAX_POST_BYTES = 10 * 1024 * 1024  # 10 MB

# ---------------------------------------------------------------------------
# MIME types
# ---------------------------------------------------------------------------

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".svg": "image/svg+xml",
}


def _mime(path: Path) -> str:
    return MIME_TYPES.get(path.suffix.lower(), "application/octet-stream")


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------

class SOCHandler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):  # type: ignore[override]
        """Override to include method + path in log."""
        print(f"[{self.log_date_time_string()}] {fmt % args}", file=sys.stderr)

    # ------------------------------------------------------------------
    # CORS preflight
    # ------------------------------------------------------------------

    def do_OPTIONS(self):
        self._send_cors_headers(200)
        self.end_headers()

    # ------------------------------------------------------------------
    # GET routing
    # ------------------------------------------------------------------

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/" or path == "/index.html":
            self._serve_file(_FRONTEND_ROOT / "index.html")
        elif path == "/api/state":
            self._serve_json_file(_STATE_FILE)
        elif path == "/api/audit":
            self._serve_json_file(_AUDIT_FILE)
        elif path.startswith("/frontend/"):
            # Strip leading /frontend/ and serve the static asset
            rel = path[len("/frontend/"):]
            self._serve_static(rel)
        else:
            self._error(404, f"Not found: {path}")

    # ------------------------------------------------------------------
    # POST routing
    # ------------------------------------------------------------------

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/replay":
            self._handle_replay()
        else:
            self._error(404, f"Not found: {path}")

    # ------------------------------------------------------------------
    # Handlers
    # ------------------------------------------------------------------

    def _handle_replay(self):
        """POST /api/replay — body: {"event_id": "..."}"""
        content_type = self.headers.get("Content-Type", "")
        if "application/json" not in content_type:
            self._error(415, "Content-Type must be application/json")
            return

        length_str = self.headers.get("Content-Length", "0")
        try:
            length = int(length_str)
        except ValueError:
            self._error(400, "Invalid Content-Length")
            return

        if length > MAX_POST_BYTES:
            self._error(413, f"Request body exceeds {MAX_POST_BYTES // 1024 // 1024} MB limit")
            return

        raw = self.rfile.read(length)
        try:
            body = json.loads(raw)
        except json.JSONDecodeError as exc:
            self._error(400, f"Invalid JSON: {exc}")
            return

        event_id = body.get("event_id")
        if not event_id or not isinstance(event_id, str):
            self._error(400, "Missing or invalid 'event_id' field")
            return

        # Load events and run replay
        try:
            from backend.app.ingest import load_and_normalize_fixtures
            from backend.app.replay import replay_event

            # Use the fixtures directory as the default event source,
            # falling back to output files if they exist for richer context
            fixtures_dir = _PROJECT_ROOT / "backend" / "fixtures"
            events = load_and_normalize_fixtures(str(fixtures_dir))
            result = replay_event(events, event_id.strip())
        except Exception as exc:
            self._error(500, f"Replay engine error: {exc}")
            return

        payload = json.dumps(result, indent=2, default=str).encode("utf-8")
        self._send_cors_headers(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _serve_json_file(self, file_path: Path):
        """Serve a JSON file from the output directory."""
        if not file_path.exists():
            self._error(
                404,
                f"{file_path.name} not found. Run the CLI pipeline first:\n"
                "  python reconcile.py --input-dir backend/fixtures --output backend/output",
            )
            return

        try:
            data = file_path.read_bytes()
        except OSError as exc:
            self._error(500, f"Could not read {file_path.name}: {exc}")
            return

        # Pretty-print the JSON for the browser
        try:
            pretty = json.dumps(json.loads(data), indent=2).encode("utf-8")
        except Exception:
            pretty = data  # serve raw if it can't be re-formatted

        self._send_cors_headers(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(pretty)))
        self.end_headers()
        self.wfile.write(pretty)

    def _serve_file(self, file_path: Path):
        """Serve any file, with path-traversal check."""
        try:
            resolved = file_path.resolve()
            # Must be inside frontend root
            resolved.relative_to(_FRONTEND_ROOT.resolve())
        except ValueError:
            self._error(403, "Forbidden")
            return

        if not resolved.exists() or not resolved.is_file():
            self._error(404, f"File not found: {file_path.name}")
            return

        try:
            data = resolved.read_bytes()
        except OSError as exc:
            self._error(500, f"Could not read file: {exc}")
            return

        self._send_cors_headers(200)
        self.send_header("Content-Type", _mime(resolved))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve_static(self, rel_path: str):
        """Serve a static asset from frontend/, with traversal guard."""
        # Sanitize: strip leading slashes/dots
        safe_rel = rel_path.lstrip("/").lstrip(".")
        target = (_FRONTEND_ROOT / safe_rel).resolve()

        try:
            target.relative_to(_FRONTEND_ROOT.resolve())
        except ValueError:
            self._error(403, "Forbidden")
            return

        self._serve_file(target)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _send_cors_headers(self, status: int):
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _error(self, code: int, message: str):
        payload = json.dumps({"error": message}).encode("utf-8")
        self._send_cors_headers(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run():
    if not _FRONTEND_ROOT.exists():
        print(
            f"[!] Warning: frontend/ directory not found at {_FRONTEND_ROOT}. "
            "Static assets will not be served.",
            file=sys.stderr,
        )
    if not _OUTPUT_DIR.exists():
        print(
            f"[!] Warning: backend/output/ directory not found. "
            "Run the CLI pipeline first to generate state and audit files.",
            file=sys.stderr,
        )

    server = HTTPServer((HOST, PORT), SOCHandler)
    print(f"[+] SOC Dashboard server started at http://{HOST}:{PORT}")
    print(f"    Dashboard  : http://{HOST}:{PORT}/")
    print(f"    State API  : http://{HOST}:{PORT}/api/state")
    print(f"    Audit API  : http://{HOST}:{PORT}/api/audit")
    print(f"    Replay API : POST http://{HOST}:{PORT}/api/replay")
    print("    Press Ctrl+C to stop.\n")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server stopped.")
        server.server_close()


if __name__ == "__main__":
    run()
