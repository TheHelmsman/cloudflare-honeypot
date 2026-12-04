#!/usr/bin/env python3
"""Low-interaction worker/API honeypot.

Logs every request as one JSON object per line (JSON Lines) to a rotating
file and to the console. Run it isolated, as an unprivileged user, with no
real data or credentials on the host.

Configuration (environment variables):
    HONEYPOT_HOST        bind address            (default 0.0.0.0)
    HONEYPOT_PORT        bind port               (default 8080)
    HONEYPOT_LOG         log file path           (default honeypot_alerts.log)
    HONEYPOT_MAX_BODY    max body bytes to read  (default 65536)
    HONEYPOT_TIMEOUT     socket timeout, seconds (default 10)
"""

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from urllib.parse import parse_qs, urlsplit

HOST = os.environ.get("HONEYPOT_HOST", "0.0.0.0")
PORT = int(os.environ.get("HONEYPOT_PORT", "8080"))
LOG_FILE = os.environ.get("HONEYPOT_LOG", "honeypot_alerts.log")
MAX_BODY = int(os.environ.get("HONEYPOT_MAX_BODY", "65536"))
TIMEOUT = float(os.environ.get("HONEYPOT_TIMEOUT", "10"))
MAX_HEADER_VALUE = 1024  # truncate individual header values in logs

STATUS_PATHS = {"/", "/status", "/health", "/api/v1/workers"}
TASK_PATHS = ("/task", "/execute", "/job")

# --- Logging -----------------------------------------------------------------
# Raw message only; each record is already a JSON document.
_fmt = logging.Formatter("%(message)s")
_file_handler = RotatingFileHandler(
    LOG_FILE, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
)
_console_handler = logging.StreamHandler()
for h in (_file_handler, _console_handler):
    h.setFormatter(_fmt)

logger = logging.getLogger("honeypot")
logger.setLevel(logging.INFO)
logger.addHandler(_file_handler)
logger.addHandler(_console_handler)


class WorkerHoneypotHandler(BaseHTTPRequestHandler):
    # Real Werkzeug sends exactly one Server header; override the stdlib one
    # instead of adding a second (which is a giveaway).
    server_version = "Werkzeug/2.0.2"
    sys_version = "Python/3.9.7"
    protocol_version = "HTTP/1.0"
    timeout = TIMEOUT  # per-connection socket timeout (slowloris protection)

    # -- helpers --------------------------------------------------------------
    def _read_body(self):
        """Read at most MAX_BODY bytes. Returns (text, total_declared, truncated)."""
        try:
            declared = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            declared = 0
        if declared <= 0:
            return "", 0, False
        to_read = min(declared, MAX_BODY)
        raw = self.rfile.read(to_read)
        return raw.decode("utf-8", errors="replace"), declared, declared > MAX_BODY

    def _client_ip(self):
        return self.client_address[0]

    def _log_interaction(self, method, event, body="", body_size=0, truncated=False):
        parts = urlsplit(self.path)
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "source_ip": self._client_ip(),
            "source_port": self.client_address[1],
            "x_forwarded_for": self.headers.get("X-Forwarded-For"),
            "user_agent": self.headers.get("User-Agent"),
            "method": method,
            "path": parts.path,
            "query": parse_qs(parts.query, keep_blank_values=True),
            "headers": {
                k: v[:MAX_HEADER_VALUE] for k, v in self.headers.items()
            },
            "body": body,
            "body_size": body_size,
            "body_truncated": truncated,
        }
        # json.dumps escapes control characters, so attacker-controlled data
        # cannot forge extra log lines.
        logger.warning(json.dumps(record, ensure_ascii=True))

    def _send_json(self, status, payload):
        data = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass  # scanner hung up; already logged

    def _route(self):
        return urlsplit(self.path).path.rstrip("/") or "/"

    # -- methods --------------------------------------------------------------
    def do_GET(self):
        path = self._route()
        if path in STATUS_PATHS:
            self._log_interaction("GET", "recon_status")
            self._send_json(
                200,
                {
                    "status": "active",
                    "worker_id": "celery@prod-worker-04",
                    "queues": ["default", "high_priority", "billing_tasks"],
                    "active_tasks": 2,
                },
            )
        else:
            self._log_interaction("GET", "recon_unknown_path")
            self._send_json(404, {"error": "Endpoint not found"})

    do_HEAD = do_GET

    def _handle_body_method(self):
        try:
            body, size, truncated = self._read_body()
        except (TimeoutError, ConnectionResetError, OSError):
            self._log_interaction(self.command, "body_read_failed")
            return

        path = self._route()
        if path.startswith(TASK_PATHS):
            self._log_interaction(
                self.command, "task_submission", body, size, truncated
            )
            self._send_json(
                202,
                {
                    "status": "queued",
                    "job_id": f"task-{uuid.uuid4()}",
                    "message": "Task accepted for asynchronous execution.",
                },
            )
        else:
            self._log_interaction(
                self.command, "invalid_submission", body, size, truncated
            )
            self._send_json(400, {"error": "Invalid job submission format"})

    do_POST = _handle_body_method
    do_PUT = _handle_body_method
    do_PATCH = _handle_body_method

    def do_DELETE(self):
        self._log_interaction("DELETE", "delete_attempt")
        self._send_json(405, {"error": "Method not allowed"})

    def do_OPTIONS(self):
        self._log_interaction("OPTIONS", "options_probe")
        try:
            self.send_response(200)
            self.send_header("Allow", "GET, HEAD, POST, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    # Silence default stderr access log; we log structured records instead.
    def log_message(self, format, *args):
        return

    # Malformed requests (bad request line, oversized headers, ...) also matter.
    def log_error(self, format, *args):
        try:
            logger.warning(
                json.dumps(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event": "protocol_error",
                        "source_ip": self._client_ip(),
                        "detail": (format % args)[:512],
                    }
                )
            )
        except Exception:
            pass


class QuietThreadingServer(ThreadingHTTPServer):
    daemon_threads = True  # don't hang on shutdown because of slow clients

    def handle_error(self, request, client_address):
        # Swallow noisy tracebacks from aborted connections.
        pass


def run_honeypot():
    server = QuietThreadingServer((HOST, PORT), WorkerHoneypotHandler)
    logger.info(
        json.dumps(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "startup",
                "host": HOST,
                "port": PORT,
            }
        )
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info(
            json.dumps(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event": "shutdown",
                }
            )
        )
    finally:
        server.server_close()


if __name__ == "__main__":
    run_honeypot()
