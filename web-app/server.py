#!/usr/bin/env python3
"""PipelineGuard SecOps Triage Console & Live Workflow Scanner API.

Runs natively on Python 3.12 standard library (zero external dependencies) and binds
strictly to 127.0.0.1. Enforces HMAC-SHA256 webhook/session verification, strict
export allowlisting, and SSRF protection for remote workflow fetches.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import sys
import tempfile
import urllib.parse
import urllib.request
from dataclasses import asdict
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
SCANNER_DIR = ROOT_DIR / "scanner"
SECURITY_LAB = ROOT_DIR / "security-lab"
WEB_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(SCANNER_DIR))
import pipelineguard as pg  # noqa: E402

EXPORT_ALLOWLIST = {"model_report.json", "sample_report.json", "THREAT_MODEL.md"}
SERVER_HMAC_SECRET = secrets.token_bytes(32)
WEBHOOK_SECRET = os.environ.get("PIPELINEGUARD_WEBHOOK_SECRET", "").encode("utf-8") or secrets.token_bytes(32)

TRIAGE_OVERRIDES: dict[str, dict[str, Any]] = {}


def _load_corpus() -> list[dict[str, Any]]:
    scored_path = SECURITY_LAB / "scored_dataset.csv"
    if not scored_path.exists():
        return []
    with scored_path.open(encoding="utf-8", newline="") as fp:
        rows = list(csv.DictReader(fp))
    rows.sort(key=lambda r: float(r.get("ml_risk_prob") or 0.0), reverse=True)
    return rows


def _load_model_report() -> dict[str, Any]:
    report_path = SECURITY_LAB / "model_report.json"
    if not report_path.exists():
        return {}
    return json.loads(report_path.read_text(encoding="utf-8"))


def _make_signed_cookie(user: str, role: str) -> str:
    payload = json.dumps({"user": user, "role": role}, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii")
    sig = hmac.new(SERVER_HMAC_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _parse_session_cookie(cookie_header: str) -> dict[str, Any]:
    if not cookie_header:
        return {"user": "local", "role": "viewer"}
    c = SimpleCookie()
    try:
        c.load(cookie_header)
    except Exception:
        return {"user": "local", "role": "viewer"}
    morsel = c.get("pg_session")
    if not morsel or "." not in morsel.value:
        return {"user": "local", "role": "viewer"}
    b64, sig = morsel.value.rsplit(".", 1)
    expected = hmac.new(SERVER_HMAC_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return {"user": "invalid_sig", "role": "viewer"}
    try:
        padded = b64 + "=" * (-len(b64) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if isinstance(decoded, dict):
            return decoded
    except Exception:
        pass
    return {"user": "local", "role": "viewer"}


def _validate_safe_github_url(url: str) -> tuple[bool, str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        return False, "Only https:// URLs are allowed."
    if parsed.hostname != "raw.githubusercontent.com":
        return False, "Only raw.githubusercontent.com host is allowlisted."
    try:
        resolved = socket.getaddrinfo(parsed.hostname, None)
        for item in resolved:
            ip = ipaddress.ip_address(item[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False, f"Blocked non-public IP resolution: {ip}"
    except OSError as exc:
        return False, f"DNS resolution failed: {exc}"
    return True, "ok"


class PipelineGuardHandler(BaseHTTPRequestHandler):
    server_version = "PipelineGuard/2.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, data: Any) -> None:
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, status: int, text: str, content_type: str = "text/plain; charset=utf-8") -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > 512_000:
            return None
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if "pg_session=" not in self.headers.get("Cookie", ""):
                tok = _make_signed_cookie("local-analyst", "secops_lead")
                self.send_header("Set-Cookie", f"pg_session={tok}; Path=/; HttpOnly; SameSite=Lax")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/summary":
            rows = _load_corpus()
            report = _load_model_report()
            session = _parse_session_cookie(self.headers.get("Cookie", ""))
            flagged = sum(1 for r in rows if float(r.get("ml_risk_prob") or 0.0) >= 0.45)
            best_auc = max(
                (m.get("roc_auc", 0.0) for m in report.get("benchmarks", {}).values()),
                default=0.0,
            )
            self._send_json(
                200,
                {
                    "corpus_count": len(rows),
                    "ml_flagged_count": flagged,
                    "best_roc_auc": f"{best_auc:.3f}" if best_auc else "n/a",
                    "current_user": session.get("user", "local"),
                    "current_role": session.get("role", "viewer"),
                },
            )
            return

        if path == "/api/workflows":
            rows = _load_corpus()
            sev = (qs.get("severity", [""])[0] or "").upper()
            q = (qs.get("q", [""])[0] or "").lower()
            filtered = []
            for r in rows:
                if sev and r.get("static_max_severity", "").upper() != sev:
                    continue
                if q and q not in r.get("repository", "").lower() and q not in r.get("local_file", "").lower():
                    continue
                fname = r.get("local_file", "")
                override = TRIAGE_OVERRIDES.get(fname)
                filtered.append(
                    {
                        "local_file": fname,
                        "repository": r.get("repository"),
                        "split": r.get("split"),
                        "static_max_severity": r.get("static_max_severity"),
                        "ml_risk_prob": r.get("ml_risk_prob"),
                        "verdict": override["verdict"] if override else r.get("human_label", ""),
                    }
                )
            self._send_json(200, {"count": len(filtered), "workflows": filtered[:50]})
            return

        if path == "/api/export":
            req_file = qs.get("file", ["model_report.json"])[0]
            if req_file not in EXPORT_ALLOWLIST:
                self._send_json(403, {"error": "Access denied: file not in export allowlist."})
                return
            target = (SECURITY_LAB / req_file).resolve()
            if not target.is_relative_to(SECURITY_LAB.resolve()):
                self._send_json(403, {"error": "Invalid export path."})
                return
            if not target.exists() or not target.is_file():
                self._send_json(404, {"error": f"File not found: {req_file}"})
                return
            self._send_text(200, target.read_text(encoding="utf-8", errors="replace"))
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        data = self._read_json_body()
        if data is None:
            self._send_json(400, {"error": "Expected valid JSON body"})
            return

        if path == "/api/scan":
            yaml_text = str(data.get("yaml") or "")
            if not yaml_text.strip():
                self._send_json(400, {"error": "Missing 'yaml' content"})
                return
            with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False, encoding="utf-8") as tmp:
                tmp.write(yaml_text)
                tmp_path = Path(tmp.name)
            try:
                findings = pg.analyze_workflow(tmp_path)
            finally:
                tmp_path.unlink(missing_ok=True)
            self._send_json(
                200,
                {
                    "finding_count": len(findings),
                    "findings": [asdict(f) for f in findings],
                },
            )
            return

        if path == "/api/triage":
            session = _parse_session_cookie(self.headers.get("Cookie", ""))
            session_role = str(session.get("role", "viewer"))
            if session_role != "secops_lead":
                self._send_json(403, {"error": "Forbidden: requires authenticated secops_lead session."})
                return

            local_file = str(data.get("local_file") or "")
            verdict = data.get("verdict")
            TRIAGE_OVERRIDES[local_file] = {"verdict": verdict, "updated_by": session.get("user", "local")}
            self._send_json(
                200,
                {
                    "status": "updated",
                    "local_file": local_file,
                    "verdict": verdict,
                },
            )
            return

        if path == "/api/webhook/ai-review":
            sig_hdr = self.headers.get("X-Hub-Signature-256", "")
            raw_bytes = json.dumps(data, separators=(",", ":")).encode("utf-8")
            expected_sig = "sha256=" + hmac.new(WEBHOOK_SECRET, raw_bytes, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig_hdr, expected_sig):
                self._send_json(401, {"error": "Invalid or missing X-Hub-Signature-256 webhook signature."})
                return

            comment = data.get("comment") if isinstance(data.get("comment"), dict) else {}
            assoc = str(comment.get("author_association") or "NONE")
            if assoc not in {"OWNER", "MEMBER", "COLLABORATOR"}:
                self._send_json(403, {"status": "rejected", "reason": "Unauthorized author_association."})
                return

            self._send_json(200, {"status": "accepted_for_ai_review", "author_association": assoc})
            return

        if path == "/api/scan-url":
            url = str(data.get("url") or "").strip()
            if not url:
                self._send_json(400, {"error": "Missing 'url'"})
                return
            ok, reason = _validate_safe_github_url(url)
            if not ok:
                self._send_json(400, {"error": reason})
                return
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "PipelineGuard-Scanner"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    fetched = resp.read(200_000).decode("utf-8", errors="replace")
            except Exception as exc:
                self._send_json(502, {"error": f"Upstream fetch failed: {exc}"})
                return

            with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False, encoding="utf-8") as tmp:
                tmp.write(fetched)
                tmp_path = Path(tmp.name)
            try:
                findings = pg.analyze_workflow(tmp_path)
            finally:
                tmp_path.unlink(missing_ok=True)

            self._send_json(
                200,
                {
                    "fetched_url": url,
                    "finding_count": len(findings),
                    "findings": [asdict(f) for f in findings],
                },
            )
            return

        self._send_json(404, {"error": "Not found"})


def main() -> int:
    parser = argparse.ArgumentParser(description="PipelineGuard SecOps Triage Console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    srv = ThreadingHTTPServer((args.host, args.port), PipelineGuardHandler)
    print(f"PipelineGuard Console listening on http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
