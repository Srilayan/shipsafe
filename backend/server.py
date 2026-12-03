"""SecureShip HTTP server: REST API, SSE live scan telemetry, and SPA static hosting."""

from __future__ import annotations

import base64
import email.parser
import email.policy
import json
import mimetypes
import queue
import re
import threading
import urllib.parse
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .engine import (
    apply_auto_fixes,
    build_zip_bytes,
    load_files_from_git_url,
    load_files_from_zip,
    run_parallel_scan,
    subscribe_scan,
    unsubscribe_scan,
)
from .models import findings_to_sarif
from .samples import SAMPLE_PROJECTS
from .storage import delete_scan, get_scan, init_db, list_scans

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


def parse_multipart_form(content_type: str, body: bytes) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
    """Parse multipart/form-data using Python stdlib email.parser (Python 3.15 safe)."""
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, bytes]] = {}
    header_bytes = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
    msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(header_bytes + body)
    if not msg.is_multipart():
        return fields, files

    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if not name:
            continue
        if filename is not None:
            files[name] = (filename, payload)
        else:
            fields[name] = payload.decode("utf-8", errors="replace")
    return fields, files


def _build_markdown_report(scan: dict[str, Any]) -> str:
    s = scan["summary"]
    lines = [
        f"# SecureShip Pre-Deployment Security Report: {scan['project_name']}",
        "",
        f"- **Scan ID:** `{scan['scan_id']}`",
        f"- **Timestamp:** `{scan['created_at']}`",
        f"- **Security Score:** **{s['score']}/100 (Grade {s['grade']})**",
        f"- **CI Ship Gate:** **{s['gate_status']}** — {s['gate_reason']}",
        f"- **Files Scanned:** {scan['files_scanned']} | **Duration:** {scan['duration_ms']} ms",
        "",
        "## Severity Breakdown",
        f"- Critical: {s['severity_counts']['CRITICAL']}",
        f"- High: {s['severity_counts']['HIGH']}",
        f"- Medium: {s['severity_counts']['MEDIUM']}",
        f"- Low: {s['severity_counts']['LOW']}",
        "",
        "## Findings & Step-by-Step Remediation",
        "",
    ]
    for idx, f in enumerate(scan.get("findings", []), start=1):
        lines.extend(
            [
                f"### {idx}. [{f['severity']}] {f['title']} (`{f['rule_id']}`)",
                f"- **Location:** `{f['file']}` (line {f['line']})",
                f"- **Module:** {f['module']} | **CWE:** {f.get('cwe') or 'N/A'} | **CVSS:** {f.get('cvss')}",
                f"- **Why it matters:** {f['description']} {f['exploit_scenario']}",
                "- **How to fix:**",
            ]
        )
        for step in f.get("remediation_steps", []):
            lines.append(f"  - {step}")
        lines.append("")
    return "\n".join(lines)


class SecureShipHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Clean concise server log
        return

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, status: int, data: bytes, content_type: str, filename: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self, max_bytes: int = 25 * 1024 * 1024) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return b""
        if length > max_bytes:
            raise ValueError(f"Payload exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).")
        return self.rfile.read(length)

    def _read_json(self) -> dict[str, Any]:
        raw = self._read_body()
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "app": "SecureShip",
                    "version": "2.0.0",
                    "modules": ["secrets", "iac", "container", "dependencies"],
                },
            )
            return

        if path == "/api/samples":
            items = [
                {
                    "id": s["id"],
                    "name": s["name"],
                    "badge": s["badge"],
                    "description": s["description"],
                    "files_count": len(s["files"]),
                }
                for s in SAMPLE_PROJECTS.values()
            ]
            self._send_json(200, {"samples": items})
            return

        m_sample_dl = re.match(r"^/api/samples/([A-Za-z0-9_\-]+)/download$", path)
        if m_sample_dl:
            sample = SAMPLE_PROJECTS.get(m_sample_dl.group(1))
            if not sample:
                self._send_json(404, {"error": "Sample project not found."})
                return
            zbytes = build_zip_bytes(sample["files"])
            self._send_bytes(200, zbytes, "application/zip", f"{sample['id']}.zip")
            return

        if path == "/api/history":
            limit = int(qs.get("limit", ["25"])[0])
            self._send_json(200, {"scans": list_scans(limit=min(100, max(1, limit)))})
            return

        m_events = re.match(r"^/api/scan/([A-Za-z0-9_\-]+)/events$", path)
        if m_events:
            self._handle_sse(m_events.group(1))
            return

        m_export = re.match(r"^/api/scan/([A-Za-z0-9_\-]+)/export$", path)
        if m_export:
            scan = get_scan(m_export.group(1))
            if not scan:
                self._send_json(404, {"error": "Scan not found."})
                return
            fmt = (qs.get("format", ["json"])[0]).lower()
            if fmt == "sarif":
                data = json.dumps(findings_to_sarif(scan), indent=2).encode("utf-8")
                self._send_bytes(200, data, "application/sarif+json", f"{scan['scan_id']}.sarif.json")
            elif fmt in ("md", "markdown"):
                data = _build_markdown_report(scan).encode("utf-8")
                self._send_bytes(200, data, "text/markdown; charset=utf-8", f"{scan['scan_id']}-report.md")
            else:
                data = json.dumps(scan, indent=2).encode("utf-8")
                self._send_bytes(200, data, "application/json", f"{scan['scan_id']}.json")
            return

        m_dl_patched = re.match(r"^/api/scan/([A-Za-z0-9_\-]+)/download-patched$", path)
        if m_dl_patched:
            try:
                res = apply_auto_fixes(m_dl_patched.group(1), rescan=False)
                zbytes = build_zip_bytes(res["patched_files"])
                self._send_bytes(200, zbytes, "application/zip", f"{m_dl_patched.group(1)}-hardened.zip")
            except KeyError as exc:
                self._send_json(404, {"error": str(exc)})
            return

        m_scan = re.match(r"^/api/scan/([A-Za-z0-9_\-]+)$", path)
        if m_scan:
            scan = get_scan(m_scan.group(1))
            if not scan:
                self._send_json(404, {"error": "Scan not found."})
                return
            self._send_json(200, scan)
            return

        # Serve static frontend
        self._serve_static(path)

    def do_DELETE(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        m_scan = re.match(r"^/api/scan/([A-Za-z0-9_\-]+)$", path)
        if m_scan:
            ok = delete_scan(m_scan.group(1))
            self._send_json(200 if ok else 404, {"deleted": ok})
            return
        self._send_json(404, {"error": "Endpoint not found."})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        try:
            if path == "/api/scan/sample":
                body = self._read_json()
                sample_id = str(body.get("sample_id", "vulnerable-fintech"))
                sample = SAMPLE_PROJECTS.get(sample_id)
                if not sample:
                    self._send_json(404, {"error": f"Unknown sample '{sample_id}'."})
                    return
                self._dispatch_scan(
                    files=dict(sample["files"]),
                    project_name=sample["name"],
                    source_type="sample",
                    source_ref=sample_id,
                    gate_threshold=int(body.get("gate_threshold", 75)),
                    use_live_osv=bool(body.get("use_live_osv", False)),
                    is_async=bool(body.get("async", False)),
                    scan_id=body.get("scan_id"),
                )
                return

            if path == "/api/scan/snippet":
                body = self._read_json()
                raw_files = body.get("files")
                if not isinstance(raw_files, dict) or not raw_files:
                    self._send_json(400, {"error": "Provide a non-empty 'files' map of filename -> code."})
                    return
                clean_files = {
                    str(k).lstrip("/\\"): str(v)
                    for k, v in raw_files.items()
                    if str(k).strip() and str(v).strip()
                }
                self._dispatch_scan(
                    files=clean_files,
                    project_name=str(body.get("project_name") or "Custom Code Audit"),
                    source_type="snippet",
                    source_ref="inline-editor",
                    gate_threshold=int(body.get("gate_threshold", 75)),
                    use_live_osv=bool(body.get("use_live_osv", True)),
                    is_async=bool(body.get("async", False)),
                    scan_id=body.get("scan_id"),
                )
                return

            if path == "/api/scan/git":
                body = self._read_json()
                repo_url = str(body.get("repo_url", "")).strip()
                if not repo_url:
                    self._send_json(400, {"error": "Missing 'repo_url'."})
                    return
                gate_threshold = int(body.get("gate_threshold", 75))
                use_live_osv = bool(body.get("use_live_osv", True))
                is_async = bool(body.get("async", False))
                scan_id = body.get("scan_id") or f"scan_{uuid.uuid4().hex[:10]}"

                if is_async:
                    def _bg_git() -> None:
                        try:
                            files, repo_name = load_files_from_git_url(repo_url)
                            run_parallel_scan(
                                files=files,
                                project_name=repo_name,
                                source_type="git",
                                source_ref=repo_url,
                                gate_threshold=gate_threshold,
                                use_live_osv=use_live_osv,
                                scan_id=scan_id,
                            )
                        except Exception as exc:
                            from .engine import _emit
                            _emit(scan_id, "scan_error", {"error": str(exc)})

                    threading.Thread(target=_bg_git, daemon=True).start()
                    self._send_json(202, {"scan_id": scan_id, "status": "queued"})
                    return

                files, repo_name = load_files_from_git_url(repo_url)
                res = run_parallel_scan(
                    files=files,
                    project_name=repo_name,
                    source_type="git",
                    source_ref=repo_url,
                    gate_threshold=gate_threshold,
                    use_live_osv=use_live_osv,
                    scan_id=scan_id,
                )
                self._send_json(200, res)
                return

            if path == "/api/scan/zip":
                ctype = self.headers.get("Content-Type", "")
                raw_body = self._read_body()
                gate_threshold = 75
                use_live_osv = True
                is_async = False
                scan_id = None
                filename = "upload.zip"
                zip_bytes = b""

                if "multipart/form-data" in ctype.lower():
                    fields, files_map = parse_multipart_form(ctype, raw_body)
                    if "file" not in files_map:
                        self._send_json(400, {"error": "Multipart form missing 'file' field."})
                        return
                    filename, zip_bytes = files_map["file"]
                    gate_threshold = int(fields.get("gate_threshold", 75))
                    use_live_osv = fields.get("use_live_osv", "true").lower() != "false"
                    is_async = fields.get("async", "false").lower() == "true"
                    scan_id = fields.get("scan_id") or None
                elif "application/json" in ctype.lower():
                    data = json.loads(raw_body.decode("utf-8"))
                    filename = str(data.get("filename") or "upload.zip")
                    b64 = str(data.get("content_base64") or "")
                    zip_bytes = base64.b64decode(b64)
                    gate_threshold = int(data.get("gate_threshold", 75))
                    use_live_osv = bool(data.get("use_live_osv", True))
                    is_async = bool(data.get("async", False))
                    scan_id = data.get("scan_id")
                else:
                    zip_bytes = raw_body

                if not zip_bytes:
                    self._send_json(400, {"error": "Empty ZIP payload."})
                    return

                extracted = load_files_from_zip(zip_bytes)
                proj_name = filename.removesuffix(".zip") or "Uploaded Archive"
                self._dispatch_scan(
                    files=extracted,
                    project_name=proj_name,
                    source_type="zip",
                    source_ref=filename,
                    gate_threshold=gate_threshold,
                    use_live_osv=use_live_osv,
                    is_async=is_async,
                    scan_id=scan_id,
                )
                return

            m_autofix = re.match(r"^/api/scan/([A-Za-z0-9_\-]+)/autofix$", path)
            if m_autofix:
                body = self._read_json()
                finding_ids = body.get("finding_ids")
                rescan = bool(body.get("rescan", True))
                res = apply_auto_fixes(
                    m_autofix.group(1),
                    finding_ids=finding_ids if isinstance(finding_ids, list) else None,
                    rescan=rescan,
                )
                # Omit massive raw file dict unless requested
                if not body.get("include_files"):
                    res["patched_file_list"] = sorted(res.pop("patched_files").keys())
                self._send_json(200, res)
                return

            self._send_json(404, {"error": "API endpoint not found."})
        except KeyError as exc:
            self._send_json(404, {"error": str(exc)})
        except (ValueError, RuntimeError, Exception) as exc:
            self._send_json(400, {"error": str(exc)})

    def _dispatch_scan(
        self,
        files: dict[str, str],
        project_name: str,
        source_type: str,
        source_ref: str,
        gate_threshold: int,
        use_live_osv: bool,
        is_async: bool,
        scan_id: str | None = None,
    ) -> None:
        sid = scan_id or f"scan_{uuid.uuid4().hex[:10]}"
        if is_async:
            def _run() -> None:
                try:
                    run_parallel_scan(
                        files=files,
                        project_name=project_name,
                        source_type=source_type,
                        source_ref=source_ref,
                        gate_threshold=gate_threshold,
                        use_live_osv=use_live_osv,
                        scan_id=sid,
                    )
                except Exception as exc:
                    from .engine import _emit
                    _emit(sid, "scan_error", {"error": str(exc)})

            threading.Thread(target=_run, daemon=True).start()
            self._send_json(202, {"scan_id": sid, "status": "queued"})
            return

        res = run_parallel_scan(
            files=files,
            project_name=project_name,
            source_type=source_type,
            source_ref=source_ref,
            gate_threshold=gate_threshold,
            use_live_osv=use_live_osv,
            scan_id=sid,
        )
        self._send_json(200, res)

    def _handle_sse(self, scan_id: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        # If scan already completed before SSE connected, emit immediate completion
        existing = get_scan(scan_id)
        if existing:
            payload = json.dumps({"scan_id": scan_id, "summary": existing["summary"], "duration_ms": existing["duration_ms"]})
            self.wfile.write(f"event: scan_completed\ndata: {payload}\n\n".encode("utf-8"))
            self.wfile.flush()
            return

        sub_q = subscribe_scan(scan_id)
        try:
            while True:
                try:
                    msg = sub_q.get(timeout=20)
                except queue.Empty:
                    self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
                    continue
                ev = msg["event"]
                data_str = json.dumps(msg["data"])
                self.wfile.write(f"event: {ev}\ndata: {data_str}\n\n".encode("utf-8"))
                self.wfile.flush()
                if ev in ("scan_completed", "scan_error"):
                    break
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            unsubscribe_scan(scan_id, sub_q)

    def _serve_static(self, req_path: str) -> None:
        clean = req_path.lstrip("/") or "index.html"
        target = (FRONTEND_DIR / clean).resolve()
        if not str(target).startswith(str(FRONTEND_DIR.resolve())) or not target.is_file():
            target = FRONTEND_DIR / "index.html"
        if not target.is_file():
            self._send_json(404, {"error": "Frontend files not found."})
            return

        mime, _ = mimetypes.guess_type(str(target))
        if not mime:
            mime = "application/octet-stream"
        if mime.startswith("text/") or mime == "application/javascript":
            mime = f"{mime}; charset=utf-8"
        self._send_bytes(200, target.read_bytes(), mime)


def start_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    init_db()
    server = ThreadingHTTPServer((host, port), SecureShipHandler)
    return server
