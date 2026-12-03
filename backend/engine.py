"""Parallel scan orchestrator, intake loaders (ZIP/Git/Snippet), SSE telemetry, and auto-patcher."""

from __future__ import annotations

import io
import json
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import MODULE_LABELS, SEVERITY_ORDER, Finding, compute_security_score
from .scanners import scan_containers, scan_dependencies, scan_iac, scan_secrets
from .storage import get_scan, get_scan_files, save_scan

MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_FILES = 600
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svgz", ".pdf", ".woff",
    ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".zip", ".gz", ".tar", ".exe",
    ".dll", ".so", ".dylib", ".pyc", ".class", ".jar", ".bin",
}

# Active SSE event queues per scan_id
_EVENT_BUS: dict[str, list[queue.Queue[dict[str, Any]]]] = {}
_BUS_LOCK = threading.Lock()


def subscribe_scan(scan_id: str) -> queue.Queue[dict[str, Any]]:
    q: queue.Queue[dict[str, Any]] = queue.Queue()
    with _BUS_LOCK:
        _EVENT_BUS.setdefault(scan_id, []).append(q)
    return q


def unsubscribe_scan(scan_id: str, q: queue.Queue[dict[str, Any]]) -> None:
    with _BUS_LOCK:
        subs = _EVENT_BUS.get(scan_id)
        if subs and q in subs:
            subs.remove(q)


def _emit(scan_id: str, event: str, data: dict[str, Any]) -> None:
    with _BUS_LOCK:
        subs = list(_EVENT_BUS.get(scan_id, []))
    for q in subs:
        q.put({"event": event, "data": data})


def _should_skip_relpath(rel: str) -> bool:
    parts = [p for p in rel.replace("\\", "/").split("/") if p]
    if not parts or any(p in SKIP_DIRS for p in parts):
        return True
    name = parts[-1].lower()
    if "." in name:
        ext = "." + name.rsplit(".", 1)[-1]
        if ext in BINARY_EXTS:
            return True
    return False


def load_files_from_zip(raw_bytes: bytes) -> dict[str, str]:
    """Safely extract readable text/config files from an uploaded ZIP archive."""
    files: dict[str, str] = {}
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        members = [m for m in zf.infolist() if not m.is_dir()]
        # Strip common top-level wrapper folder if every file shares one
        names = [m.filename.replace("\\", "/").lstrip("/") for m in members]
        prefix = ""
        if names and all("/" in n for n in names):
            first_root = names[0].split("/", 1)[0]
            if all(n.startswith(first_root + "/") for n in names):
                prefix = first_root + "/"

        for info in members:
            if len(files) >= MAX_TOTAL_FILES:
                break
            rel = info.filename.replace("\\", "/").lstrip("/")
            if ".." in rel.split("/"):
                continue
            if prefix and rel.startswith(prefix):
                rel = rel[len(prefix) :]
            if not rel or _should_skip_relpath(rel):
                continue
            if info.file_size > MAX_FILE_BYTES:
                continue
            data = zf.read(info)
            if b"\x00" in data[:1024]:
                continue
            files[rel] = data.decode("utf-8", errors="replace")
    return files


def _load_files_from_dir(root_dir: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            if len(files) >= MAX_TOTAL_FILES:
                return files
            full = Path(dirpath) / fname
            rel = full.relative_to(root_dir).as_posix()
            if _should_skip_relpath(rel):
                continue
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = full.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:1024]:
                continue
            files[rel] = raw.decode("utf-8", errors="replace")
    return files


def load_files_from_git_url(repo_url: str) -> tuple[dict[str, str], str]:
    """Clone a public Git repository (shallow) or download GitHub ZIP archive."""
    cleaned = repo_url.strip()
    if not re.match(r"^https?://[^\s]+$", cleaned):
        raise ValueError("Repository URL must start with http:// or https://")

    # Reject local/loopback SSRF targets
    if re.search(r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.|10\.|192\.168\.)", cleaned, re.I):
        raise ValueError("Private or loopback repository URLs are blocked for security.")

    repo_name = cleaned.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git") or "git-repo"

    with tempfile.TemporaryDirectory(prefix="secureship_git_") as tmp:
        target = Path(tmp) / "repo"
        try:
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", "--single-branch", cleaned, str(target)],
                capture_output=True,
                text=True,
                timeout=25,
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            )
            if proc.returncode == 0 and target.exists():
                files = _load_files_from_dir(target)
                if files:
                    return files, repo_name
        except (OSError, subprocess.TimeoutExpired):
            pass

        # Fallback for GitHub URLs without git credentials: archive zipball
        gh_match = re.match(r"^https?://github\.com/([^/]+)/([^/#?]+)", cleaned, re.I)
        if gh_match:
            owner, repo = gh_match.group(1), gh_match.group(2).removesuffix(".git")
            for branch in ("main", "master"):
                zip_url = f"https://github.com/{owner}/{repo}/archive/refs/heads/{branch}.zip"
                try:
                    req = urllib.request.Request(zip_url, headers={"User-Agent": "SecureShip/2.0"})
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        files = load_files_from_zip(resp.read())
                        if files:
                            return files, repo
                except (urllib.error.URLError, TimeoutError, zipfile.BadZipFile, OSError):
                    continue

    raise RuntimeError(
        "Unable to fetch repository. Ensure it is a public Git/GitHub URL and internet access is available."
    )


def run_parallel_scan(
    files: dict[str, str],
    project_name: str,
    source_type: str,
    source_ref: str,
    gate_threshold: int = 75,
    use_live_osv: bool = True,
    scan_id: str | None = None,
    parent_scan_id: str = "",
) -> dict[str, Any]:
    """Execute all 4 scanning modules in parallel and persist the full security audit."""
    if not files:
        raise ValueError("No scannable text, code, or configuration files were found in the input.")

    sid = scan_id or f"scan_{uuid.uuid4().hex[:10]}"
    t0 = time.perf_counter()

    _emit(sid, "scan_started", {"scan_id": sid, "project_name": project_name, "files_count": len(files)})

    tasks = {
        "secrets": lambda: scan_secrets(files),
        "iac": lambda: scan_iac(files),
        "container": lambda: scan_containers(files),
        "dependencies": lambda: scan_dependencies(files, use_live_osv=use_live_osv),
    }

    module_telemetry: dict[str, dict[str, Any]] = {}
    all_findings: list[Finding] = []

    def _run_module(mod_key: str, fn: Any) -> tuple[str, list[Finding], int]:
        _emit(
            sid,
            "module_started",
            {"module": mod_key, "label": MODULE_LABELS[mod_key]},
        )
        m_start = time.perf_counter()
        res = fn()
        elapsed = max(1, round((time.perf_counter() - m_start) * 1000))
        return mod_key, res, elapsed

    with ThreadPoolExecutor(max_workers=4) as pool:
        future_map = {pool.submit(_run_module, k, fn): k for k, fn in tasks.items()}
        for fut in as_completed(future_map):
            mod_key, mod_findings, elapsed_ms = fut.result()
            all_findings.extend(mod_findings)
            module_telemetry[mod_key] = {
                "module": mod_key,
                "label": MODULE_LABELS[mod_key],
                "status": "completed",
                "duration_ms": elapsed_ms,
                "findings_count": len(mod_findings),
            }
            _emit(
                sid,
                "module_completed",
                module_telemetry[mod_key],
            )

    all_findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 9),
            -(f.cvss or 0.0),
            f.file,
            f.line,
        )
    )

    summary = compute_security_score(all_findings, gate_threshold=gate_threshold)
    total_ms = max(1, round((time.perf_counter() - t0) * 1000))

    # Build attack-surface file hotspots
    file_hits: dict[str, dict[str, Any]] = {}
    for f in all_findings:
        entry = file_hits.setdefault(
            f.file,
            {"file": f.file, "count": 0, "highest_severity": f.severity, "modules": set()},
        )
        entry["count"] += 1
        entry["modules"].add(f.module)
        if SEVERITY_ORDER.get(f.severity, 9) < SEVERITY_ORDER.get(entry["highest_severity"], 9):
            entry["highest_severity"] = f.severity

    hotspots = sorted(
        [
            {
                "file": v["file"],
                "count": v["count"],
                "highest_severity": v["highest_severity"],
                "modules": sorted(v["modules"]),
            }
            for v in file_hits.values()
        ],
        key=lambda x: (SEVERITY_ORDER.get(x["highest_severity"], 9), -x["count"]),
    )

    result: dict[str, Any] = {
        "scan_id": sid,
        "project_name": project_name,
        "source_type": source_type,
        "source_ref": source_ref,
        "parent_scan_id": parent_scan_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "duration_ms": total_ms,
        "files_scanned": len(files),
        "file_list": sorted(files.keys()),
        "summary": summary,
        "module_telemetry": [
            module_telemetry[k] for k in ("secrets", "iac", "container", "dependencies")
        ],
        "hotspots": hotspots,
        "findings": [f.to_dict() for f in all_findings],
    }

    save_scan(result, files)
    _emit(sid, "scan_completed", {"scan_id": sid, "summary": summary, "duration_ms": total_ms})
    return result


def apply_auto_fixes(
    scan_id: str,
    finding_ids: list[str] | None = None,
    rescan: bool = True,
) -> dict[str, Any]:
    """Apply deterministic remediation patches to a scanned project's files and optionally re-scan."""
    scan = get_scan(scan_id)
    files = get_scan_files(scan_id)
    if not scan or files is None:
        raise KeyError(f"Scan '{scan_id}' not found.")

    patched = dict(files)
    selected = set(finding_ids) if finding_ids else None
    applied_notes: list[str] = []
    env_vars_collected: list[str] = []

    for f in scan.get("findings", []):
        if selected is not None and f["id"] not in selected:
            continue
        action = f.get("fix_action")
        if not f.get("auto_fixable") or not action:
            continue

        atype = action.get("type")
        fpath = action.get("file", "")

        if atype == "create_gitignore_env":
            gi = patched.get(".gitignore", "")
            if ".env" not in gi:
                patched[".gitignore"] = (gi.rstrip() + "\n.env\n.env.*\n!.env.example\n").lstrip("\n")
            if ".env" in patched:
                env_lines = []
                for line in patched[".env"].splitlines():
                    if "=" in line and not line.strip().startswith("#"):
                        k = line.split("=", 1)[0].strip()
                        env_lines.append(f"{k}=<SET_IN_RUNTIME_ENV>")
                    else:
                        env_lines.append(line)
                patched[".env.example"] = "\n".join(env_lines) + "\n"
                del patched[".env"]
            applied_notes.append(f"Removed tracked `{fpath}`, added `.gitignore` rule, and generated `.env.example`.")

        elif atype == "replace_secret_with_env" and fpath in patched:
            secret = action.get("secret", "")
            env_var = action.get("env_var", "APP_SECRET")
            replacement = action.get("replacement", "")
            env_vars_collected.append(env_var)
            content = patched[fpath]
            new_lines = []
            replaced = False
            for line in content.splitlines():
                if secret and secret in line:
                    indent = line[: len(line) - len(line.lstrip())]
                    new_lines.append(f"{indent}{replacement}")
                    replaced = True
                else:
                    new_lines.append(line)
            if replaced:
                # Ensure `import os` exists in Python files if needed
                updated = "\n".join(new_lines) + ("\n" if content.endswith("\n") else "")
                if fpath.endswith(".py") and "os.environ" in updated and "import os" not in updated:
                    updated = "import os\n" + updated
                patched[fpath] = updated
                applied_notes.append(f"Moved secret in `{fpath}` line {f['line']} to `{env_var}`.")

        elif atype == "regex_replace" and fpath in patched:
            pat = action.get("pattern", "")
            rep = action.get("replacement", "")
            if pat:
                new_text, count = re.subn(pat, rep, patched[fpath])
                if count > 0:
                    patched[fpath] = new_text
                    applied_notes.append(f"Hardened `{fpath}` for `{f['rule_id']}`.")

        elif atype == "dockerfile_non_root" and fpath in patched:
            content = patched[fpath]
            patched[fpath] = re.sub(
                r"(?im)^USER\s+(?:root|0(?::0)?)\s*$",
                "RUN useradd -m -u 10001 appuser 2>/dev/null || adduser -D -u 10001 appuser\nUSER appuser",
                content,
            )
            applied_notes.append(f"Replaced `USER root` with non-root `appuser` in `{fpath}`.")

        elif atype == "dockerfile_add_non_root" and fpath in patched:
            content = patched[fpath]
            if "USER " not in content.upper():
                lines = content.splitlines()
                insert_at = len(lines)
                for i, l in enumerate(lines):
                    if l.strip().upper().startswith(("CMD ", "ENTRYPOINT ")):
                        insert_at = i
                        break
                lines.insert(insert_at, "RUN useradd -m -u 10001 appuser 2>/dev/null || adduser -D -u 10001 appuser\nUSER appuser")
                patched[fpath] = "\n".join(lines) + "\n"
                applied_notes.append(f"Added non-root `USER appuser` to `{fpath}`.")

        elif atype == "bump_npm_dep" and fpath in patched:
            try:
                pkg_json = json.loads(patched[fpath])
                pkg = action["package"]
                fixed_v = action["fixed_version"]
                for sec in ("dependencies", "devDependencies"):
                    if isinstance(pkg_json.get(sec), dict) and pkg in pkg_json[sec]:
                        pkg_json[sec][pkg] = fixed_v
                patched[fpath] = json.dumps(pkg_json, indent=2) + "\n"
                applied_notes.append(f"Upgraded npm `{pkg}` to `{fixed_v}` in `{fpath}`.")
            except ValueError:
                pass

        elif atype == "bump_pypi_dep" and fpath in patched:
            pkg = action["package"]
            fixed_v = action["fixed_version"]
            new_lines = []
            for l in patched[fpath].splitlines():
                if re.match(rf"^\s*{re.escape(pkg)}\s*(?:==|<=|~=|<|>=)", l, re.I):
                    new_lines.append(f"{pkg}=={fixed_v}")
                else:
                    new_lines.append(l)
            patched[fpath] = "\n".join(new_lines) + "\n"
            applied_notes.append(f"Pinned `{pkg}=={fixed_v}` in `{fpath}`.")

    if env_vars_collected:
        existing_ex = patched.get(".env.example", "")
        for ev in sorted(set(env_vars_collected)):
            if f"{ev}=" not in existing_ex:
                existing_ex += f"{ev}=<SET_IN_RUNTIME_ENV>\n"
        patched[".env.example"] = existing_ex

    if applied_notes:
        patched["SECURESHIP_PATCHES.md"] = (
            "# SecureShip Automated Remediation Summary\n\n"
            + "\n".join(f"- {n}" for n in applied_notes)
            + "\n"
        )

    remediation_scan = None
    if rescan:
        remediation_scan = run_parallel_scan(
            files=patched,
            project_name=f"{scan['project_name']} (Patched)",
            source_type="auto_fix",
            source_ref=f"patched:{scan_id}",
            gate_threshold=scan["summary"]["gate_threshold"],
            use_live_osv=False,
            parent_scan_id=scan_id,
        )

    return {
        "original_scan_id": scan_id,
        "applied_count": len(applied_notes),
        "applied_notes": applied_notes,
        "patched_files": patched,
        "new_scan": remediation_scan,
    }


def build_zip_bytes(files: dict[str, str]) -> bytes:
    """Package a files dictionary into an in-memory ZIP archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, content in sorted(files.items()):
            zf.writestr(path, content.encode("utf-8"))
    return buf.getvalue()
