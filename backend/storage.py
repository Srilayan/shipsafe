"""SQLite persistence layer for SecureShip scan history and before/after comparisons."""

from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

DB_PATH = Path(os.environ.get("SECURESHIP_DB_PATH") or (Path(__file__).resolve().parent.parent / "secureship.db"))
_LOCK = threading.Lock()


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _LOCK:
        with closing(_get_conn()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    project_name TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    source_ref TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    score INTEGER NOT NULL,
                    grade TEXT NOT NULL,
                    gate_status TEXT NOT NULL,
                    total_findings INTEGER NOT NULL,
                    parent_scan_id TEXT DEFAULT '',
                    result_json TEXT NOT NULL,
                    files_json TEXT NOT NULL
                )
                """
            )
            conn.commit()


def save_scan(result: dict[str, Any], files: dict[str, str]) -> None:
    summary = result["summary"]
    with _LOCK:
        with closing(_get_conn()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, project_name, source_type, source_ref, created_at,
                    duration_ms, files_scanned, score, grade, gate_status,
                    total_findings, parent_scan_id, result_json, files_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result["scan_id"],
                    result["project_name"],
                    result["source_type"],
                    result["source_ref"],
                    result["created_at"],
                    int(result["duration_ms"]),
                    int(result["files_scanned"]),
                    int(summary["score"]),
                    summary["grade"],
                    summary["gate_status"],
                    int(summary["total_findings"]),
                    result.get("parent_scan_id", ""),
                    json.dumps(result),
                    json.dumps(files),
                ),
            )
            conn.commit()


def get_scan(scan_id: str) -> dict[str, Any] | None:
    with _LOCK:
        with closing(_get_conn()) as conn:
            row = conn.execute(
                "SELECT result_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
    if not row:
        return None
    return json.loads(row["result_json"])


def get_scan_files(scan_id: str) -> dict[str, str] | None:
    with _LOCK:
        with closing(_get_conn()) as conn:
            row = conn.execute(
                "SELECT files_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
    if not row:
        return None
    return json.loads(row["files_json"])


def list_scans(limit: int = 20) -> list[dict[str, Any]]:
    with _LOCK:
        with closing(_get_conn()) as conn:
            rows = conn.execute(
                """
                SELECT scan_id, project_name, source_type, source_ref, created_at,
                       duration_ms, files_scanned, score, grade, gate_status,
                       total_findings, parent_scan_id
                FROM scans
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


def delete_scan(scan_id: str) -> bool:
    with _LOCK:
        with closing(_get_conn()) as conn:
            cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
            conn.commit()
            return cur.rowcount > 0
