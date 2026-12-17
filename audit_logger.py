"""Registro estructurado de auditoria en SQLite (WAL) con trazabilidad NetDevOps."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from net_utils import BASE_DIR

LOGS_DIR = BASE_DIR / "logs"
AUDIT_DB_FILE = LOGS_DIR / "audit.db"
AUDIT_LOG_FILE = LOGS_DIR / "audit_log.jsonl"

_DB_LOCK = threading.Lock()
_INITIALIZED_PATHS: set[Path] = set()


@contextmanager
def _connect(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    resolved = db_path or AUDIT_DB_FILE
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_audit_db(db_path: Path | None = None) -> None:
    """Inicializa la base de datos SQLite e importa eventos previos desde JSONL si aplica."""
    resolved = db_path or AUDIT_DB_FILE
    if resolved in _INITIALIZED_PATHS and resolved.exists():
        return

    with _DB_LOCK:
        if resolved in _INITIALIZED_PATHS and resolved.exists():
            return
        with _connect(resolved) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT 'operador',
                    action TEXT NOT NULL,
                    device TEXT NOT NULL,
                    device_type TEXT NOT NULL DEFAULT '',
                    protocol TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    simulate INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    message TEXT NOT NULL DEFAULT '',
                    diff_summary TEXT NOT NULL DEFAULT '',
                    details_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_device ON audit_events(device)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_action_status ON audit_events(action, status)"
            )

            # Migracion automatica unica si existe JSONL legado y la tabla esta vacia
            count = int(conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0])
            if count == 0 and resolved == AUDIT_DB_FILE and AUDIT_LOG_FILE.exists():
                rows_to_insert: list[tuple[Any, ...]] = []
                for line in AUDIT_LOG_FILE.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    details = rec.get("details") or {}
                    rows_to_insert.append(
                        (
                            str(rec.get("timestamp", "")),
                            str(rec.get("actor", "operador")),
                            str(rec.get("action", "unknown")),
                            str(rec.get("device", "")),
                            str(rec.get("device_type", "")),
                            str(rec.get("protocol", "")),
                            str(rec.get("status", "OK")),
                            1 if details.get("simulate") else 0,
                            int(rec.get("duration_ms", 0) or 0),
                            str(rec.get("message", "")),
                            str(rec.get("diff_summary", "")),
                            json.dumps(details, ensure_ascii=False),
                        )
                    )
                if rows_to_insert:
                    conn.executemany(
                        """
                        INSERT INTO audit_events (
                            timestamp, actor, action, device, device_type, protocol,
                            status, simulate, duration_ms, message, diff_summary, details_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows_to_insert,
                    )
        _INITIALIZED_PATHS.add(resolved)


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    try:
        details = json.loads(row["details_json"]) if row["details_json"] else {}
    except json.JSONDecodeError:
        details = {}
    return {
        "id": row["id"],
        "timestamp": row["timestamp"],
        "actor": row["actor"],
        "action": row["action"],
        "device": row["device"],
        "device_type": row["device_type"],
        "protocol": row["protocol"],
        "status": row["status"],
        "simulate": bool(row["simulate"]),
        "duration_ms": row["duration_ms"],
        "message": row["message"],
        "diff_summary": row["diff_summary"],
        "details": details,
    }


def log_event(
    action: str,
    device: str,
    device_type: str,
    status: str,
    message: str,
    protocol: str = "",
    details: dict[str, Any] | None = None,
    *,
    actor: str = "",
    simulate: bool | None = None,
    duration_ms: int = 0,
    diff_summary: str = "",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Registra un evento estructurado en SQLite (y espejo JSONL protegido con lock)."""
    resolved = db_path or AUDIT_DB_FILE
    init_audit_db(resolved)
    clean_details = details or {}
    is_sim = bool(clean_details.get("simulate")) if simulate is None else bool(simulate)
    resolved_actor = (actor or os.getenv("NETAUTO_ACTOR") or "operador").strip() or "operador"
    timestamp = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

    record: dict[str, Any] = {
        "timestamp": timestamp,
        "actor": resolved_actor,
        "action": action,
        "device": device,
        "device_type": device_type,
        "protocol": protocol,
        "status": status,
        "simulate": is_sim,
        "duration_ms": int(duration_ms),
        "message": message,
        "diff_summary": diff_summary,
        "details": clean_details,
    }

    with _DB_LOCK:
        with _connect(resolved) as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_events (
                    timestamp, actor, action, device, device_type, protocol,
                    status, simulate, duration_ms, message, diff_summary, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    resolved_actor,
                    action,
                    device,
                    device_type,
                    protocol,
                    status,
                    1 if is_sim else 0,
                    int(duration_ms),
                    message,
                    diff_summary,
                    json.dumps(clean_details, ensure_ascii=False),
                ),
            )
            record["id"] = cur.lastrowid

        if resolved == AUDIT_DB_FILE:
            LOGS_DIR.mkdir(parents=True, exist_ok=True)
            with AUDIT_LOG_FILE.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    return record


def read_audit_log(
    limit: int = 100,
    *,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Lee los ultimos eventos del registro de auditoria (mas reciente primero)."""
    return query_audit_events(limit=limit, db_path=db_path)


def query_audit_events(
    *,
    limit: int = 200,
    device: str | None = None,
    action: str | None = None,
    status: str | None = None,
    simulate: bool | None = None,
    search: str | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Consulta eventos de auditoria con filtros SQL parametrizados."""
    init_audit_db(db_path)
    clauses: list[str] = []
    params: list[Any] = []

    if device:
        clauses.append("device = ?")
        params.append(device)
    if action:
        clauses.append("action = ?")
        params.append(action)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if simulate is not None:
        clauses.append("simulate = ?")
        params.append(1 if simulate else 0)
    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(device LIKE ? OR message LIKE ? OR actor LIKE ? OR protocol LIKE ?)")
        params.extend([like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT id, timestamp, actor, action, device, device_type, protocol,
               status, simulate, duration_ms, message, diff_summary, details_json
        FROM audit_events
        {where_sql}
        ORDER BY id DESC
        LIMIT ?
    """
    params.append(max(1, int(limit)))

    with _connect(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_audit_stats(db_path: Path | None = None) -> dict[str, Any]:
    """Calcula metricas agregadas del historial de operaciones para el dashboard."""
    init_audit_db(db_path)
    with _connect(db_path) as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'OK' THEN 1 ELSE 0 END) AS ok_count,
                SUM(CASE WHEN status != 'OK' THEN 1 ELSE 0 END) AS error_count,
                SUM(CASE WHEN simulate = 0 THEN 1 ELSE 0 END) AS prod_count
            FROM audit_events
            """
        ).fetchone()

        by_action = [
            {"action": r["action"], "ok": r["ok_count"], "error": r["error_count"]}
            for r in conn.execute(
                """
                SELECT
                    action,
                    SUM(CASE WHEN status = 'OK' THEN 1 ELSE 0 END) AS ok_count,
                    SUM(CASE WHEN status != 'OK' THEN 1 ELSE 0 END) AS error_count
                FROM audit_events
                GROUP BY action
                ORDER BY (ok_count + error_count) DESC
                """
            ).fetchall()
        ]

        latest_per_device: dict[str, dict[str, Any]] = {}
        for r in conn.execute(
            """
            SELECT a.device, a.action, a.status, a.timestamp, a.message, a.simulate
            FROM audit_events a
            INNER JOIN (
                SELECT device, action, MAX(id) AS max_id
                FROM audit_events
                GROUP BY device, action
            ) b ON a.id = b.max_id
            """
        ).fetchall():
            dev_entry = latest_per_device.setdefault(r["device"], {})
            dev_entry[r["action"]] = {
                "status": r["status"],
                "timestamp": r["timestamp"],
                "message": r["message"],
                "simulate": bool(r["simulate"]),
            }

        distinct_devices = [
            r["device"]
            for r in conn.execute(
                "SELECT DISTINCT device FROM audit_events WHERE device != '' ORDER BY device"
            ).fetchall()
        ]
        distinct_actions = [
            r["action"]
            for r in conn.execute(
                "SELECT DISTINCT action FROM audit_events WHERE action != '' ORDER BY action"
            ).fetchall()
        ]

    total = int(totals["total"] or 0)
    ok_count = int(totals["ok_count"] or 0)
    error_count = int(totals["error_count"] or 0)
    success_rate = round((ok_count / total) * 100.0, 1) if total > 0 else 100.0

    return {
        "total": total,
        "ok_count": ok_count,
        "error_count": error_count,
        "prod_count": int(totals["prod_count"] or 0),
        "success_rate": success_rate,
        "by_action": by_action,
        "latest_per_device": latest_per_device,
        "distinct_devices": distinct_devices,
        "distinct_actions": distinct_actions,
    }
