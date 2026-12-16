"""SQLite relational storage for steganography operation logs and aggregate metrics."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class StegoLogRepository:
    """Manages normalized SQLite tables for steganography encode/decode operations."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS operation_types (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE
                );

                CREATE TABLE IF NOT EXISTS stego_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation_type_id INTEGER NOT NULL,
                    filename TEXT NOT NULL,
                    message_bytes INTEGER NOT NULL,
                    capacity_bytes INTEGER NOT NULL,
                    duration_ms REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (operation_type_id) REFERENCES operation_types(id)
                );
                """
            )
            conn.executemany(
                "INSERT OR IGNORE INTO operation_types (name) VALUES (?);",
                [("encode",), ("decode",)],
            )

    def record_operation(
        self,
        operation: str,
        filename: str,
        message_bytes: int,
        capacity_bytes: int,
        duration_ms: float,
    ) -> None:
        """Insert a steganography operation record linked to operation_types."""
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM operation_types WHERE name = ?;", (operation,)
            ).fetchone()
            if row is None:
                raise ValueError(f"Unsupported operation type: {operation}")
            conn.execute(
                """
                INSERT INTO stego_logs (
                    operation_type_id, filename, message_bytes, capacity_bytes, duration_ms, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (row["id"], filename, message_bytes, capacity_bytes, duration_ms, timestamp),
            )

    def recent_logs(self, limit: int = 10) -> list[dict[str, object]]:
        """Return recent operations joined with operation type labels."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    l.id,
                    ot.name AS operation,
                    l.filename,
                    l.message_bytes,
                    l.capacity_bytes,
                    l.duration_ms,
                    l.created_at
                FROM stego_logs l
                INNER JOIN operation_types ot ON ot.id = l.operation_type_id
                ORDER BY l.id DESC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def summary_stats(self) -> dict[str, object]:
        """Compute aggregate operation counts and average processing metrics."""
        with self._connect() as conn:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_operations,
                    COALESCE(SUM(message_bytes), 0) AS total_bytes_processed,
                    COALESCE(ROUND(AVG(duration_ms), 2), 0.0) AS avg_duration_ms
                FROM stego_logs;
                """
            ).fetchone()

            by_type = conn.execute(
                """
                SELECT ot.name AS operation, COUNT(l.id) AS count
                FROM operation_types ot
                LEFT JOIN stego_logs l ON l.operation_type_id = ot.id
                GROUP BY ot.id, ot.name;
                """
            ).fetchall()

        counts = {row["operation"]: row["count"] for row in by_type}
        return {
            "total_operations": totals["total_operations"],
            "total_bytes_processed": totals["total_bytes_processed"],
            "avg_duration_ms": totals["avg_duration_ms"],
            "encode_count": counts.get("encode", 0),
            "decode_count": counts.get("decode", 0),
        }
