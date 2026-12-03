import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager
from typing import Optional


class DatabaseManager:
    """Manages NetShield's SQLite security event database."""

    def __init__(self, database_path):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(
            parents=True, exist_ok=True
        )
        self.initialize_database()

    @contextmanager
    def get_connection(self):
        """Create and safely close a database connection."""
        connection = sqlite3.connect(
            str(self.database_path),
            timeout=10
        )
        connection.row_factory = sqlite3.Row

        try:
            connection.execute("PRAGMA foreign_keys = ON")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize_database(self):
        """Create the required tables and indexes."""
        with self.get_connection() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    source_port INTEGER,
                    destination_port INTEGER,
                    protocol TEXT,
                    severity TEXT NOT NULL,
                    description TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    created_at TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_events_severity
                ON security_events(severity)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_events_created_at
                ON security_events(created_at)
            """)

    def add_event(
        self,
        event_type: str,
        severity: str,
        description: str,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        source_port: Optional[int] = None,
        destination_port: Optional[int] = None,
        protocol: Optional[str] = None,
    ) -> int:
        """Insert a security event and return its ID."""

        valid_severities = {
            "LOW", "MEDIUM", "HIGH", "CRITICAL"
        }

        if severity not in valid_severities:
            raise ValueError("Invalid threat severity")

        for port in (source_port, destination_port):
            if port is not None and not 0 <= port <= 65535:
                raise ValueError("Port must be between 0 and 65535")

        timestamp = datetime.now(
            timezone.utc
        ).isoformat()

        with self.get_connection() as connection:
            cursor = connection.execute("""
                INSERT INTO security_events (
                    event_type,
                    source_ip,
                    destination_ip,
                    source_port,
                    destination_port,
                    protocol,
                    severity,
                    description,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event_type,
                source_ip,
                destination_ip,
                source_port,
                destination_port,
                protocol,
                severity,
                description,
                timestamp,
            ))

            return cursor.lastrowid

    def get_recent_events(self, limit: int = 50):
        """Return the latest security events."""
        if not 1 <= limit <= 500:
            raise ValueError("Limit must be between 1 and 500")

        with self.get_connection() as connection:
            rows = connection.execute("""
                SELECT *
                FROM security_events
                ORDER BY id DESC
                LIMIT ?
            """, (limit,)).fetchall()

            return [dict(row) for row in rows]

    def get_event_count(self):
        """Return total number of recorded events."""
        with self.get_connection() as connection:
            result = connection.execute("""
                SELECT COUNT(*) AS total
                FROM security_events
            """).fetchone()

            return result["total"]

    def get_severity_summary(self):
        """Return event counts grouped by severity."""
        with self.get_connection() as connection:
            rows = connection.execute("""
                SELECT severity, COUNT(*) AS total
                FROM security_events
                GROUP BY severity
            """).fetchall()

            return {
                row["severity"]: row["total"]
                for row in rows
            }

    def update_event_status(self, event_id: int, status: str):
        """Update an event's investigation status."""
        allowed_statuses = {
            "OPEN", "INVESTIGATING", "RESOLVED"
        }

        if status not in allowed_statuses:
            raise ValueError("Invalid event status")

        with self.get_connection() as connection:
            cursor = connection.execute("""
                UPDATE security_events
                SET status = ?
                WHERE id = ?
            """, (status, event_id))

            return cursor.rowcount > 0