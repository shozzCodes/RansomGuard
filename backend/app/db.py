"""SQLite access + a small, checksummed migration runner. All SQL uses bound parameters."""

from __future__ import annotations

import hashlib
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self):
        """A fresh connection per unit of work; commits on success, rolls back on error."""
        con = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        con.execute("PRAGMA journal_mode = WAL")
        con.execute("PRAGMA busy_timeout = 5000")
        try:
            con.execute("BEGIN IMMEDIATE")
            yield con
            con.execute("COMMIT")
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def migrate(self, directory: Path = MIGRATIONS_DIR) -> list[str]:
        """Apply new migrations in order; refuse to run if an applied one was edited."""
        applied_now = []
        with self.connect() as con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations "
                "(version TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)"
            )
            done = {r["version"]: r["checksum"] for r in con.execute("SELECT * FROM schema_migrations")}
            for f in sorted(directory.glob("*.sql")):
                sql = f.read_text()
                checksum = hashlib.sha256(sql.encode()).hexdigest()
                if f.stem in done:
                    if done[f.stem] != checksum:
                        raise RuntimeError(f"migration {f.stem} was modified after being applied")
                    continue
                for stmt in _split(sql):
                    con.execute(stmt)
                con.execute(
                    "INSERT INTO schema_migrations VALUES (?, ?, ?)",
                    (f.stem, checksum, datetime.now(UTC).isoformat()),
                )
                applied_now.append(f.stem)
        return applied_now

    def is_current(self, directory: Path = MIGRATIONS_DIR) -> bool:
        try:
            with self.connect() as con:
                have = {r["version"] for r in con.execute("SELECT version FROM schema_migrations")}
        except sqlite3.Error:
            return False
        return all(f.stem in have for f in directory.glob("*.sql"))


def _split(sql: str) -> list[str]:
    """Split a script into statements (no semicolons inside strings in our migrations)."""
    lines = [ln for ln in sql.splitlines() if not ln.strip().startswith("--")]
    return [s.strip() for s in "\n".join(lines).split(";") if s.strip()]
