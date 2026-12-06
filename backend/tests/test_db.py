import os
import shutil
import sqlite3
from pathlib import Path

from backend.app.db import MIGRATIONS_DIR, Database
from backend.tests.helpers import tmpdir


def test_migrations_apply_once_and_report_current():
    with tmpdir() as d:
        db = Database(os.path.join(d, "x.db"))
        assert not db.is_current()
        assert db.migrate() == ["001_initial", "002_batches_settings_reports"]
        assert db.migrate() == [] and db.is_current()


def test_edited_migration_is_refused():
    with tmpdir() as d:
        mig = Path(d) / "mig"
        shutil.copytree(MIGRATIONS_DIR, mig)
        db = Database(os.path.join(d, "x.db"))
        db.migrate(mig)
        (mig / "001_initial.sql").write_text((mig / "001_initial.sql").read_text() + "\n-- tampered\nSELECT 1;")
        try:
            db.migrate(mig)
        except RuntimeError as e:
            assert "modified" in str(e)
        else:
            raise AssertionError("edited migration accepted")


def test_only_one_user_row_is_possible():
    with tmpdir() as d:
        db = Database(os.path.join(d, "x.db"))
        db.migrate()
        with db.connect() as c:
            c.execute("INSERT INTO users VALUES (1,'a','h','t','t')")
        for uid in (2, 3):
            try:
                with db.connect() as c:
                    c.execute("INSERT INTO users VALUES (?, 'b','h','t','t')", (uid,))
            except sqlite3.IntegrityError:
                continue
            raise AssertionError("second user allowed")


def test_cascade_delete_and_rollback_on_error():
    with tmpdir() as d:
        db = Database(os.path.join(d, "x.db"))
        db.migrate()
        with db.connect() as c:
            c.execute("INSERT INTO users VALUES (1,'a','h','t','t')")
            c.execute("INSERT INTO sessions (token_hash,csrf_token,user_id,created_at,last_seen_at,expires_at)"
                      " VALUES ('h','c',1,'t','t','t')")
        with db.connect() as c:
            c.execute("DELETE FROM users WHERE id=1")
        with db.connect() as c:
            assert c.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
        try:
            with db.connect() as c:
                c.execute("INSERT INTO users VALUES (1,'a','h','t','t')")
                raise RuntimeError("boom")
        except RuntimeError:
            pass
        with db.connect() as c:
            assert c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0  # rolled back


def test_parameter_binding_blocks_injection_in_lookups():
    with tmpdir() as d:
        db = Database(os.path.join(d, "x.db"))
        db.migrate()
        with db.connect() as c:
            c.execute("INSERT INTO users VALUES (1,'admin','h','t','t')")
            row = c.execute("SELECT * FROM users WHERE username=?", ("admin' OR '1'='1",)).fetchone()
        assert row is None
