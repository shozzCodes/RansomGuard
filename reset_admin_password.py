from getpass import getpass
from datetime import UTC, datetime
from pathlib import Path
import sqlite3

from backend.app.config import Settings
from backend.app.db import Database
from backend.app import security as sec

settings = Settings.from_env()

db_path = Path(settings.db_path)
if not db_path.is_absolute():
    db_path = Path.cwd() / db_path

if not db_path.is_file():
    raise SystemExit(f"Database not found: {db_path}")

# Ask for the new password.
password = getpass("Enter new admin password: ")
confirm = getpass("Confirm new admin password: ")

if password != confirm:
    raise SystemExit("Passwords do not match.")

# Identify the existing administrator.
db = Database(str(db_path))

with db.connect() as con:
    user = con.execute("SELECT id, username FROM users WHERE id=1").fetchone()

if not user:
    raise SystemExit("Admin account not found.")

username = user["username"]

problems = sec.validate_password(password, username)
if problems:
    for problem in problems:
        print("-", problem)
    raise SystemExit("Password does not meet security requirements.")

# Create a database backup before modifying anything.
backup_path = db_path.with_name(
    f"{db_path.stem}.backup-{datetime.now().strftime('%Y%m%d-%H%M%S')}{db_path.suffix}"
)

with sqlite3.connect(str(db_path)) as source:
    with sqlite3.connect(str(backup_path)) as destination:
        source.backup(destination)

# Generate a compatible scrypt hash.
password_hash = sec.hash_password(
    password,
    settings.scrypt_n,
    settings.scrypt_r,
    settings.scrypt_p,
)

now = datetime.now(UTC).isoformat(timespec="seconds")

# Update only the admin password and revoke existing sessions.
with db.connect() as con:
    con.execute(
        """
        UPDATE users
        SET password_hash=?, password_changed_at=?
        WHERE id=1
        """,
        (password_hash, now),
    )

    con.execute("DELETE FROM sessions WHERE user_id=1")

    con.execute(
        """
        INSERT INTO audit_log (ts, actor, action, target, ip, detail)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (now, username, "password_reset", username, None,
         "Administrator password reset locally"),
    )

print("\nPassword successfully reset!")
print("Username:", username)
print("Backup:", backup_path)
print("Existing scan history preserved.")
print("Existing sessions revoked.")
