"""Batch scanning: validated upload -> bounded queue -> background worker with progress and cancel.

Per-row errors never stop a batch. Unfinished batches are marked failed after a restart (never left hanging).
Filenames are sanitised and never logged. Feature values never reach logs.
"""

from __future__ import annotations

import queue
import re
import threading
import uuid
from collections.abc import Callable
from datetime import datetime

from backend.app.auth import audit, iso, utcnow
from backend.app.config import Settings
from backend.app.csvio import ParsedBatch, parse_csv
from backend.app.db import Database
from backend.app.errors import ApiError, model_unavailable, not_found
from backend.app.logging_setup import get_logger, log
from backend.app.model_service import ModelService
from backend.app.scans import HEX32, HistoryQuery, ScanService

logger = get_logger("batches")
ACTIVE = ("queued", "running", "cancelling")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._ ()-]")


def sanitize_filename(name: str | None) -> str:
    base = (name or "").replace("\\", "/").split("/")[-1].strip()
    base = _SAFE_NAME.sub("_", base).strip(" .")[:100]
    if base and base[0] in "=+-@":  # never start with a spreadsheet formula character
        base = "_" + base[1:]
    return base or "upload.csv"


class BatchService:
    CHUNK = 200

    def __init__(self, db: Database, model: ModelService, scans: ScanService, settings: Settings,
                 clock: Callable[[], datetime] = utcnow) -> None:
        self.db, self.model, self.scans, self.s, self.clock = db, model, scans, settings, clock
        self.chunk = self.CHUNK
        self._queue: queue.Queue = queue.Queue(maxsize=settings.batch_queue_size)
        self._cancel: set[str] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------ lifecycle
    def recover(self) -> int:
        """After a restart nothing is processing: mark unfinished batches failed with a clear message."""
        with self.db.connect() as con:
            n = con.execute(
                "UPDATE batches SET status='failed', finished_at=?, error=? WHERE status IN ('queued','running','cancelling')",
                (iso(self.clock()), "Interrupted by a restart. Upload the file again."),
            ).rowcount
        if n:
            log(logger, "unfinished batches marked failed", count=n)
        return n

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="batch-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            self.process(*item)

    def run_pending(self) -> int:
        """Process queued uploads on the calling thread (used by tests and one-off tools)."""
        n = 0
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                return n
            self.process(*item)
            n += 1

    # ------------------------------------------------------------------ submit
    def submit(self, actor: str, filename: str | None, data: bytes, ip: str | None = None) -> dict:
        if not self.model.available:
            raise model_unavailable()
        parsed = parse_csv(data, self.model.cols, self.s.max_batch_rows)
        bid, now, name = uuid.uuid4().hex, iso(self.clock()), sanitize_filename(filename)
        with self.db.connect() as con:
            con.execute("INSERT INTO batches (id, created_at, filename, status, rows_total, rows_failed) "
                        "VALUES (?,?,?,?,?,?)", (bid, now, name, "queued", parsed.total_rows, parsed.errors_total))
            con.executemany("INSERT INTO batch_errors (batch_id, row_number, code, message, fields) VALUES (?,?,?,?,?)",
                            [(bid, ln, code, msg, ",".join(f)) for ln, code, msg, f in parsed.errors])
            audit(con, self.clock, actor, "batch_submitted", target=bid, ip=ip, detail=f"rows={parsed.total_rows}")
        try:
            self._queue.put_nowait((bid, parsed))
        except queue.Full:
            with self.db.connect() as con:
                con.execute("DELETE FROM batches WHERE id=?", (bid,))
            raise ApiError(429, "queue_full", "Other uploads are still being processed. Try again shortly.",
                           headers={"Retry-After": "30"}) from None
        log(logger, "batch queued", batch_id=bid, rows=parsed.total_rows)
        out = self.get(bid)
        out["notices"] = parsed.notices
        return out

    # ------------------------------------------------------------------ worker body
    def _set(self, con, bid: str, **cols) -> None:
        keys = ", ".join(f"{k}=?" for k in cols)
        con.execute(f"UPDATE batches SET {keys} WHERE id=?", [*cols.values(), bid])

    def process(self, bid: str, parsed: ParsedBatch) -> None:
        try:
            with self.db.connect() as con:
                row = con.execute("SELECT status FROM batches WHERE id=?", (bid,)).fetchone()
                if not row or row["status"] != "queued":
                    return  # cancelled or deleted while waiting
                self._set(con, bid, status="running", started_at=iso(self.clock()),
                          threshold_used=self.model.t_high, model_version=self.model.version)
            keep = self.scans.store_features()
            done = failed = 0
            for start in range(0, len(parsed.rows), self.chunk):
                if bid in self._cancel:
                    break
                scored, errs = [], []
                for line, sample_id, feats in parsed.rows[start:start + self.chunk]:
                    try:
                        scored.append((line, sample_id, feats, self.model.score_one(feats)))
                    except Exception:  # isolate: one bad row must not stop the batch
                        errs.append((line, "scoring_failed", "This row could not be scored.", ""))
                now = iso(self.clock())
                with self.db.connect() as con:
                    for _line, sample_id, feats, sc in scored:
                        self.scans.insert_row(con, uuid.uuid4().hex, now, sample_id, bid, sc, feats if keep else None)
                    con.executemany("INSERT INTO batch_errors (batch_id, row_number, code, message, fields) "
                                    "VALUES (?,?,?,?,?)", [(bid, *e) for e in errs])
                    done += len(scored)
                    failed += len(errs)
                    self._set(con, bid, rows_done=done, rows_failed=parsed.errors_total + failed)
            with self.db.connect() as con:
                cancelled = bid in self._cancel
                self._set(con, bid, status="cancelled" if cancelled else "completed", finished_at=iso(self.clock()))
                audit(con, self.clock, None, "batch_cancelled" if cancelled else "batch_completed", target=bid,
                      detail=f"done={done} failed={parsed.errors_total + failed}")
            log(logger, "batch finished", batch_id=bid, done=done, cancelled=cancelled)
        except Exception as e:
            log(logger, "batch failed", batch_id=bid, exc_type=type(e).__name__)
            with self.db.connect() as con:
                self._set(con, bid, status="failed", finished_at=iso(self.clock()),
                          error="Processing failed unexpectedly. Some rows may have been scored.")
        finally:
            self._cancel.discard(bid)

    # ------------------------------------------------------------------ control
    def cancel(self, actor: str, bid: str, ip: str | None = None) -> dict:
        b = self._row(bid)
        if b["status"] == "queued":
            with self.db.connect() as con:
                self._set(con, bid, status="cancelled", finished_at=iso(self.clock()))
                audit(con, self.clock, actor, "batch_cancelled", target=bid, ip=ip)
        elif b["status"] in ("running", "cancelling"):
            self._cancel.add(bid)
            with self.db.connect() as con:
                self._set(con, bid, status="cancelling")
                audit(con, self.clock, actor, "batch_cancel_requested", target=bid, ip=ip)
        else:
            raise ApiError(409, "not_cancellable", f"This batch is already {b['status']}.")
        return self.get(bid)

    def delete(self, actor: str, bid: str, ip: str | None = None) -> None:
        b = self._row(bid)
        if b["status"] in ACTIVE:
            raise ApiError(409, "batch_busy", "Cancel the batch and wait for it to stop before deleting it.")
        with self.db.connect() as con:
            n = con.execute("DELETE FROM scans WHERE batch_id=?", (bid,)).rowcount
            con.execute("DELETE FROM batches WHERE id=?", (bid,))
            audit(con, self.clock, actor, "batch_deleted", target=bid, ip=ip, detail=f"scans={n}")

    # ------------------------------------------------------------------ read
    def _row(self, bid: str):
        if not HEX32.match(bid or ""):
            raise not_found("Batch")
        with self.db.connect() as con:
            r = con.execute("SELECT * FROM batches WHERE id=?", (bid,)).fetchone()
        if not r:
            raise not_found("Batch")
        return r

    def _view(self, r, counts: dict[str, int]) -> dict:
        total = r["rows_total"]
        finished = r["rows_done"] + r["rows_failed"]
        return {
            "id": r["id"], "created_at": r["created_at"], "filename": r["filename"], "status": r["status"],
            "rows": {"total": total, "scored": r["rows_done"], "failed": r["rows_failed"]},
            "progress": 1.0 if r["status"] == "completed" else (round(finished / total, 4) if total else 1.0),
            "counts": {k: counts.get(k, 0) for k in ("malware_like", "review", "low")},
            "started_at": r["started_at"], "finished_at": r["finished_at"], "error": r["error"],
            "model_version": r["model_version"], "threshold_used": r["threshold_used"],
        }

    def _counts(self, con, bid: str) -> dict[str, int]:
        return {x["verdict_key"]: x["n"] for x in con.execute(
            "SELECT verdict_key, COUNT(*) n FROM scans WHERE batch_id=? GROUP BY verdict_key", (bid,))}

    def get(self, bid: str) -> dict:
        r = self._row(bid)
        with self.db.connect() as con:
            return self._view(r, self._counts(con, bid))

    def list(self, limit: int = 20, offset: int = 0) -> dict:
        if not 1 <= limit <= 100 or offset < 0:
            raise ApiError(400, "invalid_query", "limit must be 1-100 and offset 0 or more.")
        with self.db.connect() as con:
            total = con.execute("SELECT COUNT(*) FROM batches").fetchone()[0]
            rows = con.execute("SELECT * FROM batches ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                               (limit, offset)).fetchall()
            items = [self._view(r, self._counts(con, r["id"])) for r in rows]
        return {"items": items, "total": total, "limit": limit, "offset": offset,
                "has_more": offset + len(items) < total}

    def active(self) -> list[dict]:
        with self.db.connect() as con:
            rows = con.execute(f"SELECT * FROM batches WHERE status IN ({','.join('?' * len(ACTIVE))}) "
                               "ORDER BY created_at", ACTIVE).fetchall()
            return [self._view(r, self._counts(con, r["id"])) for r in rows]

    def results(self, bid: str, q: HistoryQuery) -> dict:
        self._row(bid)
        q.batch_id = bid
        return self.scans.list(q)

    def errors(self, bid: str, limit: int = 100, offset: int = 0) -> dict:
        self._row(bid)
        if not 1 <= limit <= 500 or offset < 0:
            raise ApiError(400, "invalid_query", "limit must be 1-500 and offset 0 or more.")
        with self.db.connect() as con:
            total = con.execute("SELECT COUNT(*) FROM batch_errors WHERE batch_id=?", (bid,)).fetchone()[0]
            rows = con.execute("SELECT row_number, code, message, fields FROM batch_errors WHERE batch_id=? "
                               "ORDER BY row_number LIMIT ? OFFSET ?", (bid, limit, offset)).fetchall()
        return {"items": [{"line": r["row_number"], "code": r["code"], "message": r["message"],
                           "fields": [f for f in (r["fields"] or "").split(",") if f]} for r in rows],
                "total": total, "limit": limit, "offset": offset}
