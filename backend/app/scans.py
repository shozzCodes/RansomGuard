"""Scan creation, retrieval, history search and deletion. Logs carry ids/verdicts, never feature values."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from backend.app.auth import audit, iso, utcnow
from backend.app.config import Settings
from backend.app.db import Database
from backend.app.errors import ApiError, model_unavailable, not_found
from backend.app.ingest import Record
from backend.app.logging_setup import get_logger, log
from backend.app.model_service import ModelService, Score

logger = get_logger("scans")
ADVISORY = (
    "Decision-support triage only. This is not antivirus or EDR and does not prove a system is clean "
    "or infected."
)
VERDICT_KEYS = ("malware_like", "review", "low")
SORTS = {  # allowlist: user input only ever selects a key, never reaches the SQL text
    "newest": "created_at DESC, id DESC",
    "oldest": "created_at ASC, id ASC",
    "score_desc": "score_logit DESC, id ASC",
    "score_asc": "score_logit ASC, id ASC",
}
HEX32 = re.compile(r"^[0-9a-f]{32}$")
MAX_PAGE = 200
MAX_BULK = 500
MAX_EXPORT = 50_000


@dataclass
class HistoryQuery:
    verdicts: tuple[str, ...] = ()
    batch_id: str | None = None
    q: str | None = None
    date_from: str | None = None
    date_to: str | None = None
    sort: str = "newest"
    limit: int = 50
    offset: int = 0


def _bad(msg: str, **d) -> ApiError:
    return ApiError(400, "invalid_query", msg, d)


def parse_history_query(p: dict) -> HistoryQuery:
    """Validate query-string style input (all values strings or None)."""
    q = HistoryQuery()
    if p.get("verdict"):
        vs = tuple(v for v in str(p["verdict"]).split(",") if v)
        if not vs or any(v not in VERDICT_KEYS for v in vs):
            raise _bad("verdict must be one or more of: " + ", ".join(VERDICT_KEYS))
        q.verdicts = vs
    if p.get("batch_id"):
        if not HEX32.match(str(p["batch_id"])):
            raise _bad("batch_id is not valid.")
        q.batch_id = p["batch_id"]
    if p.get("q"):
        if len(str(p["q"])) > 64:
            raise _bad("Search text is too long (max 64 characters).")
        q.q = str(p["q"])
    for key, attr in (("date_from", "date_from"), ("date_to", "date_to")):
        if p.get(key):
            try:
                date.fromisoformat(str(p[key]))
            except ValueError:
                raise _bad(f"{key} must be a date like 2026-01-31.") from None
            setattr(q, attr, str(p[key]))
    if p.get("sort"):
        if p["sort"] not in SORTS:
            raise _bad("sort must be one of: " + ", ".join(SORTS))
        q.sort = p["sort"]
    try:
        if p.get("limit") is not None:
            q.limit = int(p["limit"])
        if p.get("offset") is not None:
            q.offset = int(p["offset"])
    except (TypeError, ValueError):
        raise _bad("limit and offset must be whole numbers.") from None
    if not 1 <= q.limit <= MAX_PAGE or q.offset < 0:
        raise _bad(f"limit must be 1-{MAX_PAGE} and offset 0 or more.")
    return q


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _where(q: HistoryQuery) -> tuple[str, list]:
    cl, args = [], []
    if q.verdicts:
        cl.append(f"verdict_key IN ({','.join('?' * len(q.verdicts))})")
        args += list(q.verdicts)
    if q.batch_id:
        cl.append("batch_id = ?")
        args.append(q.batch_id)
    if q.q:
        like = _like_escape(q.q)
        cl.append("(sample_id LIKE ? ESCAPE '\\' OR id LIKE ? ESCAPE '\\')")
        args += [f"%{like}%", f"{like.lower()}%"]
    if q.date_from:
        cl.append("created_at >= ?")
        args.append(q.date_from)
    if q.date_to:  # inclusive of the whole end day
        cl.append("created_at < ?")
        args.append((date.fromisoformat(q.date_to) + timedelta(days=1)).isoformat())
    return (" WHERE " + " AND ".join(cl)) if cl else "", args


def _summary(r) -> dict:
    return {
        "id": r["id"], "created_at": r["created_at"], "sample_id": r["sample_id"], "batch_id": r["batch_id"],
        "verdict": {"key": r["verdict_key"], "label": r["verdict_label"]},
        "score": {"logit": r["score_logit"], "probability": r["probability"]},
        "threshold_used": r["threshold_used"], "model_version": r["model_version"],
    }


class ScanService:
    def __init__(self, db: Database, model: ModelService, settings: Settings,
                 clock: Callable[[], datetime] = utcnow, app_settings=None) -> None:
        self.db, self.model, self.s, self.clock, self.app_settings = db, model, settings, clock, app_settings

    def store_features(self) -> bool:
        return self.app_settings.get("store_features") if self.app_settings else self.s.store_features

    # ------------------------------------------------------------------ write
    def insert_row(self, con, scan_id: str, now: str, sample_id: str | None, batch_id: str | None,
                   sc: Score, features: dict | None) -> None:
        con.execute(
            "INSERT INTO scans (id, created_at, batch_id, sample_id, model_version, threshold_used, "
            "review_threshold, score_logit, probability, verdict_key, verdict_label, features_json, "
            "explanation_json, out_of_range_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (scan_id, now, batch_id, sample_id, self.model.version, self.model.t_high, self.model.t_review,
             sc.logit, sc.probability, sc.verdict_key, sc.verdict_label,
             json.dumps(features) if features is not None else None,
             json.dumps(sc.explanation), json.dumps(sc.out_of_range)),
        )

    def create(self, actor: str, rec: Record, ip: str | None = None) -> dict:
        if not self.model.available:
            raise model_unavailable()
        sc = self.model.score_one(rec.features)
        sid, now = uuid.uuid4().hex, iso(self.clock())
        keep = self.store_features()  # read before opening the write transaction (SQLite: one writer)
        with self.db.connect() as con:
            self.insert_row(con, sid, now, rec.sample_id, None, sc, rec.features if keep else None)
            audit(con, self.clock, actor, "scan_created", target=sid, ip=ip)
        log(logger, "scan created", scan_id=sid, verdict=sc.verdict_key)
        out = self.get(sid)
        out["input"]["notices"] = rec.notices
        return out

    def delete(self, actor: str, scan_id: str, ip: str | None = None) -> None:
        with self.db.connect() as con:
            if con.execute("DELETE FROM scans WHERE id=?", (scan_id,)).rowcount == 0:
                raise not_found("Scan")
            audit(con, self.clock, actor, "scan_deleted", target=scan_id, ip=ip)

    def delete_many(self, actor: str, ids: list, ip: str | None = None) -> int:
        if not isinstance(ids, list) or not ids or len(ids) > MAX_BULK:
            raise ApiError(400, "invalid_request", f"Send 1-{MAX_BULK} scan ids.")
        if any(not isinstance(i, str) or not HEX32.match(i) for i in ids):
            raise ApiError(400, "invalid_request", "Every id must be a 32-character hex scan id.")
        with self.db.connect() as con:
            n = con.execute(f"DELETE FROM scans WHERE id IN ({','.join('?' * len(ids))})", ids).rowcount
            audit(con, self.clock, actor, "scans_deleted_bulk", ip=ip, detail=f"count={n}")
        return n

    def wipe_all(self, actor: str, ip: str | None = None) -> dict:
        """Delete every scan, batch and report record. Accounts and the audit log are kept."""
        with self.db.connect() as con:
            scans = con.execute("DELETE FROM scans").rowcount
            batches = con.execute("DELETE FROM batches").rowcount
            con.execute("DELETE FROM reports")
            audit(con, self.clock, actor, "data_wiped", ip=ip, detail=f"scans={scans} batches={batches}")
        return {"scans_deleted": scans, "batches_deleted": batches}

    # ------------------------------------------------------------------ read
    def get(self, scan_id: str) -> dict:
        with self.db.connect() as con:
            r = con.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not r:
            raise not_found("Scan")
        oor = json.loads(r["out_of_range_json"])
        return {
            **_summary(r),
            "thresholds": {"malware_like_logit": r["threshold_used"], "review_logit": r["review_threshold"]},
            "model": {"version": r["model_version"]},
            "explanation": json.loads(r["explanation_json"]),
            "input": {"out_of_range": oor, "unusual": len(oor) >= self.s.unusual_input_min_features,
                      "notices": []},
            "features": json.loads(r["features_json"]) if r["features_json"] else None,
            "advisory": ADVISORY,
        }

    def list(self, q: HistoryQuery) -> dict:
        where, args = _where(q)
        with self.db.connect() as con:
            total = con.execute("SELECT COUNT(*) FROM scans" + where, args).fetchone()[0]
            rows = con.execute(f"SELECT * FROM scans{where} ORDER BY {SORTS[q.sort]} LIMIT ? OFFSET ?",
                               [*args, q.limit, q.offset]).fetchall()
        return {"items": [_summary(r) for r in rows], "total": total, "limit": q.limit, "offset": q.offset,
                "has_more": q.offset + len(rows) < total}

    def iter_export(self, q: HistoryQuery) -> Iterator[dict]:
        """Rows for CSV export (capped). Never includes feature values."""
        where, args = _where(q)
        with self.db.connect() as con:
            rows = con.execute(f"SELECT * FROM scans{where} ORDER BY {SORTS[q.sort]} LIMIT ?",
                               [*args, MAX_EXPORT]).fetchall()
        for r in rows:
            yield _summary(r)
