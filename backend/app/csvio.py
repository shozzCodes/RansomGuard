"""Strict, text-only CSV reading for batch uploads. Nothing here executes or interprets content."""

from __future__ import annotations

import csv
import io
import math
from dataclasses import dataclass, field

from backend.app.errors import ApiError
from backend.app.ingest import IGNORED, MAX_ABS, SHOW, validate_sample_id

MAX_ROW_ERRORS = 1000  # errors kept per batch (the total is still counted)
MAX_CELL = 64


@dataclass
class ParsedBatch:
    rows: list[tuple[int, str | None, dict[str, float]]] = field(default_factory=list)  # (line, id, features)
    errors: list[tuple[int, str, str, list[str]]] = field(default_factory=list)  # (line, code, message, fields)
    errors_total: int = 0
    notices: list[str] = field(default_factory=list)

    @property
    def total_rows(self) -> int:
        return len(self.rows) + self.errors_total


def _fail(status: int, code: str, message: str, **details) -> ApiError:
    return ApiError(status, code, message, details)


def parse_csv(data: bytes, columns: list[str], max_rows: int) -> ParsedBatch:
    if not data or not data.strip():
        raise _fail(400, "empty_file", "The file is empty.")
    if b"\x00" in data:
        raise _fail(400, "not_text", "This does not look like a text CSV file.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _fail(400, "invalid_encoding", "The file must be UTF-8 encoded text.") from None

    first = text.split("\n", 1)[0]
    if "," not in first and (";" in first or "\t" in first):
        raise _fail(400, "invalid_csv", "Use comma-separated values (found ';' or tab separators).")
    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        header = [h.strip() for h in next(reader)]
    except (StopIteration, csv.Error):
        raise _fail(400, "invalid_csv", "The file has no header row.") from None

    dupes = sorted({h for h in header if header.count(h) > 1})
    if dupes:
        raise _fail(400, "invalid_columns", "Some column names appear more than once.",
                    duplicated=[d[:64] for d in dupes[:SHOW]])
    notices = [f"Ignored column '{c}' (never used for prediction)." for c in IGNORED if c in header]
    usable = [h for h in header if h not in IGNORED]
    want = set(columns) | {"sample_id"}
    missing = [c for c in columns if c not in header]
    unexpected = sorted(h for h in usable if h not in want)
    if missing or unexpected:
        raise ApiError(400, "invalid_columns", "The file's columns do not match the expected 55 features.",
                       {"missing": missing[:SHOW], "missing_count": len(missing),
                        "unexpected": [u[:64] for u in unexpected[:SHOW]], "unexpected_count": len(unexpected)})

    out = ParsedBatch(notices=notices)
    index = {h: i for i, h in enumerate(header)}

    def record_error(line: int, code: str, msg: str, fields: list[str] | None = None) -> None:
        out.errors_total += 1
        if len(out.errors) < MAX_ROW_ERRORS:
            out.errors.append((line, code, msg, (fields or [])[:SHOW]))

    count = 0
    try:
        for line, row in enumerate(reader, start=2):
            if not any(cell.strip() for cell in row):
                continue  # blank line
            count += 1
            if count > max_rows:
                raise _fail(413, "too_many_rows", f"The file has more than {max_rows} rows.", max_rows=max_rows)
            if len(row) != len(header):
                record_error(line, "wrong_field_count", f"Expected {len(header)} fields, found {len(row)}.")
                continue
            sample_id = None
            if "sample_id" in index:
                raw_id = row[index["sample_id"]].strip()
                try:
                    sample_id = validate_sample_id(raw_id) if raw_id else None
                except ApiError:
                    record_error(line, "invalid_sample_id", "sample_id has unsupported characters or is too long.")
                    continue
            feats: dict[str, float] = {}
            bad: list[str] = []
            for c in columns:
                cell = row[index[c]].strip()
                try:
                    v = float(cell) if cell and len(cell) <= MAX_CELL else math.nan
                except ValueError:
                    v = math.nan
                if not math.isfinite(v) or abs(v) > MAX_ABS:
                    bad.append(c)
                else:
                    feats[c] = v
            if bad:
                record_error(line, "invalid_value", f"{len(bad)} field(s) are empty or not finite numbers.", bad)
                continue
            out.rows.append((line, sample_id, feats))
    except csv.Error:
        raise _fail(400, "invalid_csv", "The file could not be read as CSV (check quotes and line breaks).") from None
    if count == 0:
        raise _fail(400, "empty_file", "The file has a header but no data rows.")
    return out
