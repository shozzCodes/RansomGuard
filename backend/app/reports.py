"""Reports and exports: scan PDF, batch PDF/CSV, history CSV. Every CSV cell that comes from text is
neutralised against spreadsheet formula injection; every report carries the limitations and advisory."""

from __future__ import annotations

import csv
import io
import uuid
from collections.abc import Callable, Iterable
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.app.auth import audit, iso, utcnow
from backend.app.batches import BatchService
from backend.app.db import Database
from backend.app.errors import ApiError
from backend.app.model_service import ModelService
from backend.app.scans import ADVISORY, HistoryQuery, ScanService

FORMULA_CHARS = ("=", "+", "-", "@", "\t", "\r", "\n")
VERDICT_COLORS = {  # colour is decoration only: the verdict is always written out in words
    "malware_like": (colors.HexColor("#8b1a1a"), colors.HexColor("#fde8e8")),
    "review": (colors.HexColor("#7a5200"), colors.HexColor("#fff4d6")),
    "low": (colors.HexColor("#1b5e20"), colors.HexColor("#e6f4e7")),
}
MAX_FLAGGED_ROWS = 100
MAX_REVIEW_ROWS = 50


def csv_safe(value):
    """Prefix text that a spreadsheet could execute as a formula. Numbers are left as numbers."""
    if value is None:
        return ""
    if isinstance(value, str) and value.lstrip()[:1] in FORMULA_CHARS:
        return "'" + value
    return value


def _csv(header: list[str], rows: Iterable[list]) -> bytes:
    buf = io.StringIO(newline="")
    w = csv.writer(buf)
    w.writerow(header)
    for r in rows:
        w.writerow([csv_safe(v) for v in r])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")  # BOM so Excel reads UTF-8


def _num(v: float) -> str:
    if v == 0:
        return "0"
    if abs(v) >= 1e5 or abs(v) < 1e-3:
        return f"{v:.3e}"
    return f"{v:,.2f}".rstrip("0").rstrip(".")


def _prob(p: float) -> str:
    return ">0.9999" if p > 0.9999 else "<0.0001" if p < 0.0001 else f"{p:.4f}"


def _when(iso_ts: str | None) -> str:
    return datetime.fromisoformat(iso_ts).strftime("%Y-%m-%d %H:%M UTC") if iso_ts else "-"


def _p(text: str, style) -> Paragraph:
    return Paragraph(escape(str(text)), style)


class ReportService:
    def __init__(self, db: Database, model: ModelService, scans: ScanService, batches: BatchService,
                 clock: Callable[[], datetime] = utcnow) -> None:
        self.db, self.model, self.scans, self.batches, self.clock = db, model, scans, batches, clock

    # ------------------------------------------------------------------ log
    def _log(self, actor: str, kind: str, target: str | None, filename: str, ip: str | None) -> str:
        rid = uuid.uuid4().hex
        with self.db.connect() as con:
            con.execute("INSERT INTO reports (id, created_at, kind, target_id, filename) VALUES (?,?,?,?,?)",
                        (rid, iso(self.clock()), kind, target, filename))
            audit(con, self.clock, actor, "report_generated", target=target, ip=ip, detail=kind)
        return rid

    def list(self, limit: int = 50, offset: int = 0) -> dict:
        if not 1 <= limit <= 200 or offset < 0:
            raise ApiError(400, "invalid_query", "limit must be 1-200 and offset 0 or more.")
        with self.db.connect() as con:
            total = con.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            rows = con.execute("SELECT * FROM reports ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                               (limit, offset)).fetchall()
        return {"items": [dict(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    # ------------------------------------------------------------------ CSV
    def history_csv(self, actor: str, q: HistoryQuery, ip: str | None = None) -> tuple[bytes, str]:
        rows = [[r["id"], r["created_at"], r["sample_id"], r["batch_id"], r["verdict"]["label"],
                 r["score"]["probability"], r["score"]["logit"], r["threshold_used"], r["model_version"]]
                for r in self.scans.iter_export(q)]
        data = _csv(["scan_id", "scanned_at", "sample_id", "batch_id", "verdict", "probability",
                     "score_logit", "threshold_logit", "model_version"], rows)
        name = f"ransomguard-history-{self.clock():%Y%m%d}.csv"
        self._log(actor, "history_csv", None, name, ip)
        return data, name

    def batch_csv(self, actor: str, batch_id: str, ip: str | None = None) -> tuple[bytes, str]:
        b = self.batches.get(batch_id)
        q = HistoryQuery(batch_id=batch_id, sort="score_desc")
        rows = [[r["id"], r["sample_id"], r["verdict"]["label"], r["score"]["probability"], r["score"]["logit"],
                 r["threshold_used"], r["model_version"]] for r in self.scans.iter_export(q)]
        data = _csv(["scan_id", "sample_id", "verdict", "probability", "score_logit", "threshold_logit",
                     "model_version"], rows)
        name = f"ransomguard-batch-{b['id'][:8]}.csv"
        self._log(actor, "batch_csv", batch_id, name, ip)
        return data, name

    # ------------------------------------------------------------------ PDF plumbing
    def _styles(self) -> dict:
        base = getSampleStyleSheet()
        return {
            "title": ParagraphStyle("t", parent=base["Title"], fontSize=20, alignment=0, spaceAfter=4),
            "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=4),
            "body": ParagraphStyle("b", parent=base["BodyText"], fontSize=9.5, leading=13),
            "small": ParagraphStyle("s", parent=base["BodyText"], fontSize=8, leading=10.5, textColor=colors.HexColor("#444444")),
            "cell": ParagraphStyle("c", parent=base["BodyText"], fontSize=8.5, leading=10.5),
            "cellb": ParagraphStyle("cb", parent=base["BodyText"], fontSize=8.5, leading=10.5, fontName="Helvetica-Bold"),
            "verdict": ParagraphStyle("v", parent=base["Title"], fontSize=17, alignment=0, spaceAfter=0, leading=21),
        }

    def _build(self, story: list, title: str, rid: str) -> bytes:
        buf = io.BytesIO()
        label = f"RansomGuard report RG-{rid[:12].upper()}"

        def footer(canvas, doc):
            canvas.saveState()
            canvas.setFont("Helvetica", 7.5)
            canvas.setFillColor(colors.HexColor("#555555"))
            canvas.drawString(18 * mm, 10 * mm, f"{label}  |  model {self.model.version if self.model.available else '-'}")
            canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
            canvas.drawString(18 * mm, 6 * mm, "Decision-support triage only. Not antivirus or EDR.")
            canvas.restoreState()

        doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                                bottomMargin=18 * mm, title=title, author="RansomGuard", creator="RansomGuard")
        doc.build(story, onFirstPage=footer, onLaterPages=footer)
        return buf.getvalue()

    def _kv(self, rows: list[tuple[str, str]], st: dict) -> Table:
        t = Table([[_p(k, st["cellb"]), _p(v, st["cell"])] for k, v in rows], colWidths=[40 * mm, 134 * mm])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#dddddd")),
                               ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
        return t

    def _grid(self, header: list[str], rows: list[list[str]], widths: list[float], st: dict) -> Table:
        data = [[_p(h, st["cellb"]) for h in header]] + [[_p(c, st["cell"]) for c in r] for r in rows]
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eceff3")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cccccc")),
                               ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5)]))
        return t

    def _closing(self, st: dict) -> list:
        out = [_p("Limitations of this model", st["h2"])]
        out += [Paragraph("&bull; " + escape(x), st["small"]) for x in (self.model.limitations if self.model.available else [])]
        out += [Spacer(1, 6), _p(ADVISORY, st["small"])]
        return [KeepTogether(out)]  # never split the limitations across pages

    def _verdict_banner(self, key: str, label: str, st: dict) -> Table:
        fg, bg = VERDICT_COLORS[key]
        t = Table([[Paragraph(f'<font color="{fg.hexval().replace("0x", "#")}">{escape(label)}</font>', st["verdict"])]],
                  colWidths=[174 * mm])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), bg), ("BOX", (0, 0), (-1, -1), 0.8, fg),
                               ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                               ("LEFTPADDING", (0, 0), (-1, -1), 10)]))
        return t

    # ------------------------------------------------------------------ scan PDF
    def scan_pdf(self, actor: str, scan_id: str, ip: str | None = None) -> tuple[bytes, str]:
        s = self.scans.get(scan_id)
        rid, st = uuid.uuid4().hex, self._styles()
        ex, th = s["explanation"], s["thresholds"]
        story: list = [_p("RansomGuard scan report", st["title"]),
                       self._kv([("Report ID", f"RG-{rid[:12].upper()}"), ("Generated", _when(iso(self.clock()))),
                                 ("Scan ID", s["id"]), ("Sample ID", s["sample_id"] or "-"),
                                 ("Scanned at", _when(s["created_at"])), ("Model version", s["model"]["version"]),
                                 ("Batch", s["batch_id"] or "single scan")], st),
                       Spacer(1, 8), self._verdict_banner(s["verdict"]["key"], s["verdict"]["label"], st), Spacer(1, 6),
                       self._kv([("Probability", _prob(s["score"]["probability"])),
                                 ("Score (log-odds)", f"{s['score']['logit']:.3f}"),
                                 ("Malware-like threshold", f"{th['malware_like_logit']:.3f} (log-odds, used for this scan)"),
                                 ("Review threshold", f"{th['review_logit']:.3f}")], st),
                       _p("Why this verdict", st["h2"]), _p(ex.get("summary", ""), st["body"])]
        if ex["raises_score"]:
            story += [Spacer(1, 4), _p("Features that raised the score", st["body"]), self._grid(
                ["Feature", "Submitted", "Typical benign", "Compared", "Impact"],
                [[f["label"], _num(f["value"]), _num(f["benign_typical"]), f["direction"], f"+{f['contribution']:.2f}"]
                 for f in ex["raises_score"]], [66, 26, 30, 24, 28], st)]
        if ex["lowers_score"]:
            story += [Spacer(1, 6), _p("Features that made it look more benign", st["body"]), self._grid(
                ["Feature", "Submitted", "Typical benign", "Compared", "Impact"],
                [[f["label"], _num(f["value"]), _num(f["benign_typical"]), f["direction"], f"{f['contribution']:.2f}"]
                 for f in ex["lowers_score"]], [66, 26, 30, 24, 28], st)]
        story += [_p("About the input", st["h2"])]
        oor = s["input"]["out_of_range"]
        story += [_p(f"{len(oor)} of 55 features were outside the range seen in the training data."
                     + (" Treat this result with extra caution: the input looks unusual for this model." if s["input"]["unusual"] else ""),
                     st["body"])]
        if not s["features"]:
            story += [_p("The submitted feature values were not stored (privacy setting).", st["small"])]
        story += self._closing(st)
        name = f"ransomguard-scan-{s['id'][:8]}.pdf"
        data = self._build(story, f"RansomGuard scan {s['id'][:8]}", rid)
        self._log(actor, "scan_pdf", scan_id, name, ip)
        return data, name

    # ------------------------------------------------------------------ batch PDF
    def batch_pdf(self, actor: str, batch_id: str, ip: str | None = None) -> tuple[bytes, str]:
        b = self.batches.get(batch_id)
        rid, st = uuid.uuid4().hex, self._styles()
        total = max(b["rows"]["scored"], 1)
        c = b["counts"]
        labels = self.model.labels if self.model.available else {"high": "Malware-like profile", "review": "Needs review", "low": "No malware indicators found"}
        story: list = [_p("RansomGuard batch report", st["title"]),
                       self._kv([("Report ID", f"RG-{rid[:12].upper()}"), ("Generated", _when(iso(self.clock()))),
                                 ("Batch ID", b["id"]), ("File", b["filename"]), ("Status", b["status"]),
                                 ("Submitted", _when(b["created_at"])), ("Finished", _when(b["finished_at"])),
                                 ("Rows", f"{b['rows']['total']} total, {b['rows']['scored']} scored, {b['rows']['failed']} could not be scored"),
                                 ("Model version", b["model_version"] or "-"),
                                 ("Malware-like threshold", f"{b['threshold_used']:.3f} (log-odds)" if b["threshold_used"] is not None else "-")], st),
                       _p("Results", st["h2"]), self._grid(["Verdict", "Samples", "Share of scored rows"], [
                           [labels["high"], str(c["malware_like"]), f"{100 * c['malware_like'] / total:.1f}%"],
                           [labels["review"], str(c["review"]), f"{100 * c['review'] / total:.1f}%"],
                           [labels["low"], str(c["low"]), f"{100 * c['low'] / total:.1f}%"]], [80, 30, 64], st)]
        for key, title, cap in (("malware_like", labels["high"], MAX_FLAGGED_ROWS), ("review", labels["review"], MAX_REVIEW_ROWS)):
            n = c[key]
            if not n:
                continue
            page = self.scans.list(HistoryQuery(verdicts=(key,), batch_id=batch_id, sort="score_desc", limit=cap))
            story += [_p(f"{title}: highest scores first", st["h2"]), self._grid(
                ["#", "Sample ID", "Scan ID", "Probability", "Score"],
                [[str(i + 1), r["sample_id"] or "-", r["id"][:12], _prob(r["score"]["probability"]), f"{r['score']['logit']:.2f}"]
                 for i, r in enumerate(page["items"])], [10, 52, 44, 34, 34], st)]
            if n > cap:
                story += [_p(f"{n - cap} more not shown. Use the CSV export for the full list.", st["small"])]
        if b["rows"]["failed"]:
            errs = self.batches.errors(batch_id, limit=10)
            story += [_p("Rows that could not be scored", st["h2"]),
                      _p(f"{b['rows']['failed']} row(s) were skipped. First {len(errs['items'])}:", st["body"]),
                      self._grid(["Line", "Reason", "Fields"], [[str(e["line"]), e["message"], ", ".join(e["fields"][:4]) or "-"]
                                                                   for e in errs["items"]], [16, 100, 58], st)]
        if b["error"]:
            story += [_p("Batch error", st["h2"]), _p(b["error"], st["body"])]
        story += self._closing(st)
        name = f"ransomguard-batch-{b['id'][:8]}.pdf"
        data = self._build(story, f"RansomGuard batch {b['id'][:8]}", rid)
        self._log(actor, "batch_pdf", batch_id, name, ip)
        return data, name
