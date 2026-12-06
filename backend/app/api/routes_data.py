"""Phase 6 HTTP routes: batches, history, dashboard, settings, reports, exports, data wipe.

Thin wrappers over the core services. Written against FastAPI but not executed in the build sandbox.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, File, Request, Response, UploadFile

from backend.app.api.deps import (
    check_origin,
    client_ip,
    get_ctx,
    require_session,
    require_session_csrf,
)
from backend.app.auth import Session
from backend.app.context import AppContext
from backend.app.errors import ApiError
from backend.app.scans import parse_history_query

router = APIRouter(prefix="/api/v1")
Origin = [Depends(check_origin)]
WIPE_PHRASE = "DELETE ALL DATA"


def _int_param(request: Request, name: str, default: int) -> int:
    raw = request.query_params.get(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        raise ApiError(400, "invalid_query", f"{name} must be a whole number.") from None


def _download(data: bytes, filename: str, media_type: str) -> Response:
    return Response(data, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


# ---------------------------------------------------------------- history
@router.get("/scans", tags=["history"])
def list_scans(request: Request, ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> dict:
    return ctx.scans.list(parse_history_query(dict(request.query_params)))


@router.post("/scans/delete", tags=["history"], dependencies=Origin)
def delete_scans(request: Request, body: dict[str, Any] = Body(...), ctx: AppContext = Depends(get_ctx),
                 s: Session = Depends(require_session_csrf)) -> dict:
    return {"deleted": ctx.scans.delete_many(s.username, body.get("ids"), client_ip(request))}


@router.get("/exports/scans.csv", tags=["history"])
def export_scans(request: Request, ctx: AppContext = Depends(get_ctx),
                 s: Session = Depends(require_session)) -> Response:
    data, name = ctx.reports.history_csv(s.username, parse_history_query(dict(request.query_params)),
                                         client_ip(request))
    return _download(data, name, "text/csv; charset=utf-8")


@router.post("/data/wipe", tags=["history"], dependencies=Origin)
def wipe_data(request: Request, body: dict[str, Any] = Body(...), ctx: AppContext = Depends(get_ctx),
              s: Session = Depends(require_session_csrf)) -> dict:
    if body.get("confirm") != WIPE_PHRASE:
        raise ApiError(400, "confirmation_required", f'Send {{"confirm": "{WIPE_PHRASE}"}} to delete all scan data.')
    return ctx.scans.wipe_all(s.username, client_ip(request))


# ---------------------------------------------------------------- batches
@router.post("/batches", status_code=202, tags=["batches"], dependencies=Origin)
def upload_batch(request: Request, file: UploadFile = File(...), ctx: AppContext = Depends(get_ctx),
                 s: Session = Depends(require_session_csrf)) -> dict:
    name = file.filename or ""
    if not name.lower().endswith(".csv"):
        raise ApiError(400, "invalid_file", "Please upload a .csv file.")
    limit = ctx.settings.max_upload_bytes
    data = file.file.read(limit + 1)  # never read more than the limit
    if len(data) > limit:
        raise ApiError(413, "payload_too_large", "The file is too large.", {"max_bytes": limit})
    return ctx.batches.submit(s.username, name, data, client_ip(request))


@router.get("/batches", tags=["batches"])
def list_batches(request: Request, ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> dict:
    return ctx.batches.list(_int_param(request, "limit", 20), _int_param(request, "offset", 0))


@router.get("/batches/{batch_id}", tags=["batches"])
def get_batch(batch_id: str, ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> dict:
    return ctx.batches.get(batch_id)


@router.post("/batches/{batch_id}/cancel", tags=["batches"], dependencies=Origin)
def cancel_batch(batch_id: str, request: Request, ctx: AppContext = Depends(get_ctx),
                 s: Session = Depends(require_session_csrf)) -> dict:
    return ctx.batches.cancel(s.username, batch_id, client_ip(request))


@router.delete("/batches/{batch_id}", status_code=204, tags=["batches"], dependencies=Origin)
def delete_batch(batch_id: str, request: Request, ctx: AppContext = Depends(get_ctx),
                 s: Session = Depends(require_session_csrf)) -> Response:
    ctx.batches.delete(s.username, batch_id, client_ip(request))
    return Response(status_code=204)


@router.get("/batches/{batch_id}/results", tags=["batches"])
def batch_results(batch_id: str, request: Request, ctx: AppContext = Depends(get_ctx),
                  _: Session = Depends(require_session)) -> dict:
    params = {k: v for k, v in request.query_params.items() if k != "batch_id"}
    return ctx.batches.results(batch_id, parse_history_query(params))


@router.get("/batches/{batch_id}/errors", tags=["batches"])
def batch_errors(batch_id: str, request: Request, ctx: AppContext = Depends(get_ctx),
                 _: Session = Depends(require_session)) -> dict:
    return ctx.batches.errors(batch_id, _int_param(request, "limit", 100), _int_param(request, "offset", 0))


# ---------------------------------------------------------------- dashboard and settings
@router.get("/dashboard/summary", tags=["dashboard"])
def dashboard(request: Request, ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> dict:
    return ctx.dashboard.summary(_int_param(request, "days", 30))


@router.get("/settings", tags=["settings"])
def get_settings(ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> dict:
    return ctx.app_settings.public()


@router.put("/settings", tags=["settings"], dependencies=Origin)
def update_settings(request: Request, body: dict[str, Any] = Body(...), ctx: AppContext = Depends(get_ctx),
                    s: Session = Depends(require_session_csrf)) -> dict:
    return ctx.app_settings.update(s.username, body, client_ip(request))


# ---------------------------------------------------------------- reports
@router.get("/reports", tags=["reports"])
def list_reports(request: Request, ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> dict:
    return ctx.reports.list(_int_param(request, "limit", 50), _int_param(request, "offset", 0))


@router.get("/reports/scans/{scan_id}.pdf", tags=["reports"])
def scan_report(scan_id: str, request: Request, ctx: AppContext = Depends(get_ctx),
                s: Session = Depends(require_session)) -> Response:
    data, name = ctx.reports.scan_pdf(s.username, scan_id, client_ip(request))
    return _download(data, name, "application/pdf")


@router.get("/reports/batches/{batch_id}.pdf", tags=["reports"])
def batch_report_pdf(batch_id: str, request: Request, ctx: AppContext = Depends(get_ctx),
                     s: Session = Depends(require_session)) -> Response:
    data, name = ctx.reports.batch_pdf(s.username, batch_id, client_ip(request))
    return _download(data, name, "application/pdf")


@router.get("/reports/batches/{batch_id}.csv", tags=["reports"])
def batch_report_csv(batch_id: str, request: Request, ctx: AppContext = Depends(get_ctx),
                     s: Session = Depends(require_session)) -> Response:
    data, name = ctx.reports.batch_csv(s.username, batch_id, client_ip(request))
    return _download(data, name, "text/csv; charset=utf-8")
