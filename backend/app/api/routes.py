"""HTTP routes (/api/v1). Thin: validation, auth and logic live in the core modules."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse

from backend.app.api.deps import (check_origin, clear_session_cookie, client_ip, get_ctx, require_session,
                                  require_session_csrf, set_session_cookie)
from backend.app.api.schemas import ChangePasswordIn, LoginIn, ScanIn, SetupIn
from backend.app.auth import Session
from backend.app.context import AppContext
from backend.app.errors import model_unavailable, not_found
from backend.app.ingest import validate_single

router = APIRouter(prefix="/api/v1")
_SCAN_ID = re.compile(r"^[0-9a-f]{32}$")
Origin = [Depends(check_origin)]


# ---------------------------------------------------------------- health
@router.get("/health", tags=["meta"])
def health() -> dict:
    return {"status": "ok"}


@router.get("/ready", tags=["meta"])
def ready(ctx: AppContext = Depends(get_ctx)):
    r = ctx.readiness()
    body = {"ready": r["ready"], "database": r["database"], "model": r["model"]}
    return JSONResponse(body, status_code=200 if r["ready"] else 503)


# ---------------------------------------------------------------- auth
@router.get("/auth/status", tags=["auth"])
def auth_status(ctx: AppContext = Depends(get_ctx)) -> dict:
    return {"setup_required": ctx.auth.setup_required()}


@router.post("/auth/setup", status_code=201, tags=["auth"], dependencies=Origin)
def auth_setup(body: SetupIn, request: Request, ctx: AppContext = Depends(get_ctx)) -> dict:
    return ctx.auth.setup(body.username, body.password, client_ip(request))


@router.post("/auth/login", tags=["auth"], dependencies=Origin)
def auth_login(body: LoginIn, request: Request, response: Response, ctx: AppContext = Depends(get_ctx)) -> dict:
    token, s = ctx.auth.login(body.username, body.password, client_ip(request))
    set_session_cookie(response, ctx, token)
    return {"user": {"username": s.username}, "csrf_token": s.csrf_token, "expires_at": s.expires_at}


@router.get("/auth/me", tags=["auth"])
def auth_me(s: Session = Depends(require_session)) -> dict:
    return {"user": {"username": s.username}, "csrf_token": s.csrf_token, "expires_at": s.expires_at}


@router.post("/auth/logout", status_code=204, tags=["auth"], dependencies=Origin)
def auth_logout(request: Request, ctx: AppContext = Depends(get_ctx),
                s: Session = Depends(require_session_csrf)) -> Response:
    ctx.auth.logout(s, client_ip(request))
    resp = Response(status_code=204)
    clear_session_cookie(resp, ctx)
    return resp


@router.post("/auth/change-password", status_code=204, tags=["auth"], dependencies=Origin)
def auth_change_password(body: ChangePasswordIn, request: Request, ctx: AppContext = Depends(get_ctx),
                         s: Session = Depends(require_session_csrf)) -> Response:
    ctx.auth.change_password(s, body.current_password, body.new_password, client_ip(request))
    resp = Response(status_code=204)  # every session, including this one, was revoked
    clear_session_cookie(resp, ctx)
    return resp


# ---------------------------------------------------------------- model
@router.get("/model", tags=["model"])
def model_info(ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> dict:
    return ctx.model.info()


@router.get("/features", tags=["model"])
def feature_catalog(ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> dict:
    if not ctx.model.available:
        raise model_unavailable()
    return ctx.model.feature_catalog()


@router.get("/template.csv", tags=["model"])
def template_csv(ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> Response:
    if not ctx.model.available:
        raise model_unavailable()
    header = ",".join(["sample_id", *ctx.model.cols]) + "\n"
    return Response(header, media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="ransomguard-template.csv"'})


# ---------------------------------------------------------------- scans
@router.post("/scans", status_code=201, tags=["scans"], dependencies=Origin)
def create_scan(body: ScanIn, request: Request, ctx: AppContext = Depends(get_ctx),
                s: Session = Depends(require_session_csrf)) -> dict:
    if not ctx.model.available:
        raise model_unavailable()
    rec = validate_single(body.model_dump(), ctx.model.cols)
    return ctx.scans.create(s.username, rec, client_ip(request))


@router.get("/scans/{scan_id}", tags=["scans"])
def get_scan(scan_id: str, ctx: AppContext = Depends(get_ctx), _: Session = Depends(require_session)) -> dict:
    if not _SCAN_ID.match(scan_id):
        raise not_found("Scan")
    return ctx.scans.get(scan_id)


@router.delete("/scans/{scan_id}", status_code=204, tags=["scans"], dependencies=Origin)
def delete_scan(scan_id: str, request: Request, ctx: AppContext = Depends(get_ctx),
                s: Session = Depends(require_session_csrf)) -> Response:
    if not _SCAN_ID.match(scan_id):
        raise not_found("Scan")
    ctx.scans.delete(s.username, scan_id, client_ip(request))
    return Response(status_code=204)
