"""FastAPI dependencies. Routes are sync `def` so blocking SQLite work runs in the threadpool."""

from __future__ import annotations

from fastapi import Depends, Request, Response

from backend.app.auth import AuthService, Session
from backend.app.context import AppContext
from backend.app.errors import ApiError


def get_ctx(request: Request) -> AppContext:
    return request.app.state.ctx


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def check_origin(request: Request, ctx: AppContext = Depends(get_ctx)) -> None:
    """Reject cross-site browser requests (extra layer on top of SameSite=Strict + CSRF token)."""
    origin = request.headers.get("origin")
    if origin is None:
        return
    allowed = {ctx.settings.frontend_origin, f"{request.url.scheme}://{request.headers.get('host', '')}"}
    if origin not in allowed:
        raise ApiError(403, "csrf_failed", "Cross-origin request blocked.")


def require_session(request: Request, ctx: AppContext = Depends(get_ctx)) -> Session:
    return ctx.auth.authenticate(request.cookies.get(ctx.settings.cookie_name))


def require_session_csrf(request: Request, session: Session = Depends(require_session)) -> Session:
    AuthService.verify_csrf(session, request.headers.get("x-csrf-token"))
    return session


def set_session_cookie(response: Response, ctx: AppContext, token: str) -> None:
    s = ctx.settings
    response.set_cookie(s.cookie_name, token, max_age=s.session_absolute_hours * 3600, path="/",
                        httponly=True, secure=s.cookie_secure, samesite="strict")


def clear_session_cookie(response: Response, ctx: AppContext) -> None:
    s = ctx.settings
    response.delete_cookie(s.cookie_name, path="/", httponly=True, secure=s.cookie_secure, samesite="strict")
