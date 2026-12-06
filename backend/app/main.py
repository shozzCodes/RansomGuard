"""Application factory. Run: uvicorn backend.app.main:create_app --factory

Written against FastAPI/Starlette but NOT executed in the build sandbox (packages not installable
there). The logic it wires together is covered by the core tests; run `make test` after installing
requirements-dev.txt so backend/tests/test_api.py also runs.
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.app.api.middleware import ApiMiddleware
from backend.app.api.routes import router
from backend.app.api.routes_data import router as data_router
from backend.app.config import Settings
from backend.app.context import AppContext, build_context
from backend.app.errors import ApiError
from backend.app.logging_setup import get_logger, request_id_var, setup_logging

logger = get_logger("app")


def create_app(settings: Settings | None = None, ctx: AppContext | None = None) -> FastAPI:
    setup_logging()
    settings = settings or Settings.from_env()
    ctx = ctx or build_context(settings)
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        ctx.batches.stop()  # finish the current chunk, then stop the workers
        ctx.scheduler.stop()

    app = FastAPI(
        title="RansomGuard API", version="0.2.0", lifespan=lifespan,
        docs_url="/api/v1/docs" if settings.enable_docs else None, redoc_url=None,
        openapi_url="/api/v1/openapi.json",
    )
    app.state.ctx = ctx

    # innermost first: CORS, then our middleware, then host validation (outermost)
    app.add_middleware(CORSMiddleware, allow_origins=[settings.frontend_origin], allow_credentials=True,
                       allow_methods=["GET", "POST", "DELETE"], allow_headers=["Content-Type", "X-CSRF-Token"],
                       max_age=600)
    app.add_middleware(ApiMiddleware, settings=settings, limiter=ctx.limiter)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.trusted_hosts))

    def reply(err: ApiError) -> JSONResponse:
        return JSONResponse(err.body(request_id_var.get()), status_code=err.status, headers=err.headers)

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        return reply(exc)

    @app.exception_handler(RequestValidationError)
    async def _invalid(request: Request, exc: RequestValidationError):
        # never echo submitted values: only where the problem is and what kind it is
        errs = [{"where": [str(p) for p in e.get("loc", ())][1:], "type": e.get("type")}
                for e in exc.errors()][:20]
        return reply(ApiError(400, "invalid_request", "The request is not valid.", {"errors": errs}))

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, f"http_{exc.status_code}")
        return reply(ApiError(exc.status_code, code, "Request could not be completed."))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        logger.error("unhandled error", extra={"fields": {"exc_type": type(exc).__name__}})
        return reply(ApiError(500, "internal_error", "Something went wrong on our side."))

    app.include_router(router)
    app.include_router(data_router)
    ctx.batches.start()  # background worker: processes uploaded batches one at a time
    ctx.scheduler.start()  # retention purge at startup, then hourly
    return app
