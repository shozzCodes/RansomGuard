"""Pure-ASGI middleware: request id, per-IP rate limit, body size limit, security headers, access log.

Not executed in the build sandbox (FastAPI/Starlette were not installable there). See docs/security.md.
"""

from __future__ import annotations

import json
import time
import uuid

from starlette.datastructures import MutableHeaders

from backend.app.config import Settings
from backend.app.errors import ApiError, rate_limited
from backend.app.logging_setup import get_logger, log, request_id_var
from backend.app.security import RateLimiter, security_headers

logger = get_logger("http")
_BODY_METHODS = {"POST", "PUT", "PATCH"}


class ApiMiddleware:
    def __init__(self, app, settings: Settings, limiter: RateLimiter) -> None:
        self.app, self.s, self.limiter = app, settings, limiter

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rid = uuid.uuid4().hex  # never trust a client-supplied id
        token = request_id_var.set(rid)
        started = time.perf_counter()
        status = {"code": 0}
        extra = {**security_headers(), "X-Request-ID": rid}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
                headers = MutableHeaders(scope=message)
                for k, v in extra.items():
                    headers[k] = v
            await send(message)

        async def reject(err: ApiError) -> None:
            body = json.dumps(err.body(rid)).encode()
            hdrs = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
            hdrs += [(k.lower().encode(), v.encode()) for k, v in err.headers.items()]
            await send_wrapper({"type": "http.response.start", "status": err.status, "headers": hdrs})
            await send_wrapper({"type": "http.response.body", "body": body})

        try:
            path, method = scope["path"], scope["method"]
            ip = (scope.get("client") or ("unknown", 0))[0]
            if path.startswith("/api/") and not self.limiter.allow(f"ip:{ip}", self.s.rate_limit_per_minute):
                await reject(rate_limited(60))
                return
            if method in _BODY_METHODS:
                # h11/httptools enforce the declared length, so checking the header bounds the body.
                hdr = dict(scope["headers"])
                cl = hdr.get(b"content-length")
                if cl is None:
                    await reject(ApiError(411, "length_required", "Content-Length is required."))
                    return
                limit = (self.s.max_upload_bytes + 64 * 1024) if path == "/api/v1/batches" else self.s.max_json_bytes
                if not cl.isdigit() or int(cl) > limit:
                    await reject(ApiError(413, "payload_too_large", "The request body is too large.",
                                          {"max_bytes": limit}))
                    return
            await self.app(scope, receive, send_wrapper)
        finally:
            log(logger, "request", method=scope.get("method"), path=scope.get("path"),
                status=status["code"], ms=round((time.perf_counter() - started) * 1000, 1))
            request_id_var.reset(token)
