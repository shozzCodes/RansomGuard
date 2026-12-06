"""Stable, machine-readable API errors. The message is for people; the code is the contract."""

from __future__ import annotations

from typing import Any


class ApiError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.details = details or {}
        self.headers = headers or {}

    def body(self, request_id: str | None = None) -> dict:
        err = {"code": self.code, "message": self.message, "details": self.details}
        if request_id:
            err["request_id"] = request_id
        return {"error": err}


def bad_request(code: str, message: str, **details: Any) -> ApiError:
    return ApiError(400, code, message, details)


def unauthorized(message: str = "Authentication required.") -> ApiError:
    return ApiError(401, "unauthorized", message)


def not_found(what: str = "Resource") -> ApiError:
    return ApiError(404, "not_found", f"{what} not found.")


def rate_limited(retry_after: int) -> ApiError:
    return ApiError(
        429, "rate_limited", "Too many attempts. Try again later.",
        {"retry_after_seconds": retry_after}, {"Retry-After": str(retry_after)},
    )


def model_unavailable() -> ApiError:
    return ApiError(503, "model_unavailable", "The detection model is not available right now.")
