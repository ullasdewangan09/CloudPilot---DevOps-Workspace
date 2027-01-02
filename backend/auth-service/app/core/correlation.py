"""
CloudPilot Auth Service — Request Correlation Middleware (Phase 3D.2D).
"""

import re
import time
import uuid
from typing import Callable, Optional

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.logging import (
    correlation_id_ctx,
    get_logger,
    request_id_ctx,
    reset_correlation_context,
    set_correlation_context,
)

logger = get_logger("cloudpilot.auth.correlation")

CORRELATION_ID_REGEX = re.compile(r"^[a-zA-Z0-9_\-\.]{1,64}$")
HEADER_REQUEST_ID = "X-Request-ID"
HEADER_CORRELATION_ID = "X-Correlation-ID"


def sanitize_correlation_id(raw_id: Optional[str]) -> str:
    if raw_id:
        cleaned = raw_id.strip()
        if CORRELATION_ID_REGEX.match(cleaned):
            return cleaned
    return str(uuid.uuid4())


def get_current_request_id() -> str:
    return request_id_ctx.get() or str(uuid.uuid4())


def get_current_correlation_id() -> str:
    return correlation_id_ctx.get() or request_id_ctx.get() or str(uuid.uuid4())


class CorrelationMiddleware(BaseHTTPMiddleware):
    """Sanitizes incoming X-Request-ID / X-Correlation-ID, sets ContextVars, and injects response headers."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start_time = time.time()
        incoming_req_id = request.headers.get(HEADER_REQUEST_ID)
        incoming_corr_id = request.headers.get(HEADER_CORRELATION_ID) or incoming_req_id

        request_id = sanitize_correlation_id(incoming_req_id)
        correlation_id = sanitize_correlation_id(incoming_corr_id)

        ctx_tokens = set_correlation_context(request_id=request_id, correlation_id=correlation_id)

        try:
            response = await call_next(request)
            response.headers[HEADER_REQUEST_ID] = request_id
            response.headers[HEADER_CORRELATION_ID] = correlation_id

            duration_ms = round((time.time() - start_time) * 1000, 2)
            if not request.url.path.startswith("/health"):
                logger.info(
                    f"{request.method} {request.url.path} completed with status {response.status_code} in {duration_ms}ms",
                    extra={
                        "operation": "http_request",
                        "status_code": response.status_code,
                        "duration_ms": duration_ms,
                        "component": "api",
                    },
                )
            return response

        except Exception as exc:
            duration_ms = round((time.time() - start_time) * 1000, 2)
            logger.error(
                f"Unhandled exception during {request.method} {request.url.path}: {type(exc).__name__}",
                exc_info=True,
                extra={
                    "operation": "http_request_error",
                    "status_code": 500,
                    "duration_ms": duration_ms,
                    "component": "api",
                },
            )
            raise exc

        finally:
            reset_correlation_context(ctx_tokens)
