"""
CloudPilot — Request & Job Correlation Tracking (Phase 3B.8.1).

Responsibilities:
1. Validates and extracts incoming HTTP X-Request-ID / X-Correlation-ID headers.
2. Sanitizes headers against injection and length limits (max 64 chars, alphanumeric + safe punctuation).
3. Injects correlation headers into outgoing HTTP responses.
4. Propagates correlation IDs into structured logging context and database jobs.
5. Emits structured access and latency metrics for API requests.
6. Restores prior ContextVar state cleanly via reset_correlation_context in finally blocks.
"""

import re
import time
import uuid
from typing import Callable, Optional

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.logging import (
    request_id_ctx,
    correlation_id_ctx,
    set_correlation_context,
    reset_correlation_context,
    clear_correlation_context,
    get_logger,
)

logger = get_logger("cloudpilot.api.correlation")

CORRELATION_ID_REGEX = re.compile(r"^[a-zA-Z0-9_\-\.]{1,64}$")
HEADER_REQUEST_ID = "X-Request-ID"
HEADER_CORRELATION_ID = "X-Correlation-ID"


def sanitize_correlation_id(raw_id: Optional[str]) -> str:
    """Validates incoming ID against format rules; generates a safe UUID if invalid or absent."""
    if raw_id:
        cleaned = raw_id.strip()
        if CORRELATION_ID_REGEX.match(cleaned):
            return cleaned
    return str(uuid.uuid4())


def get_current_request_id() -> str:
    """Returns the active request_id from context or generates a new one."""
    current = request_id_ctx.get()
    return current if current else str(uuid.uuid4())


def get_current_correlation_id() -> str:
    """Returns the active correlation_id from context or generates a new one."""
    current = correlation_id_ctx.get() or request_id_ctx.get()
    return current if current else str(uuid.uuid4())


class CorrelationMiddleware(BaseHTTPMiddleware):
    """
    ASGI middleware ensuring every HTTP request carries a verified request and correlation ID,
    records execution latency, and injects tracking headers into responses.
    Restores caller correlation context upon request completion.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start_time = time.time()

        # Extract and sanitize headers
        incoming_req_id = request.headers.get(HEADER_REQUEST_ID)
        incoming_corr_id = request.headers.get(HEADER_CORRELATION_ID) or incoming_req_id

        request_id = sanitize_correlation_id(incoming_req_id)
        correlation_id = sanitize_correlation_id(incoming_corr_id)

        # Store in contextvars with exact token capture
        ctx_tokens = set_correlation_context(request_id=request_id, correlation_id=correlation_id)

        try:
            response = await call_next(request)

            # Inject tracking headers in response
            response.headers[HEADER_REQUEST_ID] = request_id
            response.headers[HEADER_CORRELATION_ID] = correlation_id

            duration_ms = round((time.time() - start_time) * 1000, 2)

            # Record API request metric if registry is available
            try:
                from app.core.metrics import metrics_registry
                metrics_registry.record_api_request(
                    method=request.method,
                    path=request.url.path,
                    status_code=response.status_code,
                    duration_ms=duration_ms
                )
            except Exception:
                pass

            # Structured access logging (excluding noisy health poll logs from access spam)
            if not request.url.path.startswith("/health"):
                logger.info(
                    f"{request.method} {request.url.path} completed with status {response.status_code} in {duration_ms}ms",
                    extra={
                        "operation": "http_request",
                        "status_code": response.status_code,
                        "duration_ms": duration_ms,
                        "component": "api",
                    }
                )

            return response

        except Exception as exc:
            duration_ms = round((time.time() - start_time) * 1000, 2)
            try:
                from app.core.metrics import metrics_registry
                metrics_registry.record_api_request(
                    method=request.method,
                    path=request.url.path,
                    status_code=500,
                    duration_ms=duration_ms
                )
            except Exception:
                pass

            logger.error(
                f"Unhandled exception during {request.method} {request.url.path}: {exc}",
                exc_info=True,
                extra={
                    "operation": "http_request_error",
                    "status_code": 500,
                    "duration_ms": duration_ms,
                    "component": "api",
                }
            )
            raise exc

        finally:
            reset_correlation_context(ctx_tokens)
