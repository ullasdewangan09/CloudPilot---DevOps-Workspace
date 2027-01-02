"""
CloudPilot Auth Service — Structured Logging & Operational Observability (Phase 3D.2D).

Provides:
1. JSON-formatted structured logging suitable for container environments.
2. ContextVar token-based correlation tracking across async requests.
3. Strict allowlist (ALLOWED_LOG_FIELDS) preventing arbitrary extra leaks.
4. Centralized sensitive-data redaction (JWTs, Bearer tokens, passwords, DB URIs, OAuth codes/secrets).
"""

import json
import logging
import re
import sys
import traceback
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set

from app.core.config import ENVIRONMENT, LOG_FORMAT, LOG_LEVEL, SERVICE_NAME

request_id_ctx: ContextVar[Optional[str]] = ContextVar("auth_request_id_ctx", default=None)
correlation_id_ctx: ContextVar[Optional[str]] = ContextVar("auth_correlation_id_ctx", default=None)
workspace_id_ctx: ContextVar[Optional[str]] = ContextVar("auth_workspace_id_ctx", default=None)


@dataclass
class CorrelationContextTokens:
    request_id_token: Optional[Token] = None
    correlation_id_token: Optional[Token] = None
    workspace_id_token: Optional[Token] = None


def set_correlation_context(
    request_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> CorrelationContextTokens:
    return CorrelationContextTokens(
        request_id_token=request_id_ctx.set(request_id) if request_id is not None else None,
        correlation_id_token=correlation_id_ctx.set(correlation_id) if correlation_id is not None else None,
        workspace_id_token=workspace_id_ctx.set(str(workspace_id)) if workspace_id is not None else None,
    )


def reset_correlation_context(tokens: Optional[CorrelationContextTokens]) -> None:
    if not tokens:
        return
    if tokens.request_id_token is not None:
        request_id_ctx.reset(tokens.request_id_token)
    if tokens.correlation_id_token is not None:
        correlation_id_ctx.reset(tokens.correlation_id_token)
    if tokens.workspace_id_token is not None:
        workspace_id_ctx.reset(tokens.workspace_id_token)


@contextmanager
def correlation_scope(
    request_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    tokens = set_correlation_context(
        request_id=request_id,
        correlation_id=correlation_id,
        workspace_id=workspace_id,
    )
    try:
        yield
    finally:
        reset_correlation_context(tokens)


ALLOWED_LOG_FIELDS: Set[str] = {
    "timestamp",
    "level",
    "service",
    "environment",
    "logger",
    "message",
    "component",
    "request_id",
    "correlation_id",
    "workspace_id",
    "operation",
    "duration_ms",
    "status_code",
    "error_code",
    "exception",
}

SENSITIVE_FIELD_BLOCKLIST: Set[str] = {
    "password",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "jwt",
    "jwt_secret",
    "authorization",
    "client_secret",
    "code_verifier",
    "email",
    "secret",
}

REDACTION_PATTERNS = [
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_.+/=]*"), "Bearer [REDACTED_JWT]"),
    (re.compile(r"(?i)(access_token|refresh_token|jwt|jwt_secret|client_secret|code_verifier)[\s:=]+['\"]?([^\s'\",]+)['\"]?"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)(password|passwd|pwd)[\s:=]+['\"]?([^\s'\",]+)['\"]?"), r"\1=[REDACTED]"),
    (re.compile(r"(postgres(?:ql)?://[^:]+:)([^@]+)(@)"), r"\1***:***\3"),
    (re.compile(r"(redis://[^:]*:)([^@]+)(@)"), r"\1***\3"),
]


def redact_sensitive_data(text: str) -> str:
    if not isinstance(text, str):
        text = str(text)
    for pattern, replacement in REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class JSONLogFormatter(logging.Formatter):
    """Formats Auth Service log records as single-line JSON with strict field allowlist."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "service": SERVICE_NAME,
            "environment": ENVIRONMENT,
            "logger": record.name,
            "message": redact_sensitive_data(record.getMessage()),
            "component": getattr(record, "component", None) or ("api" if "api" in record.name else "core"),
        }

        req_id = getattr(record, "request_id", None) or request_id_ctx.get()
        if req_id:
            log_entry["request_id"] = req_id

        corr_id = getattr(record, "correlation_id", None) or correlation_id_ctx.get() or req_id
        if corr_id:
            log_entry["correlation_id"] = corr_id

        wid = getattr(record, "workspace_id", None) or workspace_id_ctx.get()
        if wid:
            log_entry["workspace_id"] = str(wid)

        for attr in ("operation", "duration_ms", "status_code", "error_code"):
            val = getattr(record, attr, None)
            if val is not None:
                log_entry[attr] = val

        if record.exc_info:
            exc_type, exc_val, exc_tb = record.exc_info
            formatted_tb = "".join(traceback.format_exception(exc_type, exc_val, exc_tb))
            log_entry["exception"] = {
                "type": getattr(exc_type, "__name__", "Exception"),
                "message": redact_sensitive_data(str(exc_val)),
                "stacktrace": redact_sensitive_data(formatted_tb),
            }

        sanitized = {
            k: v for k, v in log_entry.items()
            if k in ALLOWED_LOG_FIELDS and k not in SENSITIVE_FIELD_BLOCKLIST
        }
        return json.dumps(sanitized, default=str)


class TextLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        safe_msg = redact_sensitive_data(record.getMessage())
        req_id = getattr(record, "request_id", None) or request_id_ctx.get() or "-"
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        line = f"{ts} [{record.levelname:<5}] [{record.name}] [req:{req_id}] {safe_msg}"
        if record.exc_info:
            exc_type, exc_val, exc_tb = record.exc_info
            line += "\n" + redact_sensitive_data("".join(traceback.format_exception(exc_type, exc_val, exc_tb)))
        return line


_logging_initialized = False


def setup_logging(
    level: Optional[str] = None,
    log_format: Optional[str] = None,
    force: bool = False,
) -> None:
    global _logging_initialized
    if _logging_initialized and not force:
        return

    lvl_str = (level or LOG_LEVEL).upper()
    numeric_level = getattr(logging, lvl_str, logging.INFO)
    fmt_str = (log_format or LOG_FORMAT).lower()

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(numeric_level)
    handler.setFormatter(TextLogFormatter() if fmt_str == "text" else JSONLogFormatter())
    root_logger.addHandler(handler)

    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    _logging_initialized = True


def get_logger(name: str) -> logging.Logger:
    if not _logging_initialized:
        setup_logging()
    return logging.getLogger(name)
