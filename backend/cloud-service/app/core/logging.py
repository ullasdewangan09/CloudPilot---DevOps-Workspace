"""
CloudPilot — Structured Logging & Operational Observability (Phase 3B.8.1).

Responsibilities:
1. High-performance JSON-formatted structured logging for containerized cloud environments.
2. Context-variable-driven correlation tracking with exact Token-based lifecycle management.
3. Strict allowlist of permitted output fields (ALLOWED_LOG_FIELDS) preventing arbitrary LogRecord.extra leaks.
4. Centralized redaction of sensitive credentials (AWS keys, STS tokens, JWTs, passwords, Fernet keys, lease tokens, external IDs).
5. Comprehensive exception chain formatting and redaction across __cause__ and __context__.
6. Configurable log level and format (json vs text).
"""

import json
import logging
import os
import re
import sys
import traceback
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set

from app.core.config import LOG_LEVEL, LOG_FORMAT, SERVICE_NAME, ENVIRONMENT

# ── Correlation Context Variables ────────────────────────────────────────────
request_id_ctx: ContextVar[Optional[str]] = ContextVar("request_id_ctx", default=None)
correlation_id_ctx: ContextVar[Optional[str]] = ContextVar("correlation_id_ctx", default=None)
job_id_ctx: ContextVar[Optional[str]] = ContextVar("job_id_ctx", default=None)
workspace_id_ctx: ContextVar[Optional[str]] = ContextVar("workspace_id_ctx", default=None)
cloud_account_id_ctx: ContextVar[Optional[str]] = ContextVar("cloud_account_id_ctx", default=None)
worker_id_ctx: ContextVar[Optional[str]] = ContextVar("worker_id_ctx", default=None)


@dataclass
class CorrelationContextTokens:
    """Encapsulates ContextVar tokens returned during set_correlation_context for exact restoration."""
    request_id_token: Optional[Token] = None
    correlation_id_token: Optional[Token] = None
    job_id_token: Optional[Token] = None
    workspace_id_token: Optional[Token] = None
    cloud_account_id_token: Optional[Token] = None
    worker_id_token: Optional[Token] = None


def set_correlation_context(
    request_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
    job_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    cloud_account_id: Optional[str] = None,
    worker_id: Optional[str] = None,
) -> CorrelationContextTokens:
    """Sets correlation identifiers in the current async/thread execution context and returns reset tokens."""
    return CorrelationContextTokens(
        request_id_token=request_id_ctx.set(request_id) if request_id is not None else None,
        correlation_id_token=correlation_id_ctx.set(correlation_id) if correlation_id is not None else None,
        job_id_token=job_id_ctx.set(str(job_id)) if job_id is not None else None,
        workspace_id_token=workspace_id_ctx.set(str(workspace_id)) if workspace_id is not None else None,
        cloud_account_id_token=cloud_account_id_ctx.set(str(cloud_account_id)) if cloud_account_id is not None else None,
        worker_id_token=worker_id_ctx.set(str(worker_id)) if worker_id is not None else None,
    )


def reset_correlation_context(tokens: Optional[CorrelationContextTokens]) -> None:
    """Resets correlation context variables back to their exact prior values using the stored tokens."""
    if not tokens:
        return
    if tokens.request_id_token is not None:
        request_id_ctx.reset(tokens.request_id_token)
    if tokens.correlation_id_token is not None:
        correlation_id_ctx.reset(tokens.correlation_id_token)
    if tokens.job_id_token is not None:
        job_id_ctx.reset(tokens.job_id_token)
    if tokens.workspace_id_token is not None:
        workspace_id_ctx.reset(tokens.workspace_id_token)
    if tokens.cloud_account_id_token is not None:
        cloud_account_id_ctx.reset(tokens.cloud_account_id_token)
    if tokens.worker_id_token is not None:
        worker_id_ctx.reset(tokens.worker_id_token)


def clear_correlation_context() -> None:
    """Resets all correlation context variables in the current execution context to None."""
    request_id_ctx.set(None)
    correlation_id_ctx.set(None)
    job_id_ctx.set(None)
    workspace_id_ctx.set(None)
    cloud_account_id_ctx.set(None)
    worker_id_ctx.set(None)


@contextmanager
def correlation_scope(
    request_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
    job_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    cloud_account_id: Optional[str] = None,
    worker_id: Optional[str] = None,
):
    """Context manager setting correlation context for a block and cleanly resetting it upon exit."""
    tokens = set_correlation_context(
        request_id=request_id,
        correlation_id=correlation_id,
        job_id=job_id,
        workspace_id=workspace_id,
        cloud_account_id=cloud_account_id,
        worker_id=worker_id,
    )
    try:
        yield
    finally:
        reset_correlation_context(tokens)


# ── Allowed Output Fields & Sensitive Blocklist ─────────────────────────────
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
    "job_id",
    "workspace_id",
    "cloud_account_id",
    "worker_id",
    "operation",
    "resource_type",
    "duration_ms",
    "error_code",
    "status_code",
    "attempt",
    "total_resources",
    "status",
    "synced",
    "stale",
    "failed",
    "count",
    "exception",
}

SENSITIVE_FIELD_BLOCKLIST: Set[str] = {
    "lease_token",
    "token",
    "credentials",
    "secret",
    "secret_key",
    "aws_secret_access_key",
    "session_token",
    "aws_session_token",
    "authorization",
    "password",
    "external_id",
    "encryption_key",
    "fernet_key",
    "provider_response",
    "raw_response",
}


# ── Sensitive Value Redaction ────────────────────────────────────────────────
REDACTION_PATTERNS = [
    # AWS Access Key ID
    (re.compile(r"(?i)(AKIA|ASIA|AROA)[A-Z0-9]{16}"), r"\1[REDACTED_AWS_KEY]"),
    # AWS Secret Access Key
    (re.compile(r"(?i)(aws_secret_access_key|secret_key|secret_access_key)[\s:=]+['\"]?([A-Za-z0-9/+=]{30,60})['\"]?"), r"\1=[REDACTED]"),
    # AWS Session Token
    (re.compile(r"(?i)(aws_session_token|session_token|SessionToken)[\s:=]+['\"]?([A-Za-z0-9/+=]{50,})['\"]?"), r"\1=[REDACTED]"),
    # Bearer / JWT Tokens
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+"), "Bearer [REDACTED_JWT]"),
    (re.compile(r"(?i)jwt[\s:=]+['\"]?[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+['\"]?"), "jwt=[REDACTED_JWT]"),
    # Lease Tokens & Internal tokens
    (re.compile(r"(?i)(lease_token)[\s:=]+['\"]?([A-Za-z0-9-_]+)['\"]?"), r"\1=[REDACTED]"),
    # Passwords & DB connection secrets
    (re.compile(r"(?i)(password|passwd|pwd)[\s:=]+['\"]?([^\s'\"]+)['\"]?"), r"\1=[REDACTED]"),
    (re.compile(r"(postgres(?:ql)?://[^:]+:)([^@]+)(@)"), r"\1***:***\3"),
    # External IDs & Role ARNs
    (re.compile(r"(?i)(external_id|externalid)[\s:=]+['\"]?([^\s'\",]+)['\"]?"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)(fernet_key|encryption_key)[\s:=]+['\"]?([^\s'\",]+)['\"]?"), r"\1=[REDACTED]"),
]


def redact_sensitive_data(text: str) -> str:
    """Redacts sensitive credentials, tokens, and secrets from string."""
    if not isinstance(text, str):
        text = str(text)
    for pattern, replacement in REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


# ── Structured Formatters ───────────────────────────────────────────────────

class JSONLogFormatter(logging.Formatter):
    """
    Formats log records as single-line JSON objects with correlation attributes.
    Enforces strict ALLOWED_LOG_FIELDS allowlist and blocks sensitive fields.
    """

    def format(self, record: logging.LogRecord) -> str:
        now_iso = datetime.now(timezone.utc).isoformat()
        raw_message = record.getMessage()
        safe_message = redact_sensitive_data(raw_message)

        log_entry: Dict[str, Any] = {
            "timestamp": now_iso,
            "level": record.levelname,
            "service": SERVICE_NAME,
            "environment": ENVIRONMENT,
            "logger": record.name,
            "message": safe_message,
        }

        # Component resolution
        component = getattr(record, "component", None)
        if not component:
            if "worker" in record.name or "sync_worker" in record.filename:
                component = "sync_worker"
            elif "api" in record.name:
                component = "api"
            elif "cache" in record.name:
                component = "cache"
            elif "resource_sync" in record.name or "discovery" in record.name:
                component = "discovery_engine"
            elif "job_queue" in record.name:
                component = "job_queue"
            else:
                component = "core"
        log_entry["component"] = component

        # Correlation Context
        req_id = getattr(record, "request_id", None) or request_id_ctx.get()
        if req_id and "request_id" in ALLOWED_LOG_FIELDS:
            log_entry["request_id"] = req_id

        corr_id = getattr(record, "correlation_id", None) or correlation_id_ctx.get() or req_id
        if corr_id and "correlation_id" in ALLOWED_LOG_FIELDS:
            log_entry["correlation_id"] = corr_id

        jid = getattr(record, "job_id", None) or job_id_ctx.get()
        if jid and "job_id" in ALLOWED_LOG_FIELDS:
            log_entry["job_id"] = str(jid)

        wid = getattr(record, "workspace_id", None) or workspace_id_ctx.get()
        if wid and "workspace_id" in ALLOWED_LOG_FIELDS:
            log_entry["workspace_id"] = str(wid)

        aid = getattr(record, "cloud_account_id", None) or cloud_account_id_ctx.get()
        if aid and "cloud_account_id" in ALLOWED_LOG_FIELDS:
            log_entry["cloud_account_id"] = str(aid)

        worker_id = getattr(record, "worker_id", None) or worker_id_ctx.get()
        if worker_id and "worker_id" in ALLOWED_LOG_FIELDS:
            log_entry["worker_id"] = str(worker_id)

        # Operational attributes (strictly allowlisted, sensitive blocklisted)
        for attr in ("operation", "resource_type", "duration_ms", "error_code", "status_code", "attempt", "total_resources", "status", "synced", "stale", "failed", "count"):
            if attr in ALLOWED_LOG_FIELDS and attr not in SENSITIVE_FIELD_BLOCKLIST:
                val = getattr(record, attr, None)
                if val is not None:
                    log_entry[attr] = val

        # Exception formatting (handles chained exceptions __cause__ and __context__)
        if record.exc_info:
            exc_type, exc_val, exc_tb = record.exc_info
            formatted_tb = "".join(traceback.format_exception(exc_type, exc_val, exc_tb))
            log_entry["exception"] = {
                "type": getattr(exc_type, "__name__", "Exception"),
                "message": redact_sensitive_data(str(exc_val)),
                "stacktrace": redact_sensitive_data(formatted_tb),
            }

        # Filter strictly by ALLOWED_LOG_FIELDS and ensure no blocklisted key escapes
        sanitized_entry = {
            k: v for k, v in log_entry.items()
            if k in ALLOWED_LOG_FIELDS and k not in SENSITIVE_FIELD_BLOCKLIST
        }

        return json.dumps(sanitized_entry, default=str)


class TextLogFormatter(logging.Formatter):
    """Readable human-friendly formatter with correlation details and redaction."""

    def format(self, record: logging.LogRecord) -> str:
        safe_msg = redact_sensitive_data(record.getMessage())
        req_id = getattr(record, "request_id", None) or request_id_ctx.get() or "-"
        job_id = getattr(record, "job_id", None) or job_id_ctx.get() or "-"
        corr = f" [req:{req_id} job:{job_id}]" if req_id != "-" or job_id != "-" else ""

        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        formatted = f"{ts} [{record.levelname:<5}] [{record.name}]{corr} {safe_msg}"

        if record.exc_info:
            exc_type, exc_val, exc_tb = record.exc_info
            formatted_tb = "".join(traceback.format_exception(exc_type, exc_val, exc_tb))
            formatted += f"\n{redact_sensitive_data(formatted_tb)}"

        return formatted


# ── Centralized Setup ────────────────────────────────────────────────────────

_logging_initialized = False


def setup_logging(
    level: Optional[str] = None,
    log_format: Optional[str] = None,
    force: bool = False
) -> None:
    """Configures root logger with single handler, sensitive redaction, and structured format."""
    global _logging_initialized
    if _logging_initialized and not force:
        return

    lvl_str = (level or LOG_LEVEL).upper()
    numeric_level = getattr(logging, lvl_str, logging.INFO)
    fmt_str = (log_format or LOG_FORMAT).lower()

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)

    # Remove existing stream handlers to prevent duplicate messages
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(numeric_level)

    if fmt_str == "text":
        handler.setFormatter(TextLogFormatter())
    else:
        handler.setFormatter(JSONLogFormatter())

    root_logger.addHandler(handler)

    # Silence excessively verbose external loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("botocore").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)

    _logging_initialized = True


def get_logger(name: str) -> logging.Logger:
    """Returns a logger with structured logging compatibility."""
    if not _logging_initialized:
        setup_logging()
    return logging.getLogger(name)
