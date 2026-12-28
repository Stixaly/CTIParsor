"""
Centralized logging configuration for CTIParsor.

This module provides a consistent logging setup across the entire application,
replacing print() statements with proper logging that includes:
- Log levels (DEBUG, INFO, WARNING, ERROR, CRITICAL)
- Timestamps
- Module names
- Request IDs for tracing
- JSON formatting option for structured logging

Usage:
    from api.logging_config import get_logger
    logger = get_logger(__name__)
    logger.info("Processing started")
    logger.error("Failed to process", exc_info=True)
"""

import json
import logging
import logging.handlers
import os
import sys
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any, Dict, Optional, TextIO

from pipeline.env_flags import env_int
from pipeline.redact import redact
from pipeline.regex_safety import compile_pattern

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Environment variables
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
LOG_FORMAT = os.environ.get("LOG_FORMAT", "text")  # "text" or "json"
LOG_FILE = os.environ.get("LOG_FILE", "")  # Empty = no file logging
MAX_LOG_SIZE = env_int("MAX_LOG_SIZE", default=10485760)  # 10MB
LOG_BACKUP_COUNT = env_int("LOG_BACKUP_COUNT", default=5)

# Context-local storage for request IDs.
#
# A ContextVar — NOT threading.local — because the consumer is the async HTTP
# middleware.  All async requests share a single event-loop thread, so a
# thread-local id set before `await call_next(...)` is overwritten by any
# concurrent request that runs while the first is suspended (and the first
# request's clear() then wipes the second's id).  asyncio copies the context per
# task, so a ContextVar isolates each request correctly; it also works across
# the worker's threads (each gets the default).
_request_id_var: ContextVar[Optional[str]] = ContextVar("request_id", default=None)


# ---------------------------------------------------------------------------
# Request ID Management
# ---------------------------------------------------------------------------

def set_request_id(request_id: Optional[str] = None) -> str:
    """
    Set a request ID for the current context (async task / thread).

    If request_id is None, generates a new UUID.
    Returns the request ID that was set.
    """
    if request_id is None:
        import uuid
        request_id = str(uuid.uuid4())[:8]
    _request_id_var.set(request_id)
    return request_id


_REQUEST_ID_RE = compile_pattern(r"^[a-zA-Z0-9\-_]{1,64}$")

# The request id the audit middleware (api/audit.py) assigns, in the ASGI scope, so the
# record and the log lines of one request carry the same id.
REQUEST_ID_SCOPE_KEY = "ctiparsor.request_id"


def request_id_for(raw: str) -> str:
    """The request id for an `X-Request-ID` header value: the value when it is well formed
    (letters, digits, `-` and `_`, up to 64), else a new id.  A header is never written to
    a log line unchecked, which stops a log injection through it."""
    if _REQUEST_ID_RE.fullmatch(raw):
        return raw
    import uuid
    return str(uuid.uuid4())[:8]


def get_request_id() -> str:
    """Get the current request ID for this context, or 'none' if not set."""
    return _request_id_var.get() or "none"


def clear_request_id() -> None:
    """Clear the request ID for the current context."""
    _request_id_var.set(None)


# ---------------------------------------------------------------------------
# Custom JSON Formatter
# ---------------------------------------------------------------------------

class JSONFormatter(logging.Formatter):
    """Formatter that outputs log records as JSON."""

    def __init__(self, include_timestamp: bool = True, include_level: bool = True):
        super().__init__()
        self.include_timestamp = include_timestamp
        self.include_level = include_level

    def format(self, record: logging.LogRecord) -> str:
        """Format the log record as a JSON string."""
        log_data: Dict[str, Any] = {
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": get_request_id(),
        }

        if self.include_timestamp:
            # Same "…T09:38:30.277123Z" as the deprecated utcnow().isoformat() + "Z".
            log_data["timestamp"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        if self.include_level:
            log_data["level"] = record.levelname
            log_data["level_num"] = record.levelno

        # Add exception info if present
        if record.exc_info:
            log_data["exception"] = {
                "type": record.exc_info[0].__name__ if record.exc_info[0] else None,
                "message": str(record.exc_info[1]) if record.exc_info[1] else None,
                "traceback": self.formatException(record.exc_info),
            }

        # Add extra fields
        for key, value in record.__dict__.items():
            if key not in (
                "name", "msg", "args", "created", "filename", "funcName",
                "levelname", "levelno", "lineno", "module", "msecs",
                "pathname", "process", "processName", "relativeCreated",
                "stack_info", "exc_info", "exc_text", "thread", "threadName",
                "message", "request_id", "asctime"
            ):
                try:
                    # Only include JSON-serializable values
                    json.dumps(value)
                    log_data[key] = value
                except (TypeError, ValueError):
                    log_data[key] = str(value)

        return json.dumps(log_data, default=str)


# ---------------------------------------------------------------------------
# Custom Text Formatter
# ---------------------------------------------------------------------------

class TextFormatter(logging.Formatter):
    """Custom text formatter with request ID."""

    def format(self, record: logging.LogRecord) -> str:
        """Format the log record with request ID."""
        request_id = get_request_id()
        timestamp = self.formatTime(record)
        level = record.levelname
        logger = record.name
        message = record.getMessage()

        # Build the base format
        base = f"[{timestamp}] [{level:8}] [{request_id}] {logger}: {message}"

        # Add exception info if present
        if record.exc_info:
            base += f"\n{self.formatException(record.exc_info)}"

        return base


# ---------------------------------------------------------------------------
# Logger Setup
# ---------------------------------------------------------------------------

def setup_logging(stream: Optional[TextIO] = None) -> None:
    """
    Configure the root logger with handlers, the console one on `stream` (stdout by default).

    This should be called once at application startup.
    """
    # Convert log level string to logging constant
    level = getattr(logging, LOG_LEVEL, logging.INFO)

    # Create root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    # Remove existing handlers
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)

    # Create formatter based on configuration
    formatter: logging.Formatter
    if LOG_FORMAT == "json":
        formatter = JSONFormatter()
    else:
        formatter = TextFormatter(
            fmt="%(asctime)s [%(levelname)s] [%(request_id)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout if stream is None else stream)
    console_handler.setLevel(level)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)

    # File handler (if configured)
    if LOG_FILE:
        file_handler = logging.handlers.RotatingFileHandler(
            LOG_FILE,
            maxBytes=MAX_LOG_SIZE,
            backupCount=LOG_BACKUP_COUNT,
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)

    # Set levels for noisy libraries
    logging.getLogger("pdfminer").setLevel(logging.ERROR)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)
    logging.getLogger("transformers").setLevel(logging.ERROR)
    logging.getLogger("sentence_transformers").setLevel(logging.ERROR)


def get_logger(name: str) -> logging.Logger:
    """
    Get a logger with the given name.

    Args:
        name: The logger name (typically __name__)

    Returns:
        A configured logger instance
    """
    return logging.getLogger(name)


# ---------------------------------------------------------------------------
# Convenience Functions
# ---------------------------------------------------------------------------

def log_function_call(logger: logging.Logger, func_name: str, **kwargs) -> None:
    """Log a function call with its arguments."""
    args_str = ", ".join(f"{k}={v}" for k, v in kwargs.items())
    logger.debug(f"Calling {func_name}({args_str})")


def log_error(logger: logging.Logger, message: str, exc_info: bool = True, **extra) -> None:
    """Log an error with optional exception info."""
    extra["request_id"] = get_request_id()
    if exc_info:
        logger.error(message, exc_info=True, extra=extra)
    else:
        logger.error(message, extra=extra)


def log_warning(logger: logging.Logger, message: str, **extra) -> None:
    """Log a warning with extra context."""
    extra["request_id"] = get_request_id()
    logger.warning(message, extra=extra)


# ---------------------------------------------------------------------------
# Initialize logging on module import
# ---------------------------------------------------------------------------

# On stderr: this import happens in every script, and stdout is where a script prints its
# result (#1698).  The server, the worker and the command lines of api/ then call
# setup_logging() themselves, and log to stdout.
# Only setup logging once
_setup_done = False
if not _setup_done:
    setup_logging(sys.stderr)
    _setup_done = True


def one_line(value: object, limit: int = 200) -> str:
    """A value from a request, safe to put in a log line: line breaks and other control
    characters are written out, so it cannot forge a second line, and it is cut to `limit`."""
    text = str(value)[:limit].replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)


def error_text(exc: BaseException) -> str:
    """An exception for a log line.  The text of a database error can quote the row, so the
    report: only its class and SQLSTATE are given (#1576).  An error the server did not send
    (no SQLSTATE) keeps its text when it is about the connection, which says why it failed."""
    import psycopg

    if hasattr(exc, "sqlstate") and not (exc.sqlstate is None and isinstance(exc, psycopg.OperationalError)):
        return f"{type(exc).__name__} (SQLSTATE {exc.sqlstate})"
    return f"{type(exc).__name__}: {one_line(redact(str(exc)))}"
