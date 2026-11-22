"""Generic, domain-free (and dependency-free) utilities for the Kiro
session-renewal tool: logging setup/helpers, secret fingerprinting, ISO-8601
parsing, and a loopback-port picker. Pure stdlib -- boto/playwright specifics
stay in session.py."""

from __future__ import annotations

import datetime
import hashlib
import logging
import socket

log = logging.getLogger(__name__)


def configure_logging(
    verbose: bool,
) -> None:
    """Initialize root logging for the CLI.

    :param verbose: Enable DEBUG-level logging (from ``-v``); INFO otherwise.
    """
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format='%(asctime)s %(levelname)-7s %(message)s',
        datefmt='%Y-%m-%dT%H:%M:%S%z',
    )


def log_expected_failure(
    msg: str,
    *args: object,
) -> None:
    """Log an expected (`ApplicationError`) failure caught by an exception handler.

    Emits one clean ERROR line with the error's curated, user-facing message and
    NO traceback -- even in verbose mode. Expected failures are not bugs; their
    raise-site stack (e.g. main -> cmd_renew -> run_once) carries no diagnostic
    value and only reads like an unhandled crash. Genuinely unexpected exceptions
    still surface with a traceback (they propagate uncaught). This helper also
    keeps direct ``log.error`` calls out of ``except`` blocks (ruff TRY400 /
    SonarQube "use logging.exception").

    :param msg: printf-style log message.
    :param args: printf-style arguments for `msg`.
    """
    log.error(msg, *args)


def sha12(
    s: str,
) -> str:
    """Short, log-safe fingerprint of a secret.

    :param s: The secret value (never logged verbatim).
    :return: The first 12 hex chars of its SHA-256.
    """
    return hashlib.sha256(s.encode()).hexdigest()[:12]


def parse_expiry(
    s: str,
) -> datetime.datetime:
    """Parse an ISO8601 expiry via the stdlib (no custom format strings).

    `datetime.fromisoformat` (3.11+) accepts every form in play: kiro-cli's
    7-digit-fraction 'Z' writes (excess digits truncated), our plain
    `isoformat(timespec='seconds')` writes, and legacy compact '...Z' values.
    Writes use plain `isoformat()` too -- kiro-cli's parser is RFC3339-tolerant
    (verified for the '+00:00' offset form in both auth-store rows).

    :param s: ISO8601 timestamp string, e.g. ``2026-07-22T10:52:14.5610630Z``.
    :return: The timezone-aware parsed datetime (naive inputs are assumed UTC).
    """
    dt = datetime.datetime.fromisoformat(s.strip())
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=datetime.UTC)


def free_port() -> int:
    """
    :return: An ephemeral loopback port (used for the PKCE redirect callback).
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])
