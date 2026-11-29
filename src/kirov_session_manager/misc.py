"""Generic, domain-free (and dependency-free) utilities for the Kiro
session-renewal tool: logging setup/helpers, secret fingerprinting, ISO-8601
parsing, a loopback-port picker, owner-only atomic JSON files and input validators.
Pure stdlib -- boto/playwright specifics stay in session.py."""

from __future__ import annotations

import contextlib
import contextvars
import datetime
import hashlib
import json
import logging
import os
import re
import socket
import tempfile
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kirov_session_manager.exceptions import ConfigurationError

if TYPE_CHECKING:
    from collections.abc import Iterator

log = logging.getLogger(__name__)

#: The scope of the shared engine: everything that is not one store's own pass
#: (the scheduler, `setup`, the dedicated browser profile, start-up and shutdown).
ENGINE_SCOPE = 'ksm'
#: The top-level package of this tool's own loggers. Records from any other logger
#: (botocore, urllib3, ... under ``-v``) are tagged with that library's name instead,
#: so third-party debug output is never mistaken for one of ours. ``__main__`` counts
#: as ours: it is the module's logger name under ``python -m kirov_session_manager.session``.
_OWN_PACKAGES = frozenset({__name__.split('.')[0], '__main__'})
#: The scope the current code runs in; set per store by `log_scope`. A context
#: variable rather than a logger per store, so every line emitted during a store's
#: pass -- including the shared helpers it calls -- is tagged without passing a
#: logger through every function.
_SCOPE: contextvars.ContextVar[str] = contextvars.ContextVar('ksm_log_scope', default=ENGINE_SCOPE)
#: The console line format: the scope tag sits between the level and the message.
LOG_FORMAT = '%(asctime)s %(levelname)-7s [%(scope)s] %(message)s'
LOG_DATEFMT = '%Y-%m-%dT%H:%M:%S%z'

#: An AWS region name as it appears in a hostname (``eu-central-1``, ``us-gov-west-1``).
#: Validated before it is interpolated into a URL this tool builds itself (the Q
#: Developer endpoint and the OIDC authorize URL); botocore only validates the calls
#: it makes.
_REGION_RE = re.compile(r'^[a-z]{2,}(?:-[a-z]+)+-\d{1,2}$')


@contextlib.contextmanager
def log_scope(
    scope: str,
) -> Iterator[None]:
    """Tag every log line emitted inside the block with `scope` (e.g. a store key).

    Nesting works as expected: the previous scope is restored on exit, also when the
    block raises. Context variables do not flow into plain threads; code that logs
    from a worker thread must start it via ``contextvars.copy_context().run``.

    :param scope: The tag to show, e.g. ``'cli'`` or ``'ide'``.
    :return: Context manager; the scope applies for the duration of the block.
    """
    token = _SCOPE.set(scope)
    try:
        yield
    finally:
        _SCOPE.reset(token)


class ScopeFilter(logging.Filter):
    """Stamp each record with ``record.scope`` for the ``[%(scope)s]`` tag.

    Records of this tool's own loggers get the current `log_scope` (``ksm`` outside
    any store); records of third-party loggers get their top-level package name. A
    scope passed explicitly via ``extra={'scope': ...}`` is left alone.
    """

    def filter(
        self,
        record: logging.LogRecord,
    ) -> bool:
        """:return: Always ``True`` -- the filter annotates, it never drops a record."""
        if not hasattr(record, 'scope'):
            package = record.name.split('.')[0]
            record.scope = _SCOPE.get() if package in _OWN_PACKAGES else package
        return True


def configure_logging(
    verbose: bool,
) -> None:
    """Initialize root logging for the CLI.

    Every line carries a scope tag (`ScopeFilter`): ``[cli]`` / ``[ide]`` for the store
    whose pass emitted it, ``[ksm]`` for the shared engine, or the library name for
    third-party output.

    ``-v`` is a deliberate **debugging** switch for authentication problems: at DEBUG,
    botocore logs complete request parameters and response bodies, which include
    client secrets, authorization codes and access/refresh tokens. That is accepted
    and useful when diagnosing auth failures -- treat verbose logs as secrets and do
    not share them. At the default INFO level no secret is ever logged (only SHA-256
    fingerprints and lengths).

    :param verbose: Enable DEBUG-level logging (from ``-v``); INFO otherwise.
    """
    handler = logging.StreamHandler()
    handler.addFilter(ScopeFilter())
    handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=LOG_DATEFMT))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, handlers=[handler])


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


def validate_region(
    region: str,
) -> str:
    """Return `region` if it looks like an AWS region name, else raise.

    :param region: The candidate region (from the store, env or CLI).
    :return: The same region.
    :raises ConfigurationError: It cannot be a region (so it must not reach a URL).
    """
    if not _REGION_RE.match(region):
        raise ConfigurationError(f'{region!r} is not a valid AWS region name (expected e.g. eu-central-1).')
    return region


def require_https(
    url: str,
    what: str,
) -> str:
    """Return `url` if it is an absolute ``https`` URL with a host, else raise.

    Guards the URLs a browser is sent to and then clicks through automatically.

    :param url: The candidate URL.
    :param what: What the URL is (for the error message).
    :return: The same URL.
    :raises ConfigurationError: Not an https URL.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != 'https' or not parsed.hostname:
        raise ConfigurationError(f'the {what} must be an https:// URL (got {url!r}).')
    return url


def read_json_dict(
    path: Path,
) -> dict[str, Any]:
    """Read a JSON object from `path`, or ``{}`` if it is absent/unreadable/not an object.

    :param path: The file to read.
    :return: The parsed object, or ``{}``.
    """
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def atomic_write_json(
    path: Path,
    data: dict[str, Any],
) -> None:
    """Write `data` as pretty JSON to `path`, atomically and owner-only.

    The content goes to a uniquely named temp file in the same directory (created
    ``0600`` by `tempfile.mkstemp`, so a secret is never briefly world-readable),
    is flushed to disk, and then replaces `path` with ``os.replace``. A failure
    removes the temp file, so no copy of the secret is left behind. The replaced
    file takes the temp file's ``0600`` mode, which also tightens a file an older
    version of the tool left more open. Created parent directories are ``0700``.

    :param path: The destination file (its parent is created if needed).
    :param data: The JSON-serializable object to write.
    :raises OSError: The file could not be written or replaced.
    """
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f'{path.name}.', suffix='.tmp')
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
