"""Auth-store backends: one `AuthStore` per place a Kiro session can live.

The tool's canonical in-memory model is the Kiro CLI's own JSON shape -- snake_case
``token`` / ``registration`` / ``profile`` dicts (see the key constants and
ARCHITECTURE.md §2). Each backend translates between that model and its on-disk
format, so a single renewal engine in `session.py` can target several stores in one
run (the CLI's SQLite ``auth_kv``, and -- added later -- the Kiro IDE's AWS SSO token
cache) without knowing how any of them is laid out.

A backend is an `AuthStore`: it says where it lives (`location`), whether it is there
(`exists`), and yields a writable `StoreSession` from `open()`. The session is the
transactional handle the engine reads and writes through; the engine verifies a write
by reading it back through the same handle, so the verification is identical for every
backend.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

from kirov_session_manager.exceptions import DbWriteError, StoreError

if TYPE_CHECKING:
    from collections.abc import Iterator

    from kirov_session_manager.config import Config

#: The two `auth_kv` rows and the one `state` row the Kiro CLI keeps (note the
#: upstream ``odic`` typo). These are the canonical key names of the whole tool: the
#: CLI store uses them literally, and `session.py` imports them from here.
TOKEN_KEY = 'kirocli:odic:token'  # noqa: S105 -- sqlite row key name, not a secret
REG_KEY = 'kirocli:odic:device-registration'
PROFILE_KEY = 'api.codewhisperer.profile'

#: The OAuth scopes the Kiro CLI registers its client with. They are a property of the
#: APP, not of the org or the user: the app's backend expects exactly these. They are
#: only needed when this tool registers a client itself (a from-scratch PKCE login after
#: a logout); a renewal reuses the app's own client, and scopes the store already
#: records always win. So they are fixed here rather than configurable.
CLI_SCOPES: tuple[str, ...] = (
    'codewhisperer:completions',
    'codewhisperer:analysis',
    'codewhisperer:conversations',
)


def _stored_profile(
    con: sqlite3.Connection,
) -> dict[str, str] | None:
    """The Q Developer profile the Kiro CLI currently has stored, if any.

    Shared read used by both `KiroCliSession.read_profile` and (via `session.py`) the
    profile-resolution orchestration. Tolerates a missing ``state`` table and a
    corrupt / arn-less value -- any of those reads as "nothing stored".

    :param con: Open connection to the CLI auth store (holds the ``state`` table).
    :return: The parsed profile dict (with at least ``arn``), or ``None``.
    """
    try:
        row = con.execute('SELECT value FROM state WHERE key=?', (PROFILE_KEY,)).fetchone()
    except sqlite3.OperationalError:
        return None
    if not row or not row[0]:
        return None
    try:
        prof = json.loads(row[0])
    except (ValueError, TypeError):
        return None
    return prof if isinstance(prof, dict) and prof.get('arn') else None


class StoreSession(ABC):
    """A writable handle over one open auth store.

    The renewal engine reads the three record types it cares about (the session
    ``token``, the client ``registration``, the Q Developer ``profile``) and writes
    them back, all in the tool's snake_case model. A backend maps that model to and
    from its own on-disk format; the engine never sees the difference.

    Reads return ``{}`` / ``None`` for an absent record rather than raising, because a
    logged-out store (no token/registration) is a normal, self-healing state.
    """

    #: The scopes to register when minting from scratch (no stored token/registration
    #: to copy them from): that app's own fixed set (`CLI_SCOPES`).
    default_scopes: tuple[str, ...] = CLI_SCOPES

    @abstractmethod
    def read_token(
        self,
    ) -> dict[str, Any]:
        """:return: The session token record, or ``{}`` if the store has none."""

    @abstractmethod
    def read_registration(
        self,
    ) -> dict[str, Any]:
        """:return: The client registration record, or ``{}`` if the store has none."""

    @abstractmethod
    def read_profile(
        self,
    ) -> dict[str, str] | None:
        """:return: The stored Q Developer profile, or ``None`` if there is none."""

    @abstractmethod
    def write_token(
        self,
        token: dict[str, Any],
    ) -> None:
        """Persist the session token record (and commit).

        :param token: The token record in the tool's snake_case model.
        :raises DbWriteError: The underlying store could not be written.
        """

    @abstractmethod
    def write_registration(
        self,
        registration: dict[str, Any],
    ) -> None:
        """Persist the client registration record (and commit).

        :param registration: The registration record in the snake_case model.
        :raises DbWriteError: The underlying store could not be written.
        """

    @abstractmethod
    def write_profile(
        self,
        profile: dict[str, str],
    ) -> None:
        """Persist the Q Developer profile record (and commit).

        :param profile: ``{'arn': ..., 'profile_name': ...}`` in the snake_case model.
        """

    def write_login(
        self,
        registration: dict[str, Any],
        token: dict[str, Any],
    ) -> None:
        """Persist a freshly minted client registration together with its token.

        A new registration only makes sense paired with the token minted through it.
        The default writes the registration and then the token (so a failure leaves the
        previous token untouched); a backend that can do it atomically overrides this.

        :param registration: The new client registration in the canonical model.
        :param token: The token record minted with that client.
        :raises DbWriteError: The underlying store could not be written.
        """
        self.write_registration(registration)
        self.write_token(token)


class AuthStore(ABC):
    """One place a Kiro session is stored, identified by `key` (the store name)."""

    #: The store name and log label for this backend (e.g. ``'cli'``).
    key: str

    @property
    @abstractmethod
    def location(
        self,
    ) -> str:
        """:return: A human-readable path/identifier for logs and ``status``."""

    @abstractmethod
    def exists(
        self,
    ) -> bool:
        """:return: Whether the underlying store is present on this machine."""

    @abstractmethod
    def open(
        self,
        *,
        read_only: bool = False,
    ) -> contextlib.AbstractContextManager[StoreSession]:
        """Open the store for reading and writing.

        :param read_only: The caller only reads (``status``, start-URL discovery). A
            backend that can enforce that (SQLite) opens its handle read-only, so
            "never writes the auth store" is guaranteed rather than just intended.
        :return: A context manager yielding a `StoreSession`; it owns and releases
            whatever handle the backend needs (e.g. the SQLite connection).
        :raises StoreError: The store is missing or unreadable.
        """


class KiroCliSession(StoreSession):
    """A `StoreSession` over the Kiro CLI's SQLite auth store.

    ``token`` and ``registration`` are JSON values in the ``auth_kv`` table; the
    ``profile`` is a JSON value in the ``state`` table. The CLI's on-disk shape *is*
    the tool's canonical model, so no field mapping is needed here.
    """

    def __init__(
        self,
        con: sqlite3.Connection,
        rows: dict[str, str],
    ) -> None:
        """
        :param con: The live, writable connection (owned by `KiroCliStore.open`).
        :param rows: A snapshot of ``auth_kv`` taken at open (for the legacy
            ``open_store`` ``(con, rows)`` shape; reads below query live).
        """
        self.con = con
        self.rows = rows

    def _read_kv(
        self,
        key: str,
    ) -> dict[str, Any]:
        try:
            row = self.con.execute('SELECT value FROM auth_kv WHERE key=?', (key,)).fetchone()
        except sqlite3.OperationalError as e:
            raise StoreError(f'cannot read auth_kv (is Kiro locking the db?): {e}', retryable=True) from e
        except sqlite3.DatabaseError as e:
            raise StoreError(f'the auth store is unreadable or corrupt: {e}') from e
        if not row or not row[0]:
            return {}
        # The messages below deliberately never include the value: it is a secret.
        try:
            value = json.loads(row[0])
        except ValueError as e:
            raise StoreError(f'the {key} row of the auth store is not valid JSON') from e
        if not isinstance(value, dict):
            raise StoreError(f'the {key} row of the auth store is not a JSON object')
        return value

    def read_token(
        self,
    ) -> dict[str, Any]:
        return self._read_kv(TOKEN_KEY)

    def read_registration(
        self,
    ) -> dict[str, Any]:
        return self._read_kv(REG_KEY)

    def read_profile(
        self,
    ) -> dict[str, str] | None:
        return _stored_profile(self.con)

    def _write_kv(
        self,
        key: str,
        value: dict[str, Any],
    ) -> None:
        try:
            self.con.execute('INSERT OR REPLACE INTO auth_kv(key, value) VALUES(?, ?)', (key, json.dumps(value)))
            self.con.commit()
        except sqlite3.OperationalError as e:
            raise DbWriteError(f'sqlite write failed (auth store locked by running Kiro?): {e}') from e

    def write_token(
        self,
        token: dict[str, Any],
    ) -> None:
        self._write_kv(TOKEN_KEY, token)

    def write_registration(
        self,
        registration: dict[str, Any],
    ) -> None:
        self._write_kv(REG_KEY, registration)

    def write_profile(
        self,
        profile: dict[str, str],
    ) -> None:
        try:
            self.con.execute(
                'INSERT OR REPLACE INTO state(key, value) VALUES(?, ?)',
                (PROFILE_KEY, json.dumps(profile)),
            )
            self.con.commit()
        except sqlite3.OperationalError as e:
            raise DbWriteError(f'could not store the Q Developer profile: {e}') from e

    def write_login(
        self,
        registration: dict[str, Any],
        token: dict[str, Any],
    ) -> None:
        """Write the registration and the token in ONE transaction.

        Both rows land or neither does, so a failure can never leave the new client
        paired with the old token (which would log Kiro out).
        """
        try:
            with self.con:  # commits on success, rolls back on any error
                for key, value in ((REG_KEY, registration), (TOKEN_KEY, token)):
                    self.con.execute(
                        'INSERT OR REPLACE INTO auth_kv(key, value) VALUES(?, ?)',
                        (key, json.dumps(value)),
                    )
        except sqlite3.DatabaseError as e:
            raise DbWriteError(f'sqlite write failed (auth store locked by running Kiro?): {e}') from e


class KiroCliStore(AuthStore):
    """The Kiro CLI's SQLite auth store (``%LOCALAPPDATA%\\Kiro-Cli\\data.sqlite3``)."""

    key = 'cli'

    def __init__(
        self,
        config: Config,
    ) -> None:
        """
        :param config: The process configuration; ``cli_db`` / ``db_timeout_seconds``
            are read lazily at `open` so CLI/env overrides already applied win.
        """
        self._config = config

    @property
    def location(
        self,
    ) -> str:
        return str(self._config.cli_db)

    def exists(
        self,
    ) -> bool:
        return self._config.cli_db.is_file()

    @contextlib.contextmanager
    def open(
        self,
        *,
        read_only: bool = False,
    ) -> Iterator[KiroCliSession]:
        """Open the SQLite store; always closes the connection, even on error.

        SQLite's connection-as-context-manager only commits/rolls back -- it does NOT
        close -- hence this hand-rolled manager. Tolerates missing token/registration
        rows (post-logout); the engine self-heals.

        :param read_only: Open the database with ``mode=ro`` so a read-only caller
            (``status``, start-URL discovery) cannot write by accident.
        :raises StoreError: The DB file is missing (non-retryable) or its ``auth_kv``
            table cannot be read (retryable -- a running Kiro may hold the lock).
        """
        db = self._config.cli_db
        if not db.is_file():
            raise StoreError(f'sqlite store not found: {db}')
        target = f'{db.resolve().as_uri()}?mode=ro' if read_only else str(db)
        con = sqlite3.connect(target, timeout=self._config.db_timeout_seconds, uri=read_only)
        try:
            try:
                rows = dict(con.execute('SELECT key, value FROM auth_kv'))
            except sqlite3.OperationalError as e:
                raise StoreError(f'cannot read auth_kv (is Kiro locking the db?): {e}', retryable=True) from e
            except sqlite3.DatabaseError as e:
                raise StoreError(f'the auth store is unreadable or corrupt: {e}') from e
            yield KiroCliSession(con, rows)
        finally:
            con.close()
