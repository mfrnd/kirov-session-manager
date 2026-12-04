"""Auth-store backends: one `AuthStore` per place a Kiro session can live.

The tool's canonical in-memory model is the Kiro CLI's own JSON shape -- snake_case
``token`` / ``registration`` / ``profile`` dicts (see the key constants and
ARCHITECTURE.md §2). Each backend translates between that model and its on-disk
format, so a single renewal engine in `session.py` can target several stores in one
run (the CLI's SQLite ``auth_kv``, the Kiro IDE's AWS SSO token cache, and -- from
Windows -- the CLI's store inside a running WSL distro) without knowing how any of them
is laid out.

A backend is an `AuthStore`: it says where it lives (`location`), whether it is there
(`exists`), and yields a writable `StoreSession` from `open()`. The session is the
transactional handle the engine reads and writes through; the engine verifies a write
by reading it back through the same handle, so the verification is identical for every
backend.
"""

# cspell:ignore regfile
from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import sqlite3
from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kirov_session_manager import wsl
from kirov_session_manager.exceptions import ConfigurationError, DbWriteError, StoreError
from kirov_session_manager.misc import atomic_write_json, parse_expiry, read_json_dict, validate_wsl_distro

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from kirov_session_manager.config import Config

#: The two `auth_kv` rows and the one `state` row the Kiro CLI keeps (note the
#: upstream ``odic`` typo). These are the canonical key names of the whole tool: the
#: CLI store uses them literally, and `session.py` imports them from here.
TOKEN_KEY = 'kirocli:odic:token'  # noqa: S105 -- sqlite row key name, not a secret
REG_KEY = 'kirocli:odic:device-registration'
PROFILE_KEY = 'api.codewhisperer.profile'

#: The OAuth scopes each Kiro app registers its client with. They are a property of the
#: APP, not of the org or the user: the app's backend expects exactly these. They are
#: only needed when this tool registers a client itself (a from-scratch PKCE login after
#: a logout, or a first IDE login); a renewal reuses the app's own client, and scopes the
#: store already records always win. So they are fixed here rather than configurable.
#: The IDE registers a superset (``transformations`` / ``taskassist`` back its extra
#: features, which would otherwise be left without entitlement).
CLI_SCOPES: tuple[str, ...] = (
    'codewhisperer:completions',
    'codewhisperer:analysis',
    'codewhisperer:conversations',
)
IDE_SCOPES: tuple[str, ...] = (*CLI_SCOPES, 'codewhisperer:transformations', 'codewhisperer:taskassist')


def _parse_profile_value(
    raw: object,
) -> dict[str, str] | None:
    """Parse a stored profile value (JSON text); corrupt / arn-less reads as ``None``.

    :param raw: The ``state`` row's value as stored, or ``None``.
    :return: The parsed profile dict (with at least ``arn``), or ``None``.
    """
    if not raw or not isinstance(raw, str):
        return None
    try:
        prof = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return prof if isinstance(prof, dict) and prof.get('arn') else None


def _parse_kv_value(
    key: str,
    raw: object,
) -> dict[str, Any]:
    """Parse a stored ``auth_kv`` value (JSON text) into a record.

    :param key: The row key, for the error message.
    :param raw: The value as stored, or ``None`` / ``''`` for an absent row.
    :return: The record, or ``{}`` if the row is absent.
    :raises StoreError: The value is not a JSON object.
    """
    if not raw:
        return {}
    # The messages below deliberately never include the value: it is a secret.
    try:
        value = json.loads(raw) if isinstance(raw, str) else None
    except ValueError as e:
        raise StoreError(f'the {key} row of the auth store is not valid JSON') from e
    if not isinstance(value, dict):
        raise StoreError(f'the {key} row of the auth store is not a JSON object')
    return value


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
    return _parse_profile_value(row[0] if row else None)


class StoreSession(ABC):
    """A writable handle over one open auth store.

    The renewal engine reads the three record types it cares about (the session
    ``token``, the client ``registration``, the Q Developer ``profile``) and writes
    them back, all in the tool's snake_case model. A backend maps that model to and
    from its own on-disk format; the engine never sees the difference.

    Reads return ``{}`` / ``None`` for an absent record rather than raising, because a
    logged-out store (no token/registration) is a normal, self-healing state: every
    backend can mint a session from scratch via `write_registration` + `write_token`.
    """

    #: The scopes to register when minting from scratch (no stored token/registration
    #: to copy them from): that app's own fixed set (`CLI_SCOPES` / `IDE_SCOPES`).
    default_scopes: tuple[str, ...] = CLI_SCOPES
    #: Human name of the app that owns this store, for per-app log lines (e.g. the
    #: "restart it for the profile change to take effect" warning).
    app_label: str = 'Kiro'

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

    def read_start_url(
        self,
    ) -> str:
        """:return: The IdC start URL the store itself records outside the token, or ``''``."""
        return ''


class AuthStore(ABC):
    """One place a Kiro session is stored, identified by `key` (the store name)."""

    #: The store name and log label for this backend (e.g. ``'cli'`` / ``'ide'``).
    key: str
    #: Human name of the app that owns this store, for presence logging (e.g. "Kiro CLI").
    app_label: str

    @property
    @abstractmethod
    def location(
        self,
    ) -> str:
        """:return: A human-readable path/identifier for logs and ``status``."""

    @property
    @abstractmethod
    def install_dir(
        self,
    ) -> Path:
        """:return: The app's user directory whose existence means it is installed."""

    def installed(
        self,
    ) -> bool:
        """:return: Whether the owning app looks installed (its `install_dir` exists)."""
        return self.install_dir.is_dir()

    def skip_reason(
        self,
    ) -> str | None:
        """Why this store cannot be acted on right now, for the "skipping" log line.

        :return: ``None`` if the store is usable, else a short reason (by default
            "not installed (<install_dir> not found)").
        """
        return None if self.installed() else f'not installed ({self.install_dir} not found)'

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

    app_label = 'Kiro CLI'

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
        return _parse_kv_value(key, row[0] if row else None)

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
    """The Kiro CLI's SQLite auth store (``%LOCALAPPDATA%\\Kiro-Cli\\data.sqlite3`` on
    Windows, ``~/.local/share/kiro-cli/data.sqlite3`` on Linux)."""

    key = 'cli'
    app_label = 'Kiro CLI'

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

    @property
    def install_dir(
        self,
    ) -> Path:
        # The store's own directory (e.g. %LOCALAPPDATA%\Kiro-Cli) is CLI-specific, so
        # its existence is a sound "CLI installed" signal; following --cli-db keeps the two
        # consistent when the store is relocated.
        return self._config.cli_db.parent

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


def _to_ide_timestamp(
    iso: str,
) -> str:
    """Render an expiry in the Kiro IDE / AWS-SDK SSO-cache form (RFC3339, ms + ``Z``).

    The IDE's own writer uses ``2026-12-03T17:43:52.725Z``; our canonical model carries
    a plain ``isoformat(timespec='seconds')`` string. Both are RFC3339 and the SDK
    parses either, but matching the IDE's shape keeps the file indistinguishable from
    one the IDE wrote itself.

    :param iso: An ISO8601 expiry in the canonical model.
    :return: The same instant as ``...mmmZ`` in UTC.
    """
    dt = parse_expiry(iso).astimezone(datetime.UTC)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{dt.microsecond // 1000:03d}Z'


def _read_json_dict(
    path: Path,
) -> dict[str, Any]:
    """Read a JSON object from `path`, or ``{}`` if it is absent/unreadable/not an object.

    Kept as the module-local name the IDE backend uses; the implementation is shared
    with `session.py` via `misc.read_json_dict`.

    :param path: The file to read.
    :return: The parsed object, or ``{}``.
    """
    return read_json_dict(path)


#: The provider this tool targets. The IDE also supports BuilderId / Internal / social
#: / external_idp, but this tool only renews enterprise IAM Identity Center sessions.
IDE_PROVIDER = 'Enterprise'
#: The IDE's "connection descriptor" sibling of the token file: it records the start
#: URL and provider the token file itself does not carry, so the IDE can recover them.
IDE_CONNECTION_FILENAME = 'kiro-connection.json'


def _ide_client_id_hash(
    start_url: str,
) -> str:
    """The IDE's registration-file key for a start URL.

    Replicates the IDE's own scheme, ``sha1(JSON.stringify({startUrl})).hex()`` (verified
    against a live install), so a registration this tool writes lands at the exact file
    the IDE will look for. SHA-1 here is a cache key, not a security primitive.

    :param start_url: The IAM Identity Center start URL.
    :return: The 40-char hex digest the IDE uses as the registration filename / clientIdHash.
    """
    payload = json.dumps({'startUrl': start_url}, separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha1(payload.encode('utf-8')).hexdigest()  # noqa: S324 -- matches the IDE's cache-key scheme


class KiroIdeSession(StoreSession):
    """A `StoreSession` over the Kiro IDE's AWS SSO token cache (plaintext JSON).

    The IDE keeps its session in ``~/.aws/sso/cache/kiro-auth-token.json`` (camelCase
    ``accessToken`` / ``refreshToken`` / ``expiresAt`` / ``clientIdHash`` / ``region``),
    the matching client registration in the ``<clientIdHash>.json`` sibling, and the
    selected Q Developer profile in the kiroAgent extension's ``profile.json`` as
    ``{arn, name}``. This maps all three to and from the tool's canonical model, and
    preserves the IDE-only token fields (``clientIdHash`` / ``authMethod`` /
    ``provider``) across a write so the file stays one the IDE accepts.

    It can also mint a login from scratch: `write_registration` names the registration
    the IDE's way (`_ide_client_id_hash`) and writes the `kiro-connection.json`
    descriptor, so a logged-out (or never-signed-in) IDE is recoverable given a start
    URL - exactly the PKCE recovery the CLI backend already does.
    """

    app_label = 'Kiro IDE'
    default_scopes = IDE_SCOPES

    def __init__(
        self,
        token_file: Path,
        profile_file: Path,
        start_url: str = '',
    ) -> None:
        """
        :param token_file: Path to ``kiro-auth-token.json``.
        :param profile_file: Path to the kiroAgent ``profile.json``.
        :param start_url: The IdC start URL, needed to name a NEW registration (the IDE
            keys it by ``sha1(JSON.stringify({startUrl}))``) and to write the connection
            descriptor; only consulted when minting from scratch.
        """
        self._token_file = token_file
        self._profile_file = profile_file
        self._start_url = start_url
        #: The last raw token JSON read, so a write can preserve the IDE-only fields.
        self._raw_token: dict[str, Any] = {}

    def read_token(
        self,
    ) -> dict[str, Any]:
        raw = _read_json_dict(self._token_file)
        self._raw_token = raw
        if not raw.get('accessToken') and not raw.get('refreshToken'):
            return {}
        return {
            'access_token': raw.get('accessToken', ''),
            'refresh_token': raw.get('refreshToken', ''),
            'expires_at': raw.get('expiresAt', ''),
            'region': raw.get('region', ''),
        }

    def _registration_file(
        self,
    ) -> Path | None:
        raw = self._raw_token or _read_json_dict(self._token_file)
        client_hash = raw.get('clientIdHash')
        return self._token_file.with_name(f'{client_hash}.json') if client_hash else None

    def read_registration(
        self,
    ) -> dict[str, Any]:
        regfile = self._registration_file()
        if regfile is None:
            return {}
        raw = _read_json_dict(regfile)
        if not raw.get('clientId'):
            return {}
        return {
            'client_id': raw.get('clientId', ''),
            'client_secret': raw.get('clientSecret', ''),
            'client_secret_expires_at': raw.get('expiresAt', ''),
            'region': self._raw_token.get('region', ''),
            'oauth_flow': 'Pkce',
        }

    def read_profile(
        self,
    ) -> dict[str, str] | None:
        raw = _read_json_dict(self._profile_file)
        if not raw.get('arn'):
            return None
        return {'arn': raw['arn'], 'profile_name': raw.get('name', '')}

    def read_start_url(
        self,
    ) -> str:
        """The start URL from the ``kiro-connection.json`` descriptor the IDE keeps.

        The token file carries none, but the descriptor next to it records it, so an
        existing IDE login needs no ``--start-url`` / ``KIRO_START_URL``.
        """
        url = _read_json_dict(self._token_file.with_name(IDE_CONNECTION_FILENAME)).get('startUrl')
        return url if isinstance(url, str) else ''

    def write_token(
        self,
        token: dict[str, Any],
    ) -> None:
        raw = dict(self._raw_token)  # keep clientIdHash / authMethod / provider
        raw['accessToken'] = token.get('access_token', '')
        raw['refreshToken'] = token.get('refresh_token', '')
        if token.get('expires_at'):
            raw['expiresAt'] = _to_ide_timestamp(token['expires_at'])
        if token.get('region'):
            raw['region'] = token['region']
        raw.setdefault('authMethod', 'IdC')
        raw.setdefault('provider', IDE_PROVIDER)
        try:
            atomic_write_json(self._token_file, raw)
        except OSError as e:
            raise DbWriteError(f'could not write the Kiro IDE token cache: {e}') from e
        self._raw_token = raw

    def write_registration(
        self,
        registration: dict[str, Any],
    ) -> None:
        """Persist a client registration, creating the IDE login when there is none.

        Names the registration file the IDE's way - ``sha1(JSON.stringify({startUrl}))``
        - points the (soon-to-be-written) token's ``clientIdHash`` at it, and writes the
        ``kiro-connection.json`` descriptor the IDE reads to recover the start URL and
        provider (the token file carries neither). `write_token` then emits a token whose
        ``clientIdHash`` matches, so the IDE accepts the whole set as one of its own.

        :param registration: The client registration in the canonical model.
        :raises ConfigurationError: No start URL is available to key the registration.
        :raises DbWriteError: A registration/descriptor file could not be written.
        """
        if not self._start_url:
            raise ConfigurationError(
                'cannot create a Kiro IDE login without a start URL -- '
                'provide it with --start-url URL / KIRO_START_URL.'
            )
        client_hash = _ide_client_id_hash(self._start_url)
        region = registration.get('region', '') or self._raw_token.get('region', '')
        reg_payload = {
            'clientId': registration.get('client_id', ''),
            'clientSecret': registration.get('client_secret', ''),
            'expiresAt': registration.get('client_secret_expires_at', ''),
        }
        connection = {'authMethod': 'IdC', 'provider': IDE_PROVIDER, 'startUrl': self._start_url, 'region': region}
        try:
            atomic_write_json(self._token_file.with_name(f'{client_hash}.json'), reg_payload)
            atomic_write_json(self._token_file.with_name(IDE_CONNECTION_FILENAME), connection)
        except OSError as e:
            raise DbWriteError(f'could not write the Kiro IDE client registration: {e}') from e
        # Point the token (written next) at this registration, and carry provider/region
        # so write_token emits a consistent file.
        self._raw_token['clientIdHash'] = client_hash
        self._raw_token.setdefault('authMethod', 'IdC')
        self._raw_token['provider'] = IDE_PROVIDER
        if region:
            self._raw_token['region'] = region

    def write_profile(
        self,
        profile: dict[str, str],
    ) -> None:
        raw = _read_json_dict(self._profile_file)
        raw['arn'] = profile['arn']
        raw['name'] = profile.get('profile_name', '')
        try:
            atomic_write_json(self._profile_file, raw)
        except OSError as e:
            raise DbWriteError(f'could not write the Kiro IDE profile: {e}') from e


class KiroIdeStore(AuthStore):
    """The Kiro IDE's session in the AWS SSO token cache (``~/.aws/sso/cache/``)."""

    key = 'ide'
    app_label = 'Kiro IDE'

    def __init__(
        self,
        config: Config,
    ) -> None:
        """
        :param config: The process configuration; ``ide_token_file`` /
            ``ide_profile_file`` / ``ide_app_dir`` are read lazily at `open`.
        """
        self._config = config

    @property
    def location(
        self,
    ) -> str:
        return str(self._config.ide_token_file)

    @property
    def install_dir(
        self,
    ) -> Path:
        # The token lives under ~/.aws (shared with the AWS CLI), so only the IDE's own
        # userData dir (%APPDATA%\Kiro / ~/.config/Kiro) distinguishes "IDE installed".
        return self._config.ide_app_dir

    @contextlib.contextmanager
    def open(
        self,
        *,
        read_only: bool = False,
    ) -> Iterator[KiroIdeSession]:
        """Open the IDE token cache.

        No OS handle is held (the backend reads/writes plain JSON files on demand), and
        the SSO cache directory need not exist yet: a from-scratch login creates it on
        write. Callers decide whether to act at all via `installed()`.
        """
        yield KiroIdeSession(
            self._config.ide_token_file,
            self._config.ide_profile_file,
            start_url=self._config.start_url,
        )


#: Where the Kiro CLI keeps its store inside a distro, for `location` before a probe
#: has reported the real path (the helper honors ``$XDG_DATA_HOME``).
WSL_DEFAULT_DB = '~/.local/share/kiro-cli/data.sqlite3'


class KiroWslCliSession(StoreSession):
    """A `StoreSession` over the Kiro CLI's SQLite store inside a WSL distro.

    Same rows and same canonical model as `KiroCliSession` -- it is the same app -- but
    every read and write is a request to `wsl_helper` running in the distro (see
    `wsl.run_helper`). One ``read`` request snapshots all three records; every write
    invalidates that snapshot, so the engine's read-back verification really reads
    the store again.
    """

    app_label = 'Kiro CLI (WSL)'
    default_scopes = CLI_SCOPES

    def __init__(
        self,
        call: Callable[[dict[str, Any]], dict[str, Any]],
        *,
        read_only: bool,
        db_timeout: float,
    ) -> None:
        """
        :param call: Sends one request to the helper and returns its reply (raises
            `StoreError` when the bridge itself fails, e.g. the distro stopped).
        :param read_only: Open the database read-only and refuse every write.
        :param db_timeout: The SQLite busy-wait inside the distro, in seconds.
        """
        self._call = call
        self._read_only = read_only
        self._db_timeout = db_timeout
        self._snapshot: dict[str, Any] | None = None

    def _read(
        self,
    ) -> dict[str, Any]:
        if self._snapshot is None:
            reply = self._call({'op': 'read', 'read_only': self._read_only, 'timeout': self._db_timeout})
            if reply.get('ok') is not True:
                # Only a lock is worth a quick retry; missing / corrupt / usage are not.
                raise StoreError(str(reply.get('error') or 'unknown error'), retryable=reply.get('kind') == 'locked')
            self._snapshot = reply
        return self._snapshot

    def _write(
        self,
        request: dict[str, Any],
    ) -> None:
        if self._read_only:
            raise DbWriteError('the WSL auth store was opened read-only', retryable=False)
        self._snapshot = None  # the next read re-reads the store (read-back verification)
        reply = self._call({'op': 'write', 'timeout': self._db_timeout, **request})
        if reply.get('ok') is not True:
            raise DbWriteError(
                f'WSL sqlite write failed: {reply.get("error") or "unknown error"}',
                retryable=reply.get('kind') == 'locked',
            )

    def read_token(
        self,
    ) -> dict[str, Any]:
        return _parse_kv_value(TOKEN_KEY, self._read().get('token'))

    def read_registration(
        self,
    ) -> dict[str, Any]:
        return _parse_kv_value(REG_KEY, self._read().get('registration'))

    def read_profile(
        self,
    ) -> dict[str, str] | None:
        return _parse_profile_value(self._read().get('profile'))

    def write_token(
        self,
        token: dict[str, Any],
    ) -> None:
        self._write({'auth_kv': [[TOKEN_KEY, json.dumps(token)]]})

    def write_registration(
        self,
        registration: dict[str, Any],
    ) -> None:
        self._write({'auth_kv': [[REG_KEY, json.dumps(registration)]]})

    def write_profile(
        self,
        profile: dict[str, str],
    ) -> None:
        self._write({'profile': json.dumps(profile)})

    def write_login(
        self,
        registration: dict[str, Any],
        token: dict[str, Any],
    ) -> None:
        """Write the registration and the token in ONE request, hence one transaction."""
        self._write({'auth_kv': [[REG_KEY, json.dumps(registration)], [TOKEN_KEY, json.dumps(token)]]})


class KiroWslCliStore(AuthStore):
    """The Kiro CLI's store inside a running WSL distro, renewed from Windows.

    It has its own client registration and refresh token -- it is a separate login of
    the CLI, not a copy of the Windows one -- so it renews independently of the ``cli``
    store. Only registered on Windows (`session._STORE_FACTORIES`): WSL is a Windows
    feature, and inside WSL ksm reaches this very store directly as ``cli``.

    **Never starts WSL**: a distro that is not running is skipped (`skip_reason`), and
    `wsl.run_helper` re-checks that right before every call.
    """

    key = 'wsl-cli'
    app_label = 'Kiro CLI (WSL)'

    def __init__(
        self,
        config: Config,
    ) -> None:
        """
        :param config: The process configuration; ``wsl_distro`` / ``wsl_timeout_seconds``
            / ``db_timeout_seconds`` are read lazily, so CLI/env overrides already applied win.
        """
        self._config = config
        #: The helper's ``probe`` reply, once `skip_reason` found the store usable.
        self._probe: dict[str, Any] | None = None

    @property
    def distro(
        self,
    ) -> str:
        """:return: The configured distro, else the user's default one (``''`` if none)."""
        return self._config.wsl_distro or wsl.default_distro()

    @property
    def location(
        self,
    ) -> str:
        db = (self._probe or {}).get('db') or WSL_DEFAULT_DB
        return f'{self.distro}:{db}'

    @property
    def install_dir(
        self,
    ) -> Path:
        # Informational only (log lines): presence is decided inside the distro by the
        # probe, never through the \\wsl.localhost share, which would boot a stopped VM.
        data_dir = str((self._probe or {}).get('data_dir') or '')
        return Path(f'\\\\wsl.localhost\\{self.distro}\\', *[p for p in data_dir.split('/') if p])

    def installed(
        self,
    ) -> bool:
        return self.skip_reason() is None

    def skip_reason(  # noqa: PLR0911 -- one early return per precondition, in check order
        self,
    ) -> str | None:
        """Check, without ever starting WSL, that this store can be acted on.

        In order: ``wsl.exe`` present, a distro to target (valid name), that distro
        already running, the helper answering there (``python3`` present), and the Kiro
        CLI's data directory existing in it.

        :return: ``None`` if usable (the probe is kept for `location` / `open`), else why not.
        """
        self._probe = None
        exe = wsl.wsl_exe()
        if exe is None:
            return 'WSL is not installed (wsl.exe not found)'
        distro = self.distro
        if not distro:
            return 'no default WSL distro (set --wsl-distro / KIRO_WSL_DISTRO)'
        try:
            validate_wsl_distro(distro)
        except ConfigurationError as e:
            return str(e)
        timeout = self._config.wsl_timeout_seconds
        if distro not in wsl.running_distros(exe, timeout):
            return f'WSL distro {distro!r} is not running (ksm never starts WSL)'
        try:
            probe = wsl.run_helper(exe, distro, {'op': 'probe'}, timeout)
        except StoreError as e:
            return str(e)
        if probe.get('ok') is not True:
            return f'the WSL helper failed in {distro!r}: {probe.get("error") or "unknown error"}'
        if not probe.get('installed'):
            return f'Kiro CLI not installed in {distro!r} ({probe.get("data_dir")} not found)'
        self._probe = probe
        return None

    @contextlib.contextmanager
    def open(
        self,
        *,
        read_only: bool = False,
    ) -> Iterator[KiroWslCliSession]:
        """Open the store in the distro (no handle is held between requests).

        :raises StoreError: The store cannot be acted on (see `skip_reason`).
        """
        if self._probe is None:
            reason = self.skip_reason()
            if reason is not None:
                raise StoreError(reason)
        exe = wsl.wsl_exe() or 'wsl.exe'
        distro = self.distro
        timeout = self._config.wsl_timeout_seconds

        def call(request: dict[str, Any]) -> dict[str, Any]:
            return wsl.run_helper(exe, distro, request, timeout)

        yield KiroWslCliSession(call, read_only=read_only, db_timeout=self._config.db_timeout_seconds)
