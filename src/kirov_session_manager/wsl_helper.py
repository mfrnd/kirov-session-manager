"""Linux-side helper of the ``wsl-cli`` store -- runs INSIDE a WSL distro, not on Windows.

`kirov_session_manager.wsl` ships this file to the distro as source (base64, run with
``python3 -c`` through ``wsl.exe --exec``), so it must stay self-contained: standard
library only, Python 3.8+ (the oldest ``python3`` of a supported Ubuntu WSL image).

Protocol: one JSON request on stdin, one JSON reply on stdout. Tokens travel only over
these pipes -- never on a command line, never through the Windows file system. The
SQLite work happens here, with the distro's own ``sqlite3`` and local file locking,
because SQLite's locking is not reliable across the ``\\\\wsl.localhost`` 9P share.

Requests (``op``):

* ``probe`` -- where the Kiro CLI keeps its data in this distro, and whether it exists.
* ``read`` -- the token / registration rows and the profile value, as stored (JSON
  text, or ``null``); ``read_only`` opens the database with ``mode=ro``.
* ``write`` -- ``auth_kv``: ``[[key, value], ...]`` and/or ``profile``: value, all in
  one transaction, so a registration and its token land together or not at all.

Replies: ``{"ok": true, ...}``, or ``{"ok": false, "kind": ..., "error": ...}`` with
``kind`` one of ``missing`` / ``locked`` / ``corrupt`` / ``usage`` / ``error``. Error
texts never contain a stored value.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import urllib.parse
from typing import Any

#: The Kiro CLI's row keys (the upstream ``odic`` typo included). Must equal the
#: constants in `kirov_session_manager.stores`; a test pins that.
TOKEN_KEY = 'kirocli:odic:token'  # noqa: S105 -- sqlite row key name, not a secret
REG_KEY = 'kirocli:odic:device-registration'
PROFILE_KEY = 'api.codewhisperer.profile'


def data_dir() -> str:
    """:return: The Kiro CLI's data directory in this distro (``$XDG_DATA_HOME`` aware)."""
    base = os.environ.get('XDG_DATA_HOME') or os.path.join(os.path.expanduser('~'), '.local', 'share')
    return os.path.join(base, 'kiro-cli')


def _fail(
    kind: str,
    error: str,
) -> dict[str, Any]:
    return {'ok': False, 'kind': kind, 'error': error}


def handle(  # noqa: PLR0911 -- one reply per outcome of the protocol
    request: dict[str, Any],
) -> dict[str, Any]:
    """Serve one request.

    :param request: The decoded request (see the module docstring).
    :return: The reply.
    """
    op = request.get('op')
    directory = data_dir()
    db = os.path.join(directory, 'data.sqlite3')
    if op == 'probe':
        return {'ok': True, 'data_dir': directory, 'installed': os.path.isdir(directory), 'db': db}
    if op not in ('read', 'write'):
        return _fail('usage', f'unknown op {op!r}')
    if not os.path.isfile(db):
        return _fail('missing', f'sqlite store not found: {db}')
    rows = request.get('auth_kv') or []
    if op == 'write' and any(not isinstance(r, list) or len(r) != 2 or r[0] not in (TOKEN_KEY, REG_KEY) for r in rows):  # noqa: PLR2004
        return _fail('usage', 'auth_kv may only hold [key, value] pairs for the token and registration rows')
    timeout = float(request.get('timeout', 5))
    try:
        if op == 'read' and request.get('read_only'):
            con = sqlite3.connect(f'file:{urllib.parse.quote(db)}?mode=ro', uri=True, timeout=timeout)
        else:
            con = sqlite3.connect(db, timeout=timeout)
    except sqlite3.Error as e:
        return _fail('locked', f'cannot open the auth store: {e}')
    try:
        if op == 'read':
            return _read(con)
        return _write(con, rows, request.get('profile'))
    except sqlite3.OperationalError as e:
        return _fail('locked', f'auth store busy or unreadable (is Kiro locking the db?): {e}')
    except sqlite3.DatabaseError as e:
        return _fail('corrupt', f'the auth store is unreadable or corrupt: {e}')
    finally:
        con.close()


def _read(
    con: sqlite3.Connection,
) -> dict[str, Any]:
    stored = dict(con.execute('SELECT key, value FROM auth_kv WHERE key IN (?, ?)', (TOKEN_KEY, REG_KEY)).fetchall())
    try:
        row = con.execute('SELECT value FROM state WHERE key=?', (PROFILE_KEY,)).fetchone()
    except sqlite3.OperationalError:  # no `state` table: no profile stored
        row = None
    return {
        'ok': True,
        'token': stored.get(TOKEN_KEY),
        'registration': stored.get(REG_KEY),
        'profile': row[0] if row else None,
    }


def _write(
    con: sqlite3.Connection,
    rows: list[list[str]],
    profile: str | None,
) -> dict[str, Any]:
    with con:  # one transaction: commits on success, rolls back on any error
        for key, value in rows:
            con.execute('INSERT OR REPLACE INTO auth_kv(key, value) VALUES(?, ?)', (key, value))
        if profile is not None:
            con.execute('INSERT OR REPLACE INTO state(key, value) VALUES(?, ?)', (PROFILE_KEY, profile))
    return {'ok': True}


def main() -> None:
    """Read one request from stdin, write one reply to stdout."""
    try:
        request = json.loads(sys.stdin.read() or '{}')
        reply = handle(request) if isinstance(request, dict) else _fail('usage', 'the request is not a JSON object')
    except Exception as e:  # report every failure as a reply: the type only, never values
        reply = _fail('error', f'{type(e).__name__} in the WSL helper')
    sys.stdout.write(json.dumps(reply))
    sys.stdout.flush()


if __name__ == '__main__':
    main()
