"""Q Developer profile resolution + storage (replicating kiro-cli's login behavior)."""

import argparse
import io
import json
import logging
import sqlite3
import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest

from kirov_session_manager import session, stores

P1 = {'arn': 'arn:aws:codewhisperer:eu-central-1:111:profile/AAA', 'profileName': 'Prof-A'}
P2 = {'arn': 'arn:aws:codewhisperer:eu-central-1:222:profile/BBB', 'profileName': 'Prof-B'}


def _bare_store() -> sqlite3.Connection:
    """In-memory store with an empty `state` table (no profile) and auth_kv."""
    con = sqlite3.connect(':memory:')
    con.execute('CREATE TABLE auth_kv(key TEXT PRIMARY KEY, value TEXT)')
    con.execute('CREATE TABLE state(key TEXT PRIMARY KEY, value)')
    return con


def test_stored_profile_reads_state() -> None:
    con = _bare_store()
    con.execute(
        'INSERT INTO state(key, value) VALUES(?, ?)',
        (stores.PROFILE_KEY, json.dumps({'arn': 'arn:x', 'profile_name': 'X'})),
    )
    assert stores._stored_profile(con) == {'arn': 'arn:x', 'profile_name': 'X'}


def test_stored_profile_none_when_absent_or_bad() -> None:
    con = _bare_store()
    assert stores._stored_profile(con) is None  # empty
    con.execute('INSERT INTO state(key, value) VALUES(?, ?)', (stores.PROFILE_KEY, 'not json'))
    assert stores._stored_profile(con) is None  # corrupt
    con.execute('UPDATE state SET value=? WHERE key=?', (json.dumps({'no': 'arn'}), stores.PROFILE_KEY))
    assert stores._stored_profile(con) is None  # no arn


def test_stored_profile_tolerates_missing_state_table() -> None:
    con = sqlite3.connect(':memory:')  # no `state` table at all
    assert stores._stored_profile(con) is None


def test_select_profile_single() -> None:
    assert session._select_profile([P1]) == P1


def test_select_profile_empty() -> None:
    assert session._select_profile([]) is None


def test_select_profile_pin_by_arn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session.CONFIG, 'profile_arn', P2['arn'])
    assert session._select_profile([P1, P2]) == P2


def test_select_profile_multiple_falls_back_to_first(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'profile_arn', '')
    with caplog.at_level(logging.WARNING):
        assert session._select_profile([P1, P2]) == P1  # first, with a warning
    msg = caplog.text
    # Every candidate's arn is shown (so the user can pin any of them), the default
    # is marked, and the message points at the pin flag/env var.
    assert P1['arn'] in msg
    assert P2['arn'] in msg
    assert 'using (default)' in msg
    assert '--profile-arn' in msg


def test_select_profile_pin_not_found_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session.CONFIG, 'profile_arn', 'arn:missing')
    assert session._select_profile([P1, P2]) == P1


def test_list_available_profiles_paginates(monkeypatch: pytest.MonkeyPatch) -> None:
    pages = iter(
        [
            {'profiles': [P1], 'nextToken': 't1'},
            {'profiles': [P2]},  # no nextToken -> stop
        ],
    )

    class FakeResp:
        def __enter__(self) -> 'FakeResp':
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def read(self, _size: int = -1) -> bytes:
            return json.dumps(next(pages)).encode()

    calls: list[str] = []

    class FakeOpener:
        def open(self, req: object, timeout: float = 0) -> FakeResp:
            calls.append(getattr(req, 'full_url', ''))
            return FakeResp()

    monkeypatch.setattr(session, '_NO_REDIRECT_OPENER', FakeOpener())
    profiles = session._list_available_profiles('tok', 'eu-central-1')
    assert profiles == [P1, P2]
    assert calls and 'q.eu-central-1.amazonaws.com' in calls[0]


def test_ensure_profile_skips_when_present(monkeypatch: pytest.MonkeyPatch) -> None:
    con = _bare_store()
    con.execute(
        'INSERT INTO state(key, value) VALUES(?, ?)',
        (stores.PROFILE_KEY, json.dumps({'arn': 'arn:existing', 'profile_name': 'keep'})),
    )

    def boom(*_a: object) -> list[dict[str, str]]:
        raise AssertionError('must not resolve when a profile is already stored')

    monkeypatch.setattr(session, '_list_available_profiles', boom)
    session._ensure_profile('tok', 'eu-central-1', stores.KiroCliSession(con, {}))
    assert stores._stored_profile(con) == {'arn': 'arn:existing', 'profile_name': 'keep'}


def test_ensure_profile_resolves_and_stores(monkeypatch: pytest.MonkeyPatch) -> None:
    con = _bare_store()
    monkeypatch.setattr(session, '_list_available_profiles', lambda *_a: [P1])
    session._ensure_profile('tok', 'eu-central-1', stores.KiroCliSession(con, {}))
    stored = stores._stored_profile(con)
    assert stored == {'arn': P1['arn'], 'profile_name': P1['profileName']}  # camelName -> snake storage


def test_ensure_profile_empty_list_stores_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    con = _bare_store()
    monkeypatch.setattr(session, '_list_available_profiles', lambda *_a: [])
    session._ensure_profile('tok', 'eu-central-1', stores.KiroCliSession(con, {}))
    assert stores._stored_profile(con) is None


def test_ensure_profile_http_failure_is_nonfatal(monkeypatch: pytest.MonkeyPatch) -> None:
    con = _bare_store()

    def boom(*_a: object) -> list[dict[str, str]]:
        raise urllib.error.URLError('network down')

    monkeypatch.setattr(session, '_list_available_profiles', boom)
    session._ensure_profile('tok', 'eu-central-1', stores.KiroCliSession(con, {}))  # must not raise
    assert stores._stored_profile(con) is None


def test_status_shows_profile(
    kiro_env: SimpleNamespace,
) -> None:
    buf = io.StringIO()
    session.log.handlers = [logging.StreamHandler(buf)]
    session.log.propagate = False
    session.log.setLevel(logging.INFO)
    session.cmd_status(argparse.Namespace(no_probe=True))
    assert 'kiro profile' in buf.getvalue()
