"""Auth-store access (open_store/load_rows) and refresh-expiry state tracking."""

import datetime
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import SAMPLE_TOKEN, write_store

from kirov_session_manager import session, stores
from kirov_session_manager.exceptions import ConfigurationError, StoreError
from kirov_session_manager.misc import sha12

UTC = datetime.UTC


def test_open_store_yields_rows_and_closes(
    kiro_env: SimpleNamespace,
) -> None:
    with session.open_store() as (con, rows):
        assert stores.TOKEN_KEY in rows
        assert con.execute('SELECT 1').fetchone() == (1,)
    with pytest.raises(sqlite3.ProgrammingError):
        con.execute('SELECT 1')


def test_open_store_closes_on_caller_exception(
    kiro_env: SimpleNamespace,
) -> None:
    with pytest.raises(RuntimeError), session.open_store() as (con, _rows):
        raise RuntimeError('boom')
    with pytest.raises(sqlite3.ProgrammingError):
        con.execute('SELECT 1')


def test_open_store_missing_db_is_non_retryable(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'cli_db', kiro_env.tmp / 'nope.sqlite3')
    with pytest.raises(StoreError) as exc, session.open_store():
        pass
    assert exc.value.retryable is False


def test_open_store_unreadable_db_is_retryable(
    kiro_env: SimpleNamespace,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    empty = tmp_path / 'empty.sqlite3'
    sqlite3.connect(empty).close()  # valid DB, no auth_kv table
    monkeypatch.setattr(session.CONFIG, 'cli_db', empty)
    with pytest.raises(StoreError) as exc, session.open_store():
        pass
    assert exc.value.retryable is True


def test_load_rows_snapshot(
    kiro_env: SimpleNamespace,
) -> None:
    rows = session.load_rows()
    assert set(rows) == {stores.TOKEN_KEY, stores.REG_KEY}


def test_tracked_expiry_unknown_without_state(
    kiro_env: SimpleNamespace,
) -> None:
    assert session._tracked_refresh_expiry('refresh-A') is None


def test_record_then_track_round_trip(
    kiro_env: SimpleNamespace,
) -> None:
    minted = datetime.datetime(2026, 7, 23, 10, 0, tzinfo=UTC)
    session._record_refresh_mint('refresh-A', minted)
    expiry = session._tracked_refresh_expiry('refresh-A')
    assert expiry == minted + datetime.timedelta(hours=session.CONFIG.refresh_ttl_hours)


def test_tracked_expiry_fingerprint_mismatch(
    kiro_env: SimpleNamespace,
) -> None:
    session._record_refresh_mint('refresh-A', datetime.datetime.now(UTC))
    assert session._tracked_refresh_expiry('refresh-FOREIGN') is None


def test_tracks_multiple_tokens_independently(
    kiro_env: SimpleNamespace,
) -> None:
    # Two stores' refresh tokens must not clobber each other's tracked expiry.
    t_cli = datetime.datetime(2026, 7, 23, 10, 0, tzinfo=UTC)
    t_ide = datetime.datetime(2026, 7, 23, 12, 0, tzinfo=UTC)
    session._record_refresh_mint('refresh-CLI', t_cli)
    session._record_refresh_mint('refresh-IDE', t_ide)
    ttl = datetime.timedelta(hours=session.CONFIG.refresh_ttl_hours)
    assert session._tracked_refresh_expiry('refresh-CLI') == t_cli + ttl
    assert session._tracked_refresh_expiry('refresh-IDE') == t_ide + ttl


def test_migrates_legacy_single_record(
    kiro_env: SimpleNamespace,
) -> None:
    # The old flat shape is still readable and keeps tracking after the next write.
    kiro_env.state.write_text(
        json.dumps(
            {
                'refresh_token_sha12': sha12('refresh-A'),
                'minted_at': '2026-07-23T10:00:00+00:00',
                'expires_at': '2026-07-23T18:00:00+00:00',
                'ttl_hours': 8.0,
            }
        ),
        encoding='utf-8',
    )
    assert session._tracked_refresh_expiry('refresh-A') == datetime.datetime(2026, 7, 23, 18, 0, tzinfo=UTC)
    # A new mint migrates the file to the keyed form without losing the legacy entry.
    session._record_refresh_mint('refresh-B', datetime.datetime(2026, 7, 23, 11, 0, tzinfo=UTC))
    state = json.loads(kiro_env.state.read_text(encoding='utf-8'))
    assert set(state['tokens']) == {sha12('refresh-A'), sha12('refresh-B')}


def test_prunes_expired_entries(
    kiro_env: SimpleNamespace,
) -> None:
    now = datetime.datetime.now(UTC)
    # An entry minted a full TTL ago is expired and should be dropped on the next write.
    session._record_refresh_mint('refresh-OLD', now - datetime.timedelta(hours=session.CONFIG.refresh_ttl_hours + 1))
    session._record_refresh_mint('refresh-NEW', now)
    state = json.loads(kiro_env.state.read_text(encoding='utf-8'))
    assert set(state['tokens']) == {sha12('refresh-NEW')}


def test_tracked_expiry_tolerates_corrupt_state(
    kiro_env: SimpleNamespace,
) -> None:
    kiro_env.state.write_text('not json', encoding='utf-8')
    assert session._tracked_refresh_expiry('refresh-A') is None


def test_tracked_expiry_empty_token(
    kiro_env: SimpleNamespace,
) -> None:
    assert session._tracked_refresh_expiry('') is None


def test_record_mint_write_failure_is_nonfatal(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'state_file', kiro_env.tmp / 'no' / 'such')

    def boom(*_a: object, **_k: object) -> None:
        raise OSError('denied')

    monkeypatch.setattr(type(session.CONFIG.state_file), 'write_text', boom, raising=False)
    session._record_refresh_mint('refresh-A', datetime.datetime.now(UTC))  # must not raise


def test_derive_start_url_from_store(
    kiro_env: SimpleNamespace,
) -> None:
    assert session._derive_start_url() == SAMPLE_TOKEN['start_url']


def test_derive_start_url_without_store(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'cli_db', kiro_env.tmp / 'gone.sqlite3')
    monkeypatch.setattr(session.CONFIG, 'start_url', 'https://example.awsapps.com/start/')
    assert session._derive_start_url() == 'https://example.awsapps.com/start/'


def test_derive_start_url_without_token_row(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    write_store(kiro_env.db, None, None)
    monkeypatch.setattr(session.CONFIG, 'start_url', 'https://example.awsapps.com/start/')
    assert session._derive_start_url() == 'https://example.awsapps.com/start/'


def test_derive_start_url_requires_public_configuration(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    write_store(kiro_env.db, None, None)
    monkeypatch.setattr(session.CONFIG, 'start_url', '')
    with pytest.raises(ConfigurationError, match='KIRO_START_URL'):
        session._derive_start_url()


def test_profile_established(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert session._profile_established() is True
    empty = kiro_env.tmp / 'empty-profile'
    empty.mkdir()
    monkeypatch.setattr(session.CONFIG, 'ded_profile', empty)
    assert session._profile_established() is False  # empty leftover dir
    monkeypatch.setattr(session.CONFIG, 'ded_profile', kiro_env.tmp / 'missing')
    assert session._profile_established() is False
