"""The auth-store abstraction and its backends (read/write round-trips, presence)."""

import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest
from conftest import SAMPLE_REG, SAMPLE_TOKEN

from kirov_session_manager import stores
from kirov_session_manager.config import Config
from kirov_session_manager.exceptions import DbWriteError, StoreError


def test_cli_store_location_and_exists(
    kiro_env: SimpleNamespace,
) -> None:
    store = stores.KiroCliStore(Config(cli_db=kiro_env.db))
    assert store.key == 'cli'
    assert store.location == str(kiro_env.db)
    assert store.exists() is True
    assert stores.KiroCliStore(Config(cli_db=kiro_env.tmp / 'nope.sqlite3')).exists() is False


def test_cli_store_missing_is_non_retryable(
    kiro_env: SimpleNamespace,
) -> None:
    store = stores.KiroCliStore(Config(cli_db=kiro_env.tmp / 'gone.sqlite3'))
    with pytest.raises(StoreError) as exc, store.open():
        pass
    assert exc.value.retryable is False


def test_cli_store_unreadable_is_retryable(
    tmp_path: Path,
) -> None:
    empty = tmp_path / 'empty.sqlite3'
    sqlite3.connect(empty).close()  # valid DB, but no auth_kv table
    with pytest.raises(StoreError) as exc, stores.KiroCliStore(Config(cli_db=empty)).open():
        pass
    assert exc.value.retryable is True


def test_cli_store_read_round_trip(
    kiro_env: SimpleNamespace,
) -> None:
    with stores.KiroCliStore(Config(cli_db=kiro_env.db)).open() as sess:
        assert sess.read_token()['access_token'] == SAMPLE_TOKEN['access_token']
        assert sess.read_registration()['client_id'] == SAMPLE_REG['client_id']
        assert sess.read_profile() == {
            'arn': 'arn:aws:codewhisperer:eu-central-1:111:profile/AAA',
            'profile_name': 'SampleProfile',
        }


def test_cli_store_write_round_trip(
    kiro_env: SimpleNamespace,
) -> None:
    with stores.KiroCliStore(Config(cli_db=kiro_env.db)).open() as sess:
        sess.write_token({'access_token': 'access-Z', 'refresh_token': 'r', 'expires_at': 'x'})
        sess.write_registration({'client_id': 'cid-Z', 'client_secret': 's'})
        sess.write_profile({'arn': 'arn:z', 'profile_name': 'Z'})
        assert sess.read_token()['access_token'] == 'access-Z'  # noqa: S105
        assert sess.read_registration()['client_id'] == 'cid-Z'
        assert sess.read_profile() == {'arn': 'arn:z', 'profile_name': 'Z'}


def test_cli_store_absent_rows_read_as_empty(
    tmp_path: Path,
) -> None:
    db = tmp_path / 'bare.sqlite3'
    con = sqlite3.connect(db)
    con.execute('CREATE TABLE auth_kv(key TEXT PRIMARY KEY, value TEXT)')
    con.commit()
    con.close()
    with stores.KiroCliStore(Config(cli_db=db)).open() as sess:
        assert sess.read_token() == {}
        assert sess.read_registration() == {}
        assert sess.read_profile() is None  # no `state` table at all


def test_cli_store_write_failure_raises_dbwriteerror() -> None:
    class _FailingCon:
        def execute(self, *_a: object, **_k: object) -> object:
            raise sqlite3.OperationalError('database is locked')

        def commit(self) -> None:  # pragma: no cover -- never reached; execute raises first
            pass

    sess = stores.KiroCliSession(cast('sqlite3.Connection', _FailingCon()), {})
    with pytest.raises(DbWriteError):
        sess.write_token({'access_token': 'x'})
    with pytest.raises(DbWriteError):
        sess.write_registration({'client_id': 'x'})
    with pytest.raises(DbWriteError):
        sess.write_profile({'arn': 'x', 'profile_name': 'y'})
