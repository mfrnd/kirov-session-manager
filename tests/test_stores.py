"""The auth-store abstraction and its backends (read/write round-trips, presence)."""

# cspell:ignore dbwriteerror
import hashlib
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from conftest import SAMPLE_REG, SAMPLE_TOKEN

from kirov_session_manager import stores
from kirov_session_manager.config import Config
from kirov_session_manager.exceptions import ConfigurationError, DbWriteError, StoreError


def test_cli_store_location_and_installed(
    kiro_env: SimpleNamespace,
) -> None:
    store = stores.KiroCliStore(Config(cli_db=kiro_env.db))
    assert store.key == 'cli'
    assert store.app_label == 'Kiro CLI'
    assert store.location == str(kiro_env.db)
    assert store.install_dir == kiro_env.db.parent
    assert store.installed() is True  # the db's parent dir exists
    assert stores.KiroCliStore(Config(cli_db=kiro_env.tmp / 'gone' / 'data.sqlite3')).installed() is False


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


# --- Kiro IDE backend (AWS SSO token cache) -----------------------------------------

IDE_TOKEN = {
    'accessToken': 'ide-access-A',
    'refreshToken': 'ide-refresh-A',
    'expiresAt': '2026-12-03T17:43:52.725Z',
    'clientIdHash': 'abc123hash',
    'authMethod': 'IdC',
    'provider': 'Enterprise',
    'region': 'eu-central-1',
}
IDE_REG = {'clientId': 'ide-client-A', 'clientSecret': 'ide-secret-A', 'expiresAt': '2027-03-03T14:56:04.000Z'}
IDE_PROFILE = {'arn': 'arn:aws:codewhisperer:eu-central-1:352:profile/BBB', 'name': 'KiroProfile-IDE'}


def _ide_config(
    tmp_path: Path,
    *,
    token: dict[str, Any] | None = IDE_TOKEN,
    reg: dict[str, Any] | None = IDE_REG,
    profile: dict[str, Any] | None = IDE_PROFILE,
    start_url: str = 'https://example.awsapps.com/start/',
    installed: bool = True,
) -> Config:
    """Lay out an IDE SSO cache under tmp_path and return a Config pointing at it."""
    cache = tmp_path / '.aws' / 'sso' / 'cache'
    cache.mkdir(parents=True)
    token_file = cache / 'kiro-auth-token.json'
    app_dir = tmp_path / 'Kiro'
    profile_file = app_dir / 'User' / 'globalStorage' / 'kiro.kiroagent' / 'profile.json'
    if installed:
        app_dir.mkdir(parents=True)
    if token is not None:
        token_file.write_text(json.dumps(token), encoding='utf-8')
    if reg is not None and token is not None:
        (cache / f'{token["clientIdHash"]}.json').write_text(json.dumps(reg), encoding='utf-8')
    if profile is not None:
        profile_file.parent.mkdir(parents=True, exist_ok=True)
        profile_file.write_text(json.dumps(profile), encoding='utf-8')
    return Config(ide_token_file=token_file, ide_profile_file=profile_file, ide_app_dir=app_dir, start_url=start_url)


def test_ide_store_location_and_installed(
    tmp_path: Path,
) -> None:
    cfg = _ide_config(tmp_path)
    store = stores.KiroIdeStore(cfg)
    assert store.key == 'ide'
    assert store.app_label == 'Kiro IDE'
    assert store.location == str(cfg.ide_token_file)
    assert store.install_dir == cfg.ide_app_dir
    assert store.installed() is True
    assert stores.KiroIdeStore(_ide_config(tmp_path / 'x', installed=False, profile=None)).installed() is False


def test_ide_store_open_allows_absent_cache_dir(
    tmp_path: Path,
) -> None:
    # A logged-out IDE (no SSO cache dir yet) still opens: a from-scratch login
    # creates the dir on write. read_token just reads empty.
    cfg = Config(ide_token_file=tmp_path / 'absent' / 'cache' / 'kiro-auth-token.json')
    with stores.KiroIdeStore(cfg).open() as sess:
        assert sess.read_token() == {}


def test_ide_store_read_maps_to_canonical_model(
    tmp_path: Path,
) -> None:
    cfg = _ide_config(tmp_path)
    with stores.KiroIdeStore(cfg).open() as sess:
        assert sess.read_token() == {
            'access_token': 'ide-access-A',
            'refresh_token': 'ide-refresh-A',
            'expires_at': '2026-12-03T17:43:52.725Z',
            'region': 'eu-central-1',
        }
        assert sess.read_registration() == {
            'client_id': 'ide-client-A',
            'client_secret': 'ide-secret-A',
            'client_secret_expires_at': '2027-03-03T14:56:04.000Z',
            'region': 'eu-central-1',
            'oauth_flow': 'Pkce',
        }
        assert sess.read_profile() == {'arn': IDE_PROFILE['arn'], 'profile_name': 'KiroProfile-IDE'}
        assert sess.default_scopes == stores.IDE_SCOPES


def test_ide_store_empty_when_logged_out(
    tmp_path: Path,
) -> None:
    with stores.KiroIdeStore(_ide_config(tmp_path, token=None, reg=None, profile=None)).open() as sess:
        assert sess.read_token() == {}
        assert sess.read_registration() == {}  # no clientIdHash to resolve
        assert sess.read_profile() is None


def test_ide_store_write_preserves_ide_fields_and_maps(
    tmp_path: Path,
) -> None:
    cfg = _ide_config(tmp_path)
    with stores.KiroIdeStore(cfg).open() as sess:
        sess.read_token()  # prime the raw-token passthrough
        sess.write_token(
            {'access_token': 'new-access', 'refresh_token': 'new-refresh', 'expires_at': '2026-12-03T19:00:00+00:00'}
        )
    raw = json.loads(cfg.ide_token_file.read_text(encoding='utf-8'))
    assert raw['accessToken'] == 'new-access'
    assert raw['refreshToken'] == 'new-refresh'
    assert raw['expiresAt'] == '2026-12-03T19:00:00.000Z'  # IDE ms+Z shape
    # IDE-only fields survive the round-trip so the file stays one the IDE accepts.
    assert raw['clientIdHash'] == 'abc123hash'
    assert raw['authMethod'] == 'IdC'
    assert raw['provider'] == 'Enterprise'


def test_ide_store_write_profile_round_trip(
    tmp_path: Path,
) -> None:
    cfg = _ide_config(tmp_path)
    with stores.KiroIdeStore(cfg).open() as sess:
        sess.write_profile({'arn': 'arn:new', 'profile_name': 'New'})
        assert sess.read_profile() == {'arn': 'arn:new', 'profile_name': 'New'}
    raw = json.loads(cfg.ide_profile_file.read_text(encoding='utf-8'))
    assert raw == {'arn': 'arn:new', 'name': 'New'}


def test_ide_store_registration_creates_login_from_scratch(
    tmp_path: Path,
) -> None:
    start_url = 'https://example.awsapps.com/start/'
    cfg = _ide_config(tmp_path, token=None, reg=None, profile=None, start_url=start_url)
    expected_hash = hashlib.sha1(f'{{"startUrl":"{start_url}"}}'.encode()).hexdigest()  # noqa: S324
    cache = cfg.ide_token_file.parent
    with stores.KiroIdeStore(cfg).open() as sess:
        assert sess.read_token() == {}  # logged out: no token file yet
        sess.write_registration(
            {
                'client_id': 'cid',
                'client_secret': 'client-secret',
                'client_secret_expires_at': '2027-03-03T14:56:04+00:00',
                'region': 'eu-central-1',
            }
        )
        sess.write_token(
            {
                'access_token': 'acc',
                'refresh_token': 'ref',
                'expires_at': '2099-01-01T00:00:00+00:00',
                'region': 'eu-central-1',
            }
        )
    reg = json.loads((cache / f'{expected_hash}.json').read_text(encoding='utf-8'))
    assert reg == {'clientId': 'cid', 'clientSecret': 'client-secret', 'expiresAt': '2027-03-03T14:56:04+00:00'}
    conn = json.loads((cache / 'kiro-connection.json').read_text(encoding='utf-8'))
    assert conn == {'authMethod': 'IdC', 'provider': 'Enterprise', 'startUrl': start_url, 'region': 'eu-central-1'}
    tok = json.loads(cfg.ide_token_file.read_text(encoding='utf-8'))
    assert tok['clientIdHash'] == expected_hash
    assert tok['accessToken'] == 'acc'
    assert tok['provider'] == 'Enterprise'
    assert tok['authMethod'] == 'IdC'


def test_ide_store_registration_requires_start_url(
    tmp_path: Path,
) -> None:
    cfg = _ide_config(tmp_path, token=None, reg=None, profile=None, start_url='')
    with (
        stores.KiroIdeStore(cfg).open() as sess,
        pytest.raises(ConfigurationError, match='start URL'),
    ):
        sess.write_registration({'client_id': 'c'})


def test_to_ide_timestamp_forms() -> None:
    assert stores._to_ide_timestamp('2026-12-03T19:00:00+00:00') == '2026-12-03T19:00:00.000Z'
    assert stores._to_ide_timestamp('2026-12-03T17:43:52.725Z') == '2026-12-03T17:43:52.725Z'
