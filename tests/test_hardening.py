"""Security hardening: owner-only atomic writes, input validation, the guarded profile
wipe and the loopback callback."""

import argparse
import http.client
import http.server
import json
import os
import sqlite3
import sys
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from conftest import SAMPLE_REG, SAMPLE_TOKEN, write_store

from kirov_session_manager import misc, session, stores
from kirov_session_manager.config import Config
from kirov_session_manager.exceptions import (
    ApplicationError,
    ConfigurationError,
    ProfileWipeError,
    TokenError,
)

# --- misc: atomic owner-only writes, validators -------------------------------------


def test_atomic_write_json_round_trips_and_replaces(tmp_path: Path) -> None:
    target = tmp_path / 'sub' / 'f.json'
    misc.atomic_write_json(target, {'a': 1})
    misc.atomic_write_json(target, {'a': 2})
    assert json.loads(target.read_text(encoding='utf-8')) == {'a': 2}
    assert [p.name for p in target.parent.iterdir()] == ['f.json']  # no temp file left behind


@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX permission bits')
def test_atomic_write_json_is_owner_only_even_over_a_loose_file(tmp_path: Path) -> None:
    target = tmp_path / 'f.json'
    target.write_text('{}', encoding='utf-8')
    target.chmod(0o644)
    misc.atomic_write_json(target, {'refresh': 'secret'})
    assert (target.stat().st_mode & 0o777) == 0o600  # noqa: PLR2004


def test_atomic_write_json_removes_its_temp_file_on_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_a: object) -> None:
        raise OSError('file in use')

    monkeypatch.setattr(os, 'replace', boom)
    with pytest.raises(OSError, match='file in use'):
        misc.atomic_write_json(tmp_path / 'f.json', {'refresh': 'secret'})
    assert list(tmp_path.iterdir()) == []  # no copy of the secret left behind


def test_read_json_dict_tolerates_garbage(tmp_path: Path) -> None:
    bad = tmp_path / 'bad.json'
    bad.write_text('not json', encoding='utf-8')
    assert misc.read_json_dict(bad) == {}
    bad.write_text('[1]', encoding='utf-8')
    assert misc.read_json_dict(bad) == {}
    assert misc.read_json_dict(tmp_path / 'absent.json') == {}


@pytest.mark.parametrize('region', ['eu-central-1', 'us-east-1', 'us-gov-west-1', 'ap-southeast-2'])
def test_validate_region_accepts_real_regions(region: str) -> None:
    assert misc.validate_region(region) == region


@pytest.mark.parametrize('region', ['', 'evil.com/#', 'eu-central-1.evil.com', 'EU-CENTRAL-1', 'a b', 'x'])
def test_validate_region_rejects_everything_else(region: str) -> None:
    with pytest.raises(ConfigurationError):
        misc.validate_region(region)


@pytest.mark.parametrize(
    'url',
    ['http://x.awsapps.com/start', 'file:///etc/passwd', 'javascript:alert(1)', 'https://', ''],
)
def test_require_https_rejects(url: str) -> None:
    with pytest.raises(ConfigurationError):
        misc.require_https(url, 'thing')


def test_require_https_accepts() -> None:
    assert misc.require_https('https://x.awsapps.com/start/', 'thing') == 'https://x.awsapps.com/start/'


# --- config / CLI validation --------------------------------------------------------


@pytest.mark.parametrize(
    ('store_scopes', 'expected'),
    [
        (None, list(stores.CLI_SCOPES)),  # nothing recorded -> the app's fixed set
        (['codewhisperer:completions'], ['codewhisperer:completions']),  # the store's own wins
    ],
)
def test_from_scratch_login_uses_the_apps_fixed_scopes(
    kiro_env: SimpleNamespace,
    profile_live: None,
    monkeypatch: pytest.MonkeyPatch,
    store_scopes: list[str] | None,
    expected: list[str],
) -> None:
    token = None if store_scopes is None else dict(SAMPLE_TOKEN, scopes=store_scopes)
    write_store(kiro_env.db, token, None)
    seen: list[list[str]] = []

    def fake_pkce(_region: str, _url: str, scopes: list[str], headless: bool) -> Any:
        seen.append(scopes)
        reg = {'client_id': 'N', 'client_secret': 's', 'client_secret_expires_at': '2030-01-01T00:00:00+00:00'}
        return reg, {'accessToken': 'a', 'refreshToken': 'r', 'expiresIn': 3600}

    monkeypatch.setattr(session, 'pkce_login', fake_pkce)
    args = argparse.Namespace(check_expiry=None, headed=False, schedule=None)
    with stores.KiroCliStore(session.CONFIG).open() as sess:
        session._renew_cycle(args, sess)
        assert sess.read_token()['scopes'] == expected
    assert seen == [expected]


def test_wipe_refuses_a_directory_that_is_not_a_chrome_profile(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    precious = kiro_env.tmp / 'documents'
    precious.mkdir()
    (precious / 'thesis.docx').write_text('x', encoding='utf-8')
    monkeypatch.setattr(session.CONFIG, 'ded_profile', precious)
    with pytest.raises(ProfileWipeError, match='does not look like a Chrome profile'):
        session._wipe_profile('test')
    assert (precious / 'thesis.docx').exists()


def test_wipe_refuses_the_home_directory(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'ded_profile', Path.home())
    with pytest.raises(ProfileWipeError):
        session._wipe_profile('test')


def test_wipe_refuses_a_filesystem_root(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'ded_profile', Path(Path.cwd().anchor))
    with pytest.raises(ProfileWipeError):
        session._wipe_profile('test')


def test_wipe_still_removes_a_real_or_empty_profile(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session._wipe_profile('test')  # kiro_env's profile has Default/
    assert not kiro_env.profile.exists()
    empty = kiro_env.tmp / 'empty'
    empty.mkdir()
    monkeypatch.setattr(session.CONFIG, 'ded_profile', empty)
    session._wipe_profile('test')
    assert not empty.exists()


# --- PKCE loopback callback ---------------------------------------------------------


def _get(url: str) -> int:
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310 -- loopback URL under test
            return int(resp.status)
    except urllib.error.HTTPError as e:
        return e.code


def test_callback_accepts_only_the_real_redirect() -> None:
    with session._loopback_callback('state-1') as (redirect_uri, captured):
        assert redirect_uri.startswith('http://127.0.0.1:')
        base = redirect_uri.rsplit('/oauth/callback', 1)[0]
        # strays and forgeries are refused and cannot consume the one real redirect
        assert _get(f'{base}/favicon.ico') == 404  # noqa: PLR2004
        assert _get(f'{redirect_uri}?code=evil') == 404  # noqa: PLR2004 -- no state
        assert _get(f'{redirect_uri}?code=evil&state=wrong') == 404  # noqa: PLR2004
        assert _get(f'{base}/other?code=evil&state=state-1') == 404  # noqa: PLR2004 -- wrong path
        assert captured == {}
        assert _get(f'{redirect_uri}?code=good&state=state-1') == 200  # noqa: PLR2004
        assert captured['code'] == 'good'


def test_callback_server_is_closed_when_the_block_exits() -> None:
    with session._loopback_callback('s') as (redirect_uri, _captured):
        port = int(redirect_uri.split(':')[2].split('/')[0])
    with pytest.raises(urllib.error.URLError):
        urllib.request.urlopen(f'http://127.0.0.1:{port}/oauth/callback', timeout=2)


def test_callback_server_is_closed_even_when_the_block_raises() -> None:
    with pytest.raises(RuntimeError), session._loopback_callback('s') as (redirect_uri, _captured):
        port = int(redirect_uri.split(':')[2].split('/')[0])
        raise RuntimeError('flow failed')
    with pytest.raises(urllib.error.URLError):
        urllib.request.urlopen(f'http://127.0.0.1:{port}/oauth/callback', timeout=2)


def test_callback_bind_failure_is_a_typed_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise OSError('address in use')

    monkeypatch.setattr(http.server, 'HTTPServer', boom)
    with pytest.raises(TokenError), session._loopback_callback('s'):
        pass


# --- Q profile call -----------------------------------------------------------------


def test_list_profiles_refuses_an_invalid_region_before_any_request(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError('no request may be made')

    monkeypatch.setattr(session._NO_REDIRECT_OPENER, 'open', boom)
    with pytest.raises(ConfigurationError):
        session._list_available_profiles('tok', 'evil.com/#')


def test_redirects_are_never_followed() -> None:
    handler: Any = session._NoRedirect()
    assert handler.redirect_request() is None


def test_read_only_open_cannot_write(kiro_env: SimpleNamespace) -> None:
    with stores.KiroCliStore(Config(cli_db=kiro_env.db)).open(read_only=True) as sess:
        assert sess.read_token()['access_token'] == SAMPLE_TOKEN['access_token']
        with pytest.raises(sqlite3.OperationalError, match='readonly'):
            sess.con.execute('DELETE FROM auth_kv')


@pytest.mark.parametrize(
    ('field', 'value'),
    [('start_url', 'http://insecure.example/start'), ('region', 'evil.com/#')],
)
def test_renew_cycle_refuses_unsafe_region_or_start_url(
    kiro_env: SimpleNamespace,
    field: str,
    value: str,
) -> None:
    token = dict(SAMPLE_TOKEN)
    token[field] = value
    write_store(kiro_env.db, token, dict(SAMPLE_REG))
    args = argparse.Namespace(check_expiry=None, headed=False, schedule=None)
    with pytest.raises(ConfigurationError), stores.KiroCliStore(session.CONFIG).open() as sess:
        session._renew_cycle(args, sess)


def test_device_flow_refuses_a_non_https_verification_url(
    kiro_env: SimpleNamespace,
    profile_live: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        session,
        'start_device_auth',
        lambda *_a: {'verificationUriComplete': 'file:///etc/passwd', 'deviceCode': 'd', 'interval': 1, 'expiresIn': 5},
    )
    args = argparse.Namespace(check_expiry=None, headed=False, schedule=None)
    with pytest.raises(ApplicationError, match='unusable URL'), stores.KiroCliStore(session.CONFIG).open() as sess:
        session._renew_cycle(args, sess)
