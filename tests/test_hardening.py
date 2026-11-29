"""Security / correctness hardening: owner-only atomic writes, input validation, the
guarded profile wipe, the loopback callback, store-failure handling, multi-store runs."""

import argparse
import contextlib
import http.client
import http.server
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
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
    DbWriteError,
    ProfileNotReadyError,
    ProfileWipeError,
    StoreError,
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


@pytest.mark.parametrize('value', ['abc', '0', '-1', 'nan', 'inf', ''])
def test_env_ttl_must_be_a_positive_finite_number(value: str) -> None:
    with pytest.raises(ConfigurationError):
        Config.from_env(env={'KIRO_REFRESH_TTL_HOURS': value})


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


def test_ide_registers_its_wider_fixed_scope_set() -> None:
    assert stores.KiroIdeSession(Path('t.json'), Path('p.json')).default_scopes == stores.IDE_SCOPES
    assert set(stores.CLI_SCOPES) < set(stores.IDE_SCOPES)


def test_env_browser_must_be_a_known_channel() -> None:
    assert Config.from_env(env={'KIRO_BROWSER': 'msedge'}).browser_channel == 'msedge'
    with pytest.raises(ConfigurationError):
        Config.from_env(env={'KIRO_BROWSER': 'netscape'})


def test_load_config_exits_cleanly_on_a_bad_environment(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv('KIRO_REFRESH_TTL_HOURS', 'soon')
    with pytest.raises(SystemExit) as exc:
        session._load_config()
    assert exc.value.code == ConfigurationError.code
    assert 'KIRO_REFRESH_TTL_HOURS' in capsys.readouterr().err


@pytest.mark.parametrize(
    'argv',
    [
        ['renew', '--schedule', '0'],
        ['renew', '--schedule', '-5'],
        ['renew', '--schedule', 'soon'],
        ['renew', '--check-expiry', '-1'],
        ['renew', '--refresh-ttl-hours', '0'],
        ['renew', '--refresh-ttl-hours', 'nan'],
    ],
)
def test_parse_args_rejects_bad_numbers(argv: list[str]) -> None:
    with pytest.raises(SystemExit):
        session.parse_args(argv)


def test_parse_args_accepts_zero_check_expiry() -> None:
    assert session.parse_args(['renew', '--check-expiry', '0']).check_expiry == 0


# --- guarded profile wipe -----------------------------------------------------------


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


def test_list_profiles_drops_malformed_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    good = {'arn': 'arn:ok', 'profileName': 'ok'}

    class Resp:
        def __enter__(self) -> 'Resp':
            return self

        def __exit__(self, *_e: object) -> None:
            return None

        def read(self, _n: int = -1) -> bytes:
            return json.dumps({'profiles': [good, 'junk', {'no': 'arn'}, {'arn': 5}]}).encode()

    monkeypatch.setattr(session._NO_REDIRECT_OPENER, 'open', lambda *_a, **_k: Resp())
    assert session._list_available_profiles('tok', 'eu-central-1') == [good]


def test_list_profiles_rejects_non_object_and_oversized_replies(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {'body': b'[]'}

    class Resp:
        def __enter__(self) -> 'Resp':
            return self

        def __exit__(self, *_e: object) -> None:
            return None

        def read(self, n: int = -1) -> bytes:
            return payload['body'][:n] if n >= 0 else payload['body']

    monkeypatch.setattr(session._NO_REDIRECT_OPENER, 'open', lambda *_a, **_k: Resp())
    with pytest.raises(TypeError):
        session._list_available_profiles('tok', 'eu-central-1')
    payload['body'] = b' ' * (session.MAX_PROFILE_RESPONSE_BYTES + 5)
    with pytest.raises(ValueError, match='implausibly large'):
        session._list_available_profiles('tok', 'eu-central-1')


def test_redirects_are_never_followed() -> None:
    handler: Any = session._NoRedirect()
    assert handler.redirect_request() is None


@pytest.mark.parametrize(
    'failure',
    [http.client.IncompleteRead(b''), TypeError('not an object'), ConfigurationError('bad region')],
)
def test_ensure_profile_survives_every_kind_of_failure(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
) -> None:
    write_store(kiro_env.db, dict(SAMPLE_TOKEN), dict(SAMPLE_REG), profile=None)

    def boom(*_a: object) -> list[dict[str, str]]:
        raise failure

    monkeypatch.setattr(session, '_list_available_profiles', boom)
    with stores.KiroCliStore(session.CONFIG).open() as sess:
        session._ensure_profile('tok', 'eu-central-1', sess)  # must not raise
        assert sess.read_profile() is None


# --- stores -------------------------------------------------------------------------


def test_corrupt_or_non_object_rows_are_store_errors_without_leaking_the_value(kiro_env: SimpleNamespace) -> None:
    con = sqlite3.connect(kiro_env.db)
    con.execute('UPDATE auth_kv SET value=? WHERE key=?', ('{not json SECRET', stores.TOKEN_KEY))
    con.execute('UPDATE auth_kv SET value=? WHERE key=?', ('[1, 2]', stores.REG_KEY))
    con.commit()
    con.close()
    with stores.KiroCliStore(Config(cli_db=kiro_env.db)).open() as sess:
        with pytest.raises(StoreError, match='not valid JSON') as exc:
            sess.read_token()
        assert 'SECRET' not in str(exc.value)
        with pytest.raises(StoreError, match='not a JSON object'):
            sess.read_registration()


def test_locked_read_is_a_retryable_store_error(kiro_env: SimpleNamespace) -> None:
    with stores.KiroCliStore(Config(cli_db=kiro_env.db)).open() as sess:
        sess.con.execute('DROP TABLE auth_kv')
        with pytest.raises(StoreError) as exc:
            sess.read_token()
        assert exc.value.retryable is True


def test_write_login_is_all_or_nothing(kiro_env: SimpleNamespace) -> None:
    con = sqlite3.connect(kiro_env.db)
    con.execute(
        f"CREATE TRIGGER no_token BEFORE INSERT ON auth_kv WHEN NEW.key='{stores.TOKEN_KEY}' "
        "BEGIN SELECT RAISE(ABORT, 'token write refused'); END"
    )
    con.commit()
    con.close()
    with stores.KiroCliStore(Config(cli_db=kiro_env.db)).open() as sess:
        with pytest.raises(DbWriteError):
            sess.write_login({'client_id': 'NEW', 'client_secret': 's'}, {'access_token': 'x'})
        assert sess.read_registration()['client_id'] == SAMPLE_REG['client_id']  # old client untouched
        assert sess.read_token()['access_token'] == SAMPLE_TOKEN['access_token']


def test_write_login_writes_both_rows(kiro_env: SimpleNamespace) -> None:
    with stores.KiroCliStore(Config(cli_db=kiro_env.db)).open() as sess:
        sess.write_login({'client_id': 'NEW', 'client_secret': 's'}, {'access_token': 'x'})
        assert sess.read_registration()['client_id'] == 'NEW'
        assert sess.read_token()['access_token'] == 'x'  # noqa: S105


def test_read_only_open_cannot_write(kiro_env: SimpleNamespace) -> None:
    with stores.KiroCliStore(Config(cli_db=kiro_env.db)).open(read_only=True) as sess:
        assert sess.read_token()['access_token'] == SAMPLE_TOKEN['access_token']
        with pytest.raises(sqlite3.OperationalError, match='readonly'):
            sess.con.execute('DELETE FROM auth_kv')


def _ide_config(tmp: Path) -> Config:
    return Config(
        ide_token_file=tmp / 'cache' / 'kiro-auth-token.json',
        ide_profile_file=tmp / 'profile.json',
        ide_app_dir=tmp,
        start_url='',
    )


def test_ide_start_url_comes_from_the_connection_descriptor(tmp_path: Path) -> None:
    cfg = _ide_config(tmp_path)
    with stores.KiroIdeStore(cfg).open() as sess:
        assert sess.read_start_url() == ''
    descriptor = cfg.ide_token_file.with_name(stores.IDE_CONNECTION_FILENAME)
    misc.atomic_write_json(descriptor, {'startUrl': 'https://org.awsapps.com/start'})
    with stores.KiroIdeStore(cfg).open() as sess:
        assert sess.read_start_url() == 'https://org.awsapps.com/start'


def test_derive_start_url_uses_the_ide_descriptor_when_the_cli_is_excluded(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'start_url', '')
    ide_token = kiro_env.tmp / 'ide-cache' / 'kiro-auth-token.json'
    monkeypatch.setattr(session.CONFIG, 'ide_token_file', ide_token)
    misc.atomic_write_json(
        ide_token.with_name(stores.IDE_CONNECTION_FILENAME), {'startUrl': 'https://ide.example/start'}
    )
    args = argparse.Namespace(no_cli=True, no_ide=False)
    assert session._derive_start_url(args) == 'https://ide.example/start'
    # with the CLI included, ITS token's start URL wins (it is listed first)
    assert session._derive_start_url(argparse.Namespace()) == SAMPLE_TOKEN['start_url']


def test_derive_start_url_survives_a_corrupt_cli_row(
    kiro_env: SimpleNamespace,
) -> None:
    con = sqlite3.connect(kiro_env.db)
    con.execute('UPDATE auth_kv SET value=? WHERE key=?', ('garbage', stores.TOKEN_KEY))
    con.commit()
    con.close()
    assert session._derive_start_url() == 'https://example.awsapps.com/start/'  # falls back to CONFIG


# --- renewal cycle input validation --------------------------------------------------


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


def test_pkce_renewal_writes_registration_and_token_together(
    kiro_env: SimpleNamespace,
    profile_live: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    write_store(kiro_env.db, None, None)
    new_reg = {'client_id': 'NEW', 'client_secret': 's', 'client_secret_expires_at': '2030-01-01T00:00:00+00:00'}
    monkeypatch.setattr(
        session,
        'pkce_login',
        lambda *_a, **_k: (new_reg, {'accessToken': 'acc', 'refreshToken': 'ref', 'expiresIn': 3600}),
    )
    calls: list[str] = []
    real = stores.KiroCliSession.write_login

    def spy(self: stores.KiroCliSession, registration: dict[str, Any], token: dict[str, Any]) -> None:
        calls.append('login')
        real(self, registration, token)

    monkeypatch.setattr(stores.KiroCliSession, 'write_login', spy)
    args = argparse.Namespace(check_expiry=None, headed=False, schedule=None)
    with stores.KiroCliStore(session.CONFIG).open() as sess:
        session._renew_cycle(args, sess)
        assert sess.read_registration()['client_id'] == 'NEW'
        assert sess.read_token()['refresh_token'] == 'ref'  # noqa: S105
    assert calls == ['login']


# --- multi-store runs ---------------------------------------------------------------


class _NullSession(stores.StoreSession):
    def read_token(self) -> dict[str, Any]:
        return {}

    def read_registration(self) -> dict[str, Any]:
        return {}

    def read_profile(self) -> dict[str, str] | None:
        return None

    def write_token(self, token: dict[str, Any]) -> None: ...

    def write_registration(self, registration: dict[str, Any]) -> None: ...

    def write_profile(self, profile: dict[str, str]) -> None: ...


class _Store(stores.AuthStore):
    def __init__(self, key: str, *, installed: bool = True) -> None:
        self.key = key
        self.app_label = key.upper()
        self._installed = installed

    @property
    def location(self) -> str:
        return self.key

    @property
    def install_dir(self) -> Path:
        return Path(self.key)

    def installed(self) -> bool:
        return self._installed

    @contextlib.contextmanager
    def open(self, *, read_only: bool = False) -> Any:
        yield _NullSession()


def _run_once_with(
    monkeypatch: pytest.MonkeyPatch,
    outcomes: dict[str, Exception | None],
    *,
    installed: bool = True,
) -> list[str]:
    seen: list[str] = []
    all_stores = [_Store(k, installed=installed) for k in outcomes]
    monkeypatch.setattr(session, '_select_stores', lambda _a: all_stores)
    keys = iter(outcomes)

    def fake_cycle(_args: argparse.Namespace, _sess: stores.StoreSession) -> int:
        key = next(keys)
        seen.append(key)
        if (err := outcomes[key]) is not None:
            raise err
        return 0

    monkeypatch.setattr(session, '_renew_cycle', fake_cycle)
    return seen


def test_run_once_with_nothing_installed_is_not_a_silent_success(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_once_with(monkeypatch, {'cli': None, 'ide': None}, installed=False)
    assert session.run_once(argparse.Namespace()) == StoreError.code


def test_run_once_tries_the_next_store_after_a_failure_then_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _run_once_with(monkeypatch, {'cli': TokenError('boom'), 'ide': None})
    with pytest.raises(TokenError, match='boom'):
        session.run_once(argparse.Namespace())
    assert seen == ['cli', 'ide']  # the IDE was still renewed


def test_run_once_retryable_store_error_does_not_starve_the_other_store(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _run_once_with(monkeypatch, {'cli': StoreError('locked', retryable=True), 'ide': None})
    with pytest.raises(StoreError, match='locked'):
        session.run_once(argparse.Namespace())
    assert seen == ['cli', 'ide']


def test_run_once_stops_at_once_when_the_shared_profile_needs_a_human(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _run_once_with(monkeypatch, {'cli': ProfileNotReadyError('run setup'), 'ide': None})
    with pytest.raises(ProfileNotReadyError):
        session.run_once(argparse.Namespace())
    assert seen == ['cli']


def test_run_once_one_unusable_store_does_not_fail_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _run_once_with(monkeypatch, {'cli': StoreError('missing db'), 'ide': None})
    assert session.run_once(argparse.Namespace()) == 0
    assert seen == ['cli', 'ide']


def test_scheduler_survives_a_cycle_that_renewed_nothing(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    results: list[Callable[[], int]] = [lambda: 1]

    def run_once(_a: argparse.Namespace) -> int:
        if results:
            return results.pop()()
        raise KeyboardInterrupt

    sleeps: list[float] = []
    monkeypatch.setattr(session, '_scheduler_preflight', lambda _a: None)
    monkeypatch.setattr(session, 'run_once', run_once)
    monkeypatch.setattr(time, 'sleep', sleeps.append)
    with caplog.at_level('ERROR'), pytest.raises(KeyboardInterrupt):
        session.cmd_renew(argparse.Namespace(schedule=2, check_expiry=None, headed=False))
    assert 'renewed nothing' in caplog.text
    assert sleeps == [120]  # waited the normal interval, no hot loop, no quick retries
