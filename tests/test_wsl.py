"""The ``wsl-cli`` store: the Linux-side helper, the ``wsl.exe`` bridge, and the store.

Nothing here touches the host's real WSL. The helper runs in-process against a temp
``$XDG_DATA_HOME``; the end-to-end tests stand a "fake wsl" in for ``wsl.exe`` that runs
the very ``python3 -c`` launcher the bridge sends, with this interpreter.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from conftest import SAMPLE_PROFILE, SAMPLE_REG, SAMPLE_TOKEN, write_store

from kirov_session_manager import misc, session, stores, wsl, wsl_helper
from kirov_session_manager.config import Config
from kirov_session_manager.exceptions import ConfigurationError, DbWriteError, StoreError

# Captured at import, before the autouse `_no_real_wsl` fixture patches them out.
REAL_WSL_EXE = wsl.wsl_exe
REAL_DEFAULT_DISTRO = wsl.default_distro


@pytest.fixture
def distro_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """A temp ``$XDG_DATA_HOME`` holding a Kiro CLI store, as inside a distro."""
    home = tmp_path / 'xdg'
    (home / 'kiro-cli').mkdir(parents=True)
    write_store(home / 'kiro-cli' / 'data.sqlite3', dict(SAMPLE_TOKEN), dict(SAMPLE_REG))
    monkeypatch.setenv('XDG_DATA_HOME', str(home))
    return home


# --- the helper (runs inside the distro) ------------------------------------------


def test_helper_keys_equal_the_store_keys() -> None:
    assert (wsl_helper.TOKEN_KEY, wsl_helper.REG_KEY, wsl_helper.PROFILE_KEY) == (
        stores.TOKEN_KEY,
        stores.REG_KEY,
        stores.PROFILE_KEY,
    )


def test_helper_probe_reports_the_data_dir(distro_home: Path) -> None:
    reply = wsl_helper.handle({'op': 'probe'})
    assert reply == {
        'ok': True,
        'data_dir': str(distro_home / 'kiro-cli'),
        'installed': True,
        'db': str(distro_home / 'kiro-cli' / 'data.sqlite3'),
    }


def test_helper_probe_without_the_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path))
    assert wsl_helper.handle({'op': 'probe'})['installed'] is False
    assert wsl_helper.handle({'op': 'read'})['kind'] == 'missing'


def test_helper_reads_the_rows_as_stored(distro_home: Path) -> None:
    for read_only in (False, True):
        reply = wsl_helper.handle({'op': 'read', 'read_only': read_only})
        assert reply['ok'] is True
        assert json.loads(reply['token']) == SAMPLE_TOKEN
        assert json.loads(reply['registration']) == SAMPLE_REG
        assert json.loads(reply['profile']) == SAMPLE_PROFILE


def test_helper_read_without_state_table(distro_home: Path) -> None:
    con = sqlite3.connect(distro_home / 'kiro-cli' / 'data.sqlite3')
    con.execute('DROP TABLE state')
    con.commit()
    con.close()
    assert wsl_helper.handle({'op': 'read'})['profile'] is None


def test_helper_writes_in_one_transaction(distro_home: Path) -> None:
    new_token = {**SAMPLE_TOKEN, 'refresh_token': 'refresh-B'}
    reply = wsl_helper.handle(
        {
            'op': 'write',
            'auth_kv': [[wsl_helper.TOKEN_KEY, json.dumps(new_token)]],
            'profile': json.dumps({'arn': 'arn:x', 'profile_name': 'X'}),
        }
    )
    assert reply == {'ok': True}
    after = wsl_helper.handle({'op': 'read'})
    assert json.loads(after['token'])['refresh_token'] == 'refresh-B'  # noqa: S105
    assert json.loads(after['profile'])['arn'] == 'arn:x'


def test_helper_write_fails_whole_when_one_part_fails(distro_home: Path) -> None:
    con = sqlite3.connect(distro_home / 'kiro-cli' / 'data.sqlite3')
    con.execute('DROP TABLE state')
    con.commit()
    con.close()
    reply = wsl_helper.handle(
        {'op': 'write', 'auth_kv': [[wsl_helper.TOKEN_KEY, '{"refresh_token": "B"}']], 'profile': '{}'}
    )
    assert reply['ok'] is False
    assert reply['kind'] == 'locked'  # an OperationalError ("no such table")
    assert json.loads(wsl_helper.handle({'op': 'read'})['token']) == SAMPLE_TOKEN  # rolled back


@pytest.mark.parametrize(
    'request_',
    [
        {'op': 'drop'},
        {'op': 'write', 'auth_kv': [['some:other:key', '{}']]},
        {'op': 'write', 'auth_kv': [[wsl_helper.TOKEN_KEY]]},
    ],
)
def test_helper_refuses_bad_requests(distro_home: Path, request_: dict[str, Any]) -> None:
    assert wsl_helper.handle(request_)['kind'] == 'usage'


def test_helper_reports_a_corrupt_store(distro_home: Path) -> None:
    (distro_home / 'kiro-cli' / 'data.sqlite3').write_bytes(b'not a database at all' * 100)
    reply = wsl_helper.handle({'op': 'read'})
    assert (reply['ok'], reply['kind']) == (False, 'corrupt')


def test_helper_main_reads_stdin_writes_stdout(
    distro_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for stdin, expected in (('{"op": "probe"}', True), ('[1]', False), ('{', False)):
        monkeypatch.setattr(sys, 'stdin', SimpleNamespace(read=lambda s=stdin: s))
        wsl_helper.main()
        reply = json.loads(capsys.readouterr().out)
        assert reply['ok'] is expected
        assert 'Traceback' not in json.dumps(reply)


# --- the bridge (wsl.exe) -------------------------------------------------------


def test_launcher_is_safe_for_windows_argument_quoting() -> None:
    assert ' ' not in wsl._LAUNCHER
    assert '"' not in wsl._LAUNCHER


def test_launcher_runs_the_helper_end_to_end(distro_home: Path) -> None:
    proc = subprocess.run(  # noqa: S603 -- this interpreter stands in for the distro's python3
        [sys.executable, '-c', wsl._LAUNCHER], input=b'{"op": "probe"}', capture_output=True, check=True
    )
    assert json.loads(proc.stdout)['data_dir'] == str(distro_home / 'kiro-cli')


def test_decode_handles_utf16_and_utf8() -> None:
    # cspell:ignore ufeff
    assert wsl._decode('\ufeffUbuntu-22.04\r\n'.encode('utf-16-le')) == 'Ubuntu-22.04\r\n'
    assert wsl._decode(b'Ubuntu\n') == 'Ubuntu\n'


def _fake_run(
    monkeypatch: pytest.MonkeyPatch,
    handler: Any,
) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(cmd: list[str], **kwargs: Any) -> Any:
        calls.append(cmd)
        return handler(cmd, **kwargs)

    monkeypatch.setattr(subprocess, 'run', run)
    return calls


def _done(stdout: bytes = b'', returncode: int = 0, stderr: bytes = b'') -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def test_running_distros_parses_the_list(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_run(monkeypatch, lambda *_a, **_k: _done('Ubuntu-22.04\r\npodman\r\n'.encode('utf-16-le')))
    assert wsl.running_distros('wsl.exe', 5) == {'Ubuntu-22.04', 'podman'}
    assert calls == [['wsl.exe', '-l', '--running', '-q']]  # only lists: never starts a distro


@pytest.mark.parametrize(
    'outcome',
    [_done(b'', returncode=1), OSError('gone'), subprocess.TimeoutExpired('wsl.exe', 5)],
)
def test_running_distros_reads_failure_as_none_running(monkeypatch: pytest.MonkeyPatch, outcome: object) -> None:
    def handler(*_a: Any, **_k: Any) -> Any:
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    _fake_run(monkeypatch, handler)
    assert wsl.running_distros('wsl.exe', 5) == set()


def test_run_helper_never_runs_in_a_stopped_distro(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_run(monkeypatch, lambda *_a, **_k: _done(''.encode('utf-16-le')))
    with pytest.raises(StoreError, match=r'not running \(ksm never starts WSL\)'):
        wsl.run_helper('wsl.exe', 'Ubuntu', {'op': 'probe'}, 5)
    assert all('--exec' not in cmd for cmd in calls)


def test_run_helper_sends_the_request_on_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wsl, 'running_distros', lambda *_a: {'Ubuntu'})
    seen: dict[str, Any] = {}

    def handler(cmd: list[str], **kwargs: Any) -> Any:
        seen.update(cmd=cmd, input=kwargs['input'])
        return _done(b'{"ok": true}')

    _fake_run(monkeypatch, handler)
    assert wsl.run_helper('wsl.exe', 'Ubuntu', {'op': 'write', 'secret': 's3cr3t'}, 5) == {'ok': True}
    assert seen['cmd'] == ['wsl.exe', '-d', 'Ubuntu', '--exec', 'python3', '-c', wsl._LAUNCHER]
    assert not any('s3cr3t' in part for part in seen['cmd'])  # secrets never in argv
    assert json.loads(seen['input'])['secret'] == 's3cr3t'  # noqa: S105


def test_run_helper_timeout_is_retryable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wsl, 'running_distros', lambda *_a: {'Ubuntu'})

    def handler(*_a: Any, **_k: Any) -> Any:
        raise subprocess.TimeoutExpired('wsl.exe', 5)

    _fake_run(monkeypatch, handler)
    with pytest.raises(StoreError, match='timed out') as e:
        wsl.run_helper('wsl.exe', 'Ubuntu', {'op': 'probe'}, 5)
    assert e.value.retryable


def test_run_helper_oserror(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wsl, 'running_distros', lambda *_a: {'Ubuntu'})

    def handler(*_a: Any, **_k: Any) -> Any:
        raise OSError('no such file')

    _fake_run(monkeypatch, handler)
    with pytest.raises(StoreError, match=r'could not run wsl\.exe'):
        wsl.run_helper('wsl.exe', 'Ubuntu', {'op': 'probe'}, 5)


@pytest.mark.parametrize('stdout', [b'', b'[1]', b'not json'])
def test_run_helper_unusable_reply_hints_at_python3(monkeypatch: pytest.MonkeyPatch, stdout: bytes) -> None:
    monkeypatch.setattr(wsl, 'running_distros', lambda *_a: {'Ubuntu'})
    _fake_run(monkeypatch, lambda *_a, **_k: _done(stdout, returncode=1, stderr=b'python3: not found'))
    with pytest.raises(StoreError, match='Is python3 installed') as e:
        wsl.run_helper('wsl.exe', 'Ubuntu', {'op': 'probe'}, 5)
    assert not e.value.retryable


@pytest.mark.skipif(sys.platform != 'win32', reason='winreg / wsl.exe are Windows-only')
def test_default_distro_and_wsl_exe_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    import winreg  # noqa: PLC0415 -- Windows-only

    class Key:
        def __init__(self, name: str) -> None:
            self.name = name

        def __enter__(self) -> Key:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    values = {('lxss', 'DefaultDistribution'): '{guid}', ('{guid}', 'DistributionName'): 'Ubuntu-22.04'}
    monkeypatch.setattr(winreg, 'OpenKey', lambda parent, sub: Key('lxss' if sub == wsl._LXSS_KEY else sub))
    monkeypatch.setattr(winreg, 'QueryValueEx', lambda key, name: (values[(key.name, name)], 1))
    assert REAL_DEFAULT_DISTRO() == 'Ubuntu-22.04'

    def missing(*_a: object) -> None:
        raise FileNotFoundError

    monkeypatch.setattr(winreg, 'OpenKey', missing)
    assert REAL_DEFAULT_DISTRO() == ''

    monkeypatch.setattr(shutil, 'which', lambda name: rf'C:\Windows\System32\{name}')
    assert REAL_WSL_EXE() == r'C:\Windows\System32\wsl.exe'


def test_off_windows_there_is_no_wsl(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, 'platform', 'linux')
    assert REAL_WSL_EXE() is None
    assert REAL_DEFAULT_DISTRO() == ''


# --- the store ------------------------------------------------------------------


@pytest.fixture
def fake_wsl(
    distro_home: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> SimpleNamespace:
    """``wsl.exe`` with one running distro, ``Ubuntu``; ``--exec`` runs the launcher
    with this interpreter against `distro_home`."""
    state = SimpleNamespace(running={'Ubuntu'}, execs=0, home=distro_home)
    real_run = subprocess.run

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if cmd[1:] == ['-l', '--running', '-q']:
            return _done('\r\n'.join(state.running).encode('utf-16-le'))
        assert cmd[:5] == ['wsl.exe', '-d', cmd[2], '--exec', 'python3']
        state.execs += 1
        return real_run([sys.executable, '-c', cmd[-1]], input=kwargs['input'], capture_output=True, check=False)

    monkeypatch.setattr(subprocess, 'run', run)
    monkeypatch.setattr(wsl, 'wsl_exe', lambda: 'wsl.exe')
    monkeypatch.setattr(wsl, 'default_distro', lambda: 'Ubuntu')
    return state


def _store(**overrides: Any) -> stores.KiroWslCliStore:
    config = Config()
    for name, value in overrides.items():
        setattr(config, name, value)
    return stores.KiroWslCliStore(config)


def test_store_round_trip_through_the_bridge(fake_wsl: SimpleNamespace) -> None:
    store = _store()
    assert store.skip_reason() is None
    assert store.location == f'Ubuntu:{fake_wsl.home / "kiro-cli" / "data.sqlite3"}'
    assert store.installed()
    with store.open() as sess:
        assert sess.read_token() == SAMPLE_TOKEN
        assert sess.read_registration() == SAMPLE_REG
        assert sess.read_profile() == SAMPLE_PROFILE
        assert sess.app_label == 'Kiro CLI (WSL)'
        assert sess.default_scopes == stores.CLI_SCOPES
        new_reg = {**SAMPLE_REG, 'client_id': 'client-id-B'}
        new_token = {**SAMPLE_TOKEN, 'refresh_token': 'refresh-B'}
        sess.write_login(new_reg, new_token)
        assert sess.read_registration()['client_id'] == 'client-id-B'
        assert sess.read_token()['refresh_token'] == 'refresh-B'  # noqa: S105
        sess.write_registration(SAMPLE_REG)
        sess.write_token(SAMPLE_TOKEN)
        sess.write_profile({'arn': 'arn:y', 'profile_name': 'Y'})
        assert sess.read_profile() == {'arn': 'arn:y', 'profile_name': 'Y'}
        assert sess.read_token() == SAMPLE_TOKEN


def test_store_reads_once_per_write(fake_wsl: SimpleNamespace) -> None:
    store = _store()
    assert store.skip_reason() is None
    with store.open() as sess:
        before = fake_wsl.execs
        sess.read_token()
        sess.read_registration()
        sess.read_profile()
        assert fake_wsl.execs == before + 1  # one snapshot serves all three reads
        sess.write_token(SAMPLE_TOKEN)
        sess.read_token()
        assert fake_wsl.execs == before + 3  # the write, then a fresh read (verification)


def test_read_only_session_refuses_writes(fake_wsl: SimpleNamespace) -> None:
    with _store().open(read_only=True) as sess:
        assert sess.read_token() == SAMPLE_TOKEN
        with pytest.raises(DbWriteError, match='read-only') as e:
            sess.write_token(SAMPLE_TOKEN)
    assert not e.value.retryable


def test_open_refuses_an_unavailable_store(fake_wsl: SimpleNamespace) -> None:
    fake_wsl.running = set()
    with pytest.raises(StoreError, match='not running'), _store().open():
        pass
    assert fake_wsl.execs == 0


@pytest.mark.parametrize(
    ('setup', 'reason'),
    [
        (lambda s, m: m.setattr(wsl, 'wsl_exe', lambda: None), 'WSL is not installed'),
        (lambda s, m: m.setattr(wsl, 'default_distro', lambda: ''), 'no default WSL distro'),
        (lambda s, m: m.setattr(wsl, 'default_distro', lambda: '-bad'), 'not a valid WSL distro name'),
        (lambda s, m: setattr(s, 'running', {'Other'}), "WSL distro 'Ubuntu' is not running"),
        (
            lambda s, m: m.setattr(wsl, 'run_helper', lambda *_a: (_ for _ in ()).throw(StoreError('no python3'))),
            'no python3',
        ),
        (lambda s, m: m.setattr(wsl, 'run_helper', lambda *_a: {'ok': False, 'error': 'x'}), 'helper failed'),
        (lambda s, m: m.setenv('XDG_DATA_HOME', str(s.home / 'empty')), "Kiro CLI not installed in 'Ubuntu'"),
    ],
)
def test_skip_reasons(
    fake_wsl: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    setup: Any,
    reason: str,
) -> None:
    setup(fake_wsl, monkeypatch)
    store = _store()
    got = store.skip_reason()
    assert got is not None
    assert reason in got
    assert not store.installed()
    assert store.location == f'{store.distro}:{stores.WSL_DEFAULT_DB}'


def test_configured_distro_wins_over_the_default(fake_wsl: SimpleNamespace) -> None:
    fake_wsl.running = {'Debian'}
    store = _store(wsl_distro='Debian')
    assert store.distro == 'Debian'
    assert str(store.install_dir) == '\\\\wsl.localhost\\Debian\\'
    assert store.skip_reason() is None


@pytest.mark.parametrize(
    ('reply', 'retryable'),
    [({'ok': False, 'kind': 'locked', 'error': 'busy'}, True), ({'ok': False, 'kind': 'corrupt'}, False)],
)
def test_failed_replies_map_to_store_errors(reply: dict[str, Any], *, retryable: bool) -> None:
    sess = stores.KiroWslCliSession(lambda _r: reply, read_only=False, db_timeout=5)
    with pytest.raises(StoreError) as read_error:
        sess.read_token()
    assert read_error.value.retryable is retryable
    with pytest.raises(DbWriteError) as write_error:
        sess.write_token(SAMPLE_TOKEN)
    assert write_error.value.retryable is retryable


def test_a_non_object_row_is_a_store_error() -> None:
    sess = stores.KiroWslCliSession(
        lambda _r: {'ok': True, 'token': '[1]', 'registration': None, 'profile': 'junk'},
        read_only=True,
        db_timeout=5,
    )
    with pytest.raises(StoreError, match='not a JSON object'):
        sess.read_token()
    assert sess.read_registration() == {}
    assert sess.read_profile() is None


# --- settings and logging -------------------------------------------------------


def test_wsl_distro_from_env_is_validated() -> None:
    assert Config.from_env({'KIRO_WSL_DISTRO': 'Ubuntu-22.04'}).wsl_distro == 'Ubuntu-22.04'
    assert Config.from_env({'KIRO_WSL_DISTRO': ''}).wsl_distro == ''
    with pytest.raises(ConfigurationError, match='not a valid WSL distro name'):
        Config.from_env({'KIRO_WSL_DISTRO': '--exec'})


def test_wsl_cli_scope_is_bright_blue() -> None:
    assert misc._SCOPE_COLORS['wsl-cli'] == '\x1b[94m'
    assert len(set(misc._SCOPE_COLORS.values())) == len(misc._SCOPE_COLORS)


def test_engine_renews_the_wsl_store(
    kiro_env: SimpleNamespace,
    fake_wsl: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A whole renewal through the bridge: device flow, write, read-back verification."""
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LIVE')
    monkeypatch.setattr(
        session,
        'start_device_auth',
        lambda *_a: {'verificationUriComplete': 'https://u', 'deviceCode': 'd', 'interval': 1, 'expiresIn': 600},
    )
    monkeypatch.setattr(session, 'approve_in_dedicated', lambda *_a, **_k: 'APPROVED')
    monkeypatch.setattr(
        session, 'poll_token', lambda *_a: {'accessToken': 'access-W', 'refreshToken': 'refresh-W', 'expiresIn': 3600}
    )
    monkeypatch.setattr(session, '_select_stores', lambda _a: [stores.KiroWslCliStore(session.CONFIG)])
    assert session.run_once(argparse.Namespace(check_expiry=None, headed=False, schedule=None)) == 0
    reply = wsl_helper.handle({'op': 'read'})
    assert json.loads(reply['token'])['refresh_token'] == 'refresh-W'  # noqa: S105
