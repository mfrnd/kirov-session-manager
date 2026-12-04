"""CLI surface: parse_args, the scheduler loop, subcommand handlers, main()."""

import argparse
import datetime
import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import SAMPLE_REG, SAMPLE_TOKEN, write_store

from kirov_session_manager import session
from kirov_session_manager.exceptions import (
    ChromeLaunchError,
    DbWriteError,
    NoRefreshTokenError,
    ProfileNotReadyError,
)

# Every CONFIG field an override flag can touch -- pre-registering these via monkeypatch
# (to their current value) lets pytest restore them after a test that calls
# _apply_cli_overrides, which mutates CONFIG directly rather than through monkeypatch.
_OVERRIDABLE = (
    'cli_db',
    'state_file',
    'ded_profile',
    'region',
    'start_url',
    'refresh_ttl_hours',
    'profile_arn',
    'ide_token_file',
    'ide_profile_file',
    'ide_app_dir',
    'browser_channel',
)


def test_parse_args_setup_manual() -> None:
    assert session.parse_args(['setup', '--manual']).manual is True
    assert session.parse_args(['setup']).manual is False


def test_parse_args_subcommands_and_flags() -> None:
    args = session.parse_args(['renew', '--headed', '--check-expiry', '30', '--schedule', '5'])
    assert (args.command, args.headed, args.check_expiry, args.schedule) == ('renew', True, 30, 5)
    assert session.parse_args(['setup', '--reset']).reset is True
    assert session.parse_args(['setup']).reset is False
    assert session.parse_args(['-v', 'status']).verbose is True
    assert session.parse_args(['renew', '-v']).verbose is True


def test_parse_args_global_overrides_precede_subcommand() -> None:
    args = session.parse_args(
        ['--cli-db', r'X:\s.sqlite3', '--region', 'us-east-1', 'status'],
    )
    assert args.command == 'status'
    assert args.cli_db == Path(r'X:\s.sqlite3')
    assert args.region == 'us-east-1'


def test_parse_args_renew_scoped_overrides() -> None:
    args = session.parse_args(['renew', '--profile-arn', 'arn:z', '--refresh-ttl-hours', '2.5'])
    assert (args.profile_arn, args.refresh_ttl_hours) == ('arn:z', 2.5)


def test_renew_scoped_overrides_are_not_global() -> None:
    # --profile-arn belongs to renew only; before the subcommand it is unknown.
    with pytest.raises(SystemExit):
        session.parse_args(['--profile-arn', 'arn:z', 'status'])


def test_apply_cli_overrides_win_over_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in _OVERRIDABLE:
        monkeypatch.setattr(session.CONFIG, name, getattr(session.CONFIG, name))
    args = argparse.Namespace(
        cli_db=Path(r'X:\cli.sqlite3'),
        state=Path(r'X:\cli-state.json'),
        refresh_profile=Path(r'X:\cli-profile'),
        region='ap-south-1',
        start_url='https://cli.awsapps.com/start/',
        refresh_ttl_hours=3.5,
        profile_arn='arn:cli',
    )
    session._apply_cli_overrides(args)
    assert session.CONFIG.cli_db == Path(r'X:\cli.sqlite3')
    assert session.CONFIG.state_file == Path(r'X:\cli-state.json')
    assert session.CONFIG.ded_profile == Path(r'X:\cli-profile')
    assert session.CONFIG.region == 'ap-south-1'
    assert session.CONFIG.start_url == 'https://cli.awsapps.com/start/'
    assert session.CONFIG.refresh_ttl_hours == 3.5  # noqa: PLR2004
    assert session.CONFIG.profile_arn == 'arn:cli'


def test_apply_cli_overrides_noop_when_unset() -> None:
    before = {name: getattr(session.CONFIG, name) for name in _OVERRIDABLE}
    # A namespace with only dispatch fields (e.g. `status`) must leave CONFIG intact.
    session._apply_cli_overrides(argparse.Namespace(command='status', verbose=False))
    assert {name: getattr(session.CONFIG, name) for name in _OVERRIDABLE} == before


def _probe_raiser(
    exc: BaseException,
) -> Callable[..., str]:
    def probe(
        *_a: object,
        **_k: object,
    ) -> str:
        raise exc

    return probe


def _sched_args() -> argparse.Namespace:
    return argparse.Namespace(schedule=1, check_expiry=5, headed=False)


@pytest.fixture(autouse=True)
def no_preflight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep the scheduler's startup profile probe out of the loop tests; the tests
    that are ABOUT the preflight patch `probe_profile_session` instead."""
    monkeypatch.setattr(session, '_scheduler_preflight', lambda _a: None)


@pytest.fixture
def sleeps(
    monkeypatch: pytest.MonkeyPatch,
) -> list[float]:
    calls: list[float] = []
    monkeypatch.setattr(time, 'sleep', calls.append)
    return calls


def _raiser(
    exc: BaseException,
) -> Callable[[argparse.Namespace], int]:
    def run_once(
        _args: argparse.Namespace,
    ) -> int:
        raise exc

    return run_once


def test_scheduler_non_retryable_exits_immediately(
    monkeypatch: pytest.MonkeyPatch,
    sleeps: list[float],
) -> None:
    monkeypatch.setattr(session, 'run_once', _raiser(NoRefreshTokenError('scope policy')))
    assert session.cmd_renew(_sched_args()) == 6  # noqa: PLR2004
    assert sleeps == []


def test_scheduler_waits_for_human_instead_of_exiting(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """`setup` is run by a human in ANOTHER terminal, so exiting would throw away a
    scheduler that would have healed itself on the next poll."""
    calls = iter([ProfileNotReadyError('run setup'), KeyboardInterrupt()])

    def run_once(
        _args: argparse.Namespace,
    ) -> None:
        raise next(calls)

    sleeps: list[float] = []
    monkeypatch.setattr(session, 'run_once', run_once)
    monkeypatch.setattr(time, 'sleep', sleeps.append)
    with caplog.at_level(logging.ERROR), pytest.raises(KeyboardInterrupt):
        session.cmd_renew(_sched_args())
    assert sleeps == [60]  # a full interval, not a quick retry
    assert 'still polling' in caplog.text


def test_scheduler_retryable_gives_up_after_quick_retries(
    monkeypatch: pytest.MonkeyPatch,
    sleeps: list[float],
) -> None:
    monkeypatch.setattr(session, 'run_once', _raiser(DbWriteError('locked')))
    assert session.cmd_renew(_sched_args()) == 3  # noqa: PLR2004
    assert sleeps == [session.CONFIG.retry_delay_seconds] * session.CONFIG.max_quick_retries


def test_scheduler_success_resets_and_sleeps_interval(
    monkeypatch: pytest.MonkeyPatch,
    sleeps: list[float],
) -> None:
    calls = iter([None, KeyboardInterrupt()])

    def run_once(
        _args: argparse.Namespace,
    ) -> None:
        step = next(calls)
        if step:
            raise step

    monkeypatch.setattr(session, 'run_once', run_once)
    with pytest.raises(KeyboardInterrupt):
        session.cmd_renew(_sched_args())
    assert sleeps == [60]


def test_scheduler_warns_when_interval_not_shorter_than_window(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # schedule (60) >= check-expiry (30): a poll can straddle the window and miss it.
    monkeypatch.setattr(session, 'run_once', _raiser(KeyboardInterrupt()))
    args = argparse.Namespace(schedule=60, check_expiry=30, headed=False)
    with caplog.at_level(logging.WARNING), pytest.raises(KeyboardInterrupt):
        session.cmd_renew(args)
    assert 'shorter than --check-expiry' in caplog.text


def test_scheduler_no_warning_when_interval_shorter(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(session, 'run_once', _raiser(KeyboardInterrupt()))
    args = argparse.Namespace(schedule=15, check_expiry=60, headed=False)
    with caplog.at_level(logging.WARNING), pytest.raises(KeyboardInterrupt):
        session.cmd_renew(args)
    assert 'shorter than --check-expiry' not in caplog.text


def test_scheduler_keyboard_interrupt_propagates(
    monkeypatch: pytest.MonkeyPatch,
    sleeps: list[float],
) -> None:
    monkeypatch.setattr(session, 'run_once', _raiser(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        session.cmd_renew(_sched_args())


def test_scheduler_unexpected_bug_propagates(
    monkeypatch: pytest.MonkeyPatch,
    sleeps: list[float],
) -> None:
    monkeypatch.setattr(session, 'run_once', _raiser(RuntimeError('a bug')))
    with pytest.raises(RuntimeError):
        session.cmd_renew(_sched_args())


def test_cmd_renew_single_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session, 'run_once', lambda _a: 0)
    assert session.cmd_renew(argparse.Namespace(schedule=None, check_expiry=None, headed=False)) == 0


def test_cmd_setup_passes_reset(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    def fake_setup(
        start_url: str,
        reset: bool = False,
        manual: bool = False,
    ) -> None:
        seen.update(start_url=start_url, reset=reset, manual=manual)

    monkeypatch.setattr(session, 'do_setup', fake_setup)
    assert session.cmd_setup(argparse.Namespace(reset=True, manual=True)) == 0
    assert seen == {'start_url': 'https://example.awsapps.com/start/', 'reset': True, 'manual': True}


def test_cmd_status_full(
    kiro_env: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
) -> None:
    session._record_refresh_mint('refresh-A', datetime.datetime.now(datetime.UTC))
    assert session.cmd_status(argparse.Namespace(no_probe=True)) == 0


def test_cmd_status_logged_out(
    kiro_env: SimpleNamespace,
) -> None:
    write_store(kiro_env.db, None, None)
    assert session.cmd_status(argparse.Namespace(no_probe=True)) == 0


def test_cmd_status_flags_an_expired_client(
    kiro_env: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
) -> None:
    write_store(kiro_env.db, None, dict(SAMPLE_REG, client_secret_expires_at='2026-09-22T15:35:55Z'))  # noqa: S106 -- an expiry date, not a secret
    with caplog.at_level(logging.INFO):
        assert session.cmd_status(argparse.Namespace(no_probe=True)) == 0
    assert 'NOT usable: the next `renew` registers a new client' in caplog.text


def test_cmd_status_token_only_unparseable_expiry(
    kiro_env: SimpleNamespace,
) -> None:
    token = dict(SAMPLE_TOKEN, expires_at='garbage')
    write_store(kiro_env.db, token, None)
    assert session.cmd_status(argparse.Namespace(no_probe=True)) == 0


def _run_main(
    monkeypatch: pytest.MonkeyPatch,
    handler: Callable[[argparse.Namespace], int],
) -> int:
    monkeypatch.setattr(session, 'parse_args', lambda argv=None: argparse.Namespace(command='x', verbose=False))
    monkeypatch.setitem(session.COMMANDS, 'x', handler)
    return session.main()


def test_main_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _run_main(monkeypatch, lambda _a: 0) == 0


def test_main_maps_application_error_to_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _run_main(monkeypatch, _raiser(ProfileNotReadyError('setup needed'))) == 8  # noqa: PLR2004


def test_main_keyboard_interrupt_is_130(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _run_main(monkeypatch, _raiser(KeyboardInterrupt())) == 130  # noqa: PLR2004


BOOTLOADER = '--require c:/Users/x/AppData/Roaming/Code/User/workspaceStorage/ab12/ms-vscode.js-debug/bootloader.js'


def test_detach_node_debugger_strips_vscode_auto_attach(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A debugged Node driver blocks on 'Waiting for the debugger to disconnect...',
    which makes `setup` look like it hangs after the browser window is closed."""
    monkeypatch.setenv('NODE_OPTIONS', f' {BOOTLOADER} ')
    monkeypatch.setenv('VSCODE_INSPECTOR_OPTIONS', ':::{"inspectorIpc":"\\\\.\\pipe\\node-cdp"}')
    session._detach_node_debugger()
    assert 'NODE_OPTIONS' not in os.environ
    assert 'VSCODE_INSPECTOR_OPTIONS' not in os.environ


def test_detach_node_debugger_keeps_unrelated_node_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv('NODE_OPTIONS', f'--max-old-space-size=4096 {BOOTLOADER}')
    session._detach_node_debugger()
    assert os.environ['NODE_OPTIONS'] == '--max-old-space-size=4096'


def test_detach_node_debugger_handles_a_quoted_bootloader_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv('NODE_OPTIONS', '--require "C:/Program Files/ms-vscode.js-debug/bootloader.js"')
    session._detach_node_debugger()
    assert 'NODE_OPTIONS' not in os.environ


def test_detach_node_debugger_is_a_no_op_outside_vscode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv('NODE_OPTIONS', '--max-old-space-size=4096')
    monkeypatch.delenv('VSCODE_INSPECTOR_OPTIONS', raising=False)
    session._detach_node_debugger()
    assert os.environ['NODE_OPTIONS'] == '--max-old-space-size=4096'


def test_detach_node_debugger_without_node_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv('NODE_OPTIONS', raising=False)
    session._detach_node_debugger()
    assert 'NODE_OPTIONS' not in os.environ


def test_scheduler_preflight_reports_expired_profile_but_still_starts(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A dead profile is announced up front -- and the loop starts anyway, because
    the human can fix it while it polls."""
    monkeypatch.undo()  # drop the autouse stub: this test is about the preflight
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LOGIN_REQUIRED')
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'LOGIN_REQUIRED')
    monkeypatch.setattr(session, '_derive_start_url', lambda *_a: 'https://start')
    monkeypatch.setattr(session, 'run_once', _raiser(KeyboardInterrupt()))
    with caplog.at_level(logging.ERROR), pytest.raises(KeyboardInterrupt):
        session.cmd_renew(_sched_args())
    assert 'NOT logged in' in caplog.text
    assert 'kirov-session-manager setup' in caplog.text


def test_scheduler_preflight_heals_a_dead_session_silently(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A dead session is no longer an announcement that the loop is stuck: the
    scheduler logs itself in and reports a working profile."""
    monkeypatch.undo()
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LOGIN_REQUIRED')
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'LIVE')
    monkeypatch.setattr(session, '_derive_start_url', lambda *_a: 'https://start')
    monkeypatch.setattr(session, 'run_once', _raiser(KeyboardInterrupt()))
    with caplog.at_level(logging.INFO), pytest.raises(KeyboardInterrupt):
        session.cmd_renew(_sched_args())
    assert 'the dedicated profile is logged in' in caplog.text
    assert 'kirov-session-manager setup' not in caplog.text


def test_scheduler_preflight_reports_a_blocked_browser(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """`setup` is not the remedy for Conditional Access, so it must not be the advice."""
    monkeypatch.undo()
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'BLOCKED')
    monkeypatch.setattr(session, '_derive_start_url', lambda *_a: 'https://start')
    monkeypatch.setattr(session, 'run_once', _raiser(KeyboardInterrupt()))
    with caplog.at_level(logging.ERROR), pytest.raises(KeyboardInterrupt):
        session.cmd_renew(_sched_args())
    assert 'non-compliant' in caplog.text
    assert 'dsregcmd' in caplog.text


def test_scheduler_preflight_survives_a_probe_failure(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A probe that cannot run must not stop the scheduler from starting."""
    monkeypatch.undo()
    monkeypatch.setattr(session, '_derive_start_url', lambda *_a: 'https://start')
    monkeypatch.setattr(session, 'probe_profile_session', _probe_raiser(ChromeLaunchError('profile busy')))
    monkeypatch.setattr(session, 'run_once', _raiser(KeyboardInterrupt()))
    with caplog.at_level(logging.WARNING), pytest.raises(KeyboardInterrupt):
        session.cmd_renew(_sched_args())
    assert 'could not check the dedicated profile' in caplog.text


def test_status_reports_expired_sso_session(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The whole point: `status` must say a renewal would fail, not just that the
    profile directory exists."""
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LOGIN_REQUIRED')
    with caplog.at_level(logging.INFO):
        assert session.cmd_status(argparse.Namespace(no_probe=False)) == 0
    assert 'sso session' in caplog.text
    assert 'expired' in caplog.text
    # It is no longer an alarm: say that the next renewal fixes it by itself.
    assert 'silently' in caplog.text


def test_status_reports_a_blocked_browser(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'BLOCKED')
    with caplog.at_level(logging.INFO):
        assert session.cmd_status(argparse.Namespace(no_probe=False)) == 0
    assert 'BLOCKED by Conditional Access' in caplog.text


def test_status_reports_live_sso_session(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LIVE')
    with caplog.at_level(logging.INFO):
        assert session.cmd_status(argparse.Namespace(no_probe=False)) == 0
    assert 'logged in' in caplog.text


def test_status_probe_failure_is_reported_not_raised(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """`status` reports; it does not fail."""
    monkeypatch.setattr(session, 'probe_profile_session', _probe_raiser(ChromeLaunchError('profile busy')))
    with caplog.at_level(logging.INFO):
        assert session.cmd_status(argparse.Namespace(no_probe=False)) == 0
    assert 'could not check' in caplog.text


def test_status_unset_profile_needs_no_probe(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'ded_profile', kiro_env.tmp / 'missing')
    with caplog.at_level(logging.INFO):
        assert session.cmd_status(argparse.Namespace(no_probe=False)) == 0
    assert 'NOT set up' in caplog.text


def test_parse_args_status_no_probe() -> None:
    assert session.parse_args(['status', '--no-probe']).no_probe is True
    assert session.parse_args(['status']).no_probe is False


def test_ide_location_flags_override_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The IDE store's locations have flags too, mirroring --cli-db (CLI > env > default)."""
    for name in _OVERRIDABLE:
        monkeypatch.setattr(session.CONFIG, name, getattr(session.CONFIG, name))
    args = session.parse_args(
        [
            '--ide-token-file',
            r'X:\ide\kiro-auth-token.json',
            '--ide-profile-file',
            r'X:\ide\profile.json',
            '--ide-app-dir',
            r'X:\ide\app',
            'status',
        ]
    )
    session._apply_cli_overrides(args)
    assert session.CONFIG.ide_token_file == Path(r'X:\ide\kiro-auth-token.json')
    assert session.CONFIG.ide_profile_file == Path(r'X:\ide\profile.json')
    assert session.CONFIG.ide_app_dir == Path(r'X:\ide\app')


def test_scopes_are_not_configurable() -> None:
    """Each Kiro app registers a fixed scope set, so there is no flag to change it."""
    with pytest.raises(SystemExit):
        session.parse_args(['--scopes', 'a:b', 'status'])
