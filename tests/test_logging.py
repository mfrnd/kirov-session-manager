"""Log presentation: the per-line scope tag ([ksm] / [cli] / [ide] / library name)."""

# cspell:ignore connectionpool ünïcødé
import argparse
import contextlib
import datetime
import io
import json
import logging
import sys
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from kirov_session_manager import misc, session, stores
from kirov_session_manager.exceptions import StoreError


def _record(
    name: str = 'kirov_session_manager.session',
    **extra: Any,
) -> logging.LogRecord:
    record = logging.LogRecord(name, logging.INFO, __file__, 1, 'msg', None, None)
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def _scope_of(
    record: logging.LogRecord,
) -> str:
    assert misc.ScopeFilter().filter(record) is True  # annotates, never drops
    return str(record.scope)  # type: ignore[attr-defined]


def test_own_lines_default_to_the_engine_scope() -> None:
    assert _scope_of(_record()) == misc.ENGINE_SCOPE == 'ksm'


def test_log_scope_tags_and_restores_on_exit_and_on_error() -> None:
    with misc.log_scope('cli'):
        assert _scope_of(_record()) == 'cli'
        with misc.log_scope('ide'):
            assert _scope_of(_record()) == 'ide'
        assert _scope_of(_record()) == 'cli'  # nesting restores the outer scope
    with pytest.raises(RuntimeError), misc.log_scope('ide'):
        raise RuntimeError('boom')
    assert _scope_of(_record()) == 'ksm'  # restored even though the block raised


def test_third_party_lines_carry_their_library_name() -> None:
    with misc.log_scope('cli'):  # a store's pass does not claim library output
        assert _scope_of(_record('botocore.endpoint')) == 'botocore'
        assert _scope_of(_record('urllib3.connectionpool')) == 'urllib3'


def test_an_explicit_scope_is_kept() -> None:
    assert _scope_of(_record(scope='custom')) == 'custom'


def test_python_dash_m_main_module_counts_as_our_own() -> None:
    # Under `python -m kirov_session_manager.session` the module logs as __main__.
    with misc.log_scope('ide'):
        assert _scope_of(_record('__main__')) == 'ide'


def test_configure_logging_puts_the_tag_between_level_and_message() -> None:
    root = logging.getLogger()
    old_handlers, old_level = root.handlers[:], root.level
    root.handlers = []  # basicConfig is a no-op while handlers exist (pytest adds one)
    try:
        misc.configure_logging(verbose=False)
        handler = root.handlers[0]
        assert any(isinstance(f, misc.ScopeFilter) for f in handler.filters)
        assert handler.formatter is not None
        assert handler.formatter._fmt == '%(asctime)s %(levelname)-7s [%(scope)s] %(message)s'
    finally:
        root.handlers, root.level = old_handlers, old_level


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
        self.app_label = f'Kiro {key.upper()}'
        self._installed = installed

    @property
    def location(self) -> str:
        return f'loc-{self.key}'

    @property
    def install_dir(self) -> Path:
        return Path(f'dir-{self.key}')

    def installed(self) -> bool:
        return self._installed

    @contextlib.contextmanager
    def open(self, *, read_only: bool = False) -> Iterator[stores.StoreSession]:
        yield _NullSession()


@pytest.fixture
def tagged_log() -> Iterator[io.StringIO]:
    """Capture session.log as ``[scope] message`` lines, the way the console shows them."""
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.addFilter(misc.ScopeFilter())
    handler.setFormatter(logging.Formatter('[%(scope)s] %(message)s'))
    saved = (session.log.handlers[:], session.log.propagate, session.log.level)
    session.log.handlers, session.log.propagate = [handler], False
    session.log.setLevel(logging.INFO)
    try:
        yield buf
    finally:
        session.log.handlers, session.log.propagate = saved[0], saved[1]
        session.log.setLevel(saved[2])


def test_run_once_tags_every_line_of_a_store_pass_with_that_store(
    monkeypatch: pytest.MonkeyPatch,
    tagged_log: io.StringIO,
) -> None:
    monkeypatch.setattr(session, '_select_stores', lambda _a: [_Store('cli'), _Store('ide', installed=False)])

    def cycle(_args: argparse.Namespace, _sess: stores.StoreSession) -> int:
        session.log.info('deep inside the shared engine')  # e.g. the device or PKCE flow
        return 0

    monkeypatch.setattr(session, '_renew_cycle', cycle)
    assert session.run_once(argparse.Namespace()) == 0
    lines = tagged_log.getvalue().splitlines()
    assert lines == [
        '[cli] Kiro CLI: installed; store at loc-cli',
        '[cli] deep inside the shared engine',
        '[ide] Kiro IDE: not installed (dir-ide not found) -- skipping',
    ]


def test_lines_outside_a_store_pass_are_engine_lines(
    monkeypatch: pytest.MonkeyPatch,
    tagged_log: io.StringIO,
) -> None:
    monkeypatch.setattr(session, '_select_stores', lambda _a: [_Store('cli', installed=False)])
    assert session.run_once(argparse.Namespace()) == StoreError.code
    assert tagged_log.getvalue().splitlines()[-1].startswith('[ksm] no Kiro store could be renewed')


def test_status_sections_are_tagged_per_store(
    monkeypatch: pytest.MonkeyPatch,
    tagged_log: io.StringIO,
) -> None:
    monkeypatch.setattr(
        session, '_select_stores', lambda _a: [_Store('cli', installed=False), _Store('ide', installed=False)]
    )
    session.cmd_status(argparse.Namespace(no_probe=True))
    assert tagged_log.getvalue().splitlines() == [
        '[cli] Kiro CLI: not installed (dir-cli not found) -- skipping',
        '[ksm] ',  # the blank separator between sections belongs to no store
        '[ide] Kiro IDE: not installed (dir-ide not found) -- skipping',
    ]


# --- color ---------------------------------------------------------------------------


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def _format(
    formatter: logging.Formatter,
    level: int = logging.INFO,
    scope: str = 'cli',
) -> str:
    record = logging.makeLogRecord(
        {
            'name': 'kirov_session_manager.session',
            'levelno': level,
            'levelname': logging.getLevelName(level),
            'msg': 'hello',
            'scope': scope,
        }
    )
    return formatter.format(record)


def test_color_formatter_colors_level_and_scope_but_not_the_message() -> None:
    fmt = misc.ColorFormatter('%(levelname)-7s [%(scope)s] %(message)s')
    line = _format(fmt, logging.WARNING, 'ide')
    assert line == '\x1b[93mWARNING\x1b[0m [\x1b[95mide\x1b[0m] hello'
    # INFO keeps a plain level but is padded like the plain formatter, so columns align.
    assert _format(fmt, logging.INFO, 'cli') == 'INFO    [\x1b[96mcli\x1b[0m] hello'
    assert _format(fmt, logging.INFO, 'ksm') == 'INFO    [\x1b[92mksm\x1b[0m] hello'
    # Lines that need no emphasis keep the terminal's default foreground (no escape code).
    assert _format(fmt, logging.INFO, 'botocore') == 'INFO    [botocore] hello'
    assert _format(fmt, logging.DEBUG, 'cli') == 'DEBUG   [\x1b[96mcli\x1b[0m] hello'


def test_palette_is_readable_on_a_black_background() -> None:
    # The default Windows consoles are black: only bright foregrounds (90-97), never the
    # normal blue/magenta range (30-37) or "dim" (2), which are near-unreadable there.
    for code in [*misc._LEVEL_COLORS.values(), *misc._SCOPE_COLORS.values()]:
        params = code.removeprefix('\x1b[').removesuffix('m').split(';')
        colors = [p for p in params if p != '1']  # bold is fine
        assert colors and all(90 <= int(p) <= 97 for p in colors), code  # noqa: PLR2004


def test_color_formatter_leaves_the_record_untouched() -> None:
    record = logging.makeLogRecord(
        {
            'name': 'kirov_session_manager.session',
            'levelno': logging.ERROR,
            'levelname': 'ERROR',
            'msg': 'x',
            'scope': 'cli',
        }
    )
    misc.ColorFormatter('%(levelname)s [%(scope)s] %(message)s').format(record)
    assert (record.levelname, getattr(record, 'scope', None)) == ('ERROR', 'cli')  # other handlers see plain values


def test_color_only_on_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv('NO_COLOR', raising=False)
    monkeypatch.delenv('TERM', raising=False)
    monkeypatch.setattr(misc, '_enable_windows_ansi', lambda: True)
    assert misc.stream_supports_color(_Tty()) is True
    assert misc.stream_supports_color(io.StringIO()) is False  # a pipe / file / capture
    assert misc.stream_supports_color(object()) is False  # no isatty at all


@pytest.mark.parametrize(('var', 'value'), [('NO_COLOR', '1'), ('TERM', 'dumb')])
def test_no_color_conventions_switch_color_off(
    monkeypatch: pytest.MonkeyPatch,
    var: str,
    value: str,
) -> None:
    monkeypatch.setattr(misc, '_enable_windows_ansi', lambda: True)
    monkeypatch.setenv(var, value)
    assert misc.stream_supports_color(_Tty()) is False


def test_a_console_without_ansi_support_gets_no_color(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv('NO_COLOR', raising=False)
    monkeypatch.setattr(misc, '_enable_windows_ansi', lambda: False)
    assert misc.stream_supports_color(_Tty()) is False


def _configured_formatter(
    monkeypatch: pytest.MonkeyPatch,
    *,
    color: str,
    tty: bool,
) -> logging.Formatter | None:
    monkeypatch.setattr(misc, 'stream_supports_color', lambda _s: tty)
    monkeypatch.setattr(misc, '_enable_windows_ansi', lambda: True)
    root = logging.getLogger()
    old_handlers, old_level = root.handlers[:], root.level
    root.handlers = []
    try:
        misc.configure_logging(verbose=False, color=color)
        return root.handlers[0].formatter
    finally:
        root.handlers, root.level = old_handlers, old_level


@pytest.mark.parametrize(
    ('mode', 'tty', 'colored'),
    [
        ('auto', True, True),  # interactive terminal
        ('auto', False, False),  # pipe / file / log collector
        ('always', False, True),  # forced, e.g. `| less -R`
        ('always', True, True),
        ('never', True, False),
        ('never', False, False),
    ],
)
def test_color_modes(monkeypatch: pytest.MonkeyPatch, mode: str, tty: bool, colored: bool) -> None:
    formatter = _configured_formatter(monkeypatch, color=mode, tty=tty)
    assert isinstance(formatter, misc.ColorFormatter) is colored


def test_color_always_wins_over_no_color(monkeypatch: pytest.MonkeyPatch) -> None:
    # An explicit request beats the NO_COLOR default (the git / ripgrep convention).
    monkeypatch.setenv('NO_COLOR', '1')
    monkeypatch.setattr(misc, '_enable_windows_ansi', lambda: True)
    assert misc.use_color('always', io.StringIO()) is True
    assert misc.use_color('auto', _Tty()) is False


def test_unknown_color_mode_is_rejected() -> None:
    with pytest.raises(ValueError, match='unknown color mode'):
        misc.use_color('sometimes', io.StringIO())


@pytest.mark.parametrize(
    ('argv', 'expected'),
    [
        (['status'], 'auto'),
        (['--color', 'never', 'status'], 'never'),
        (['status', '--color', 'always'], 'always'),  # like -v: after the subcommand too
        (['--color=never', 'status', '--color=always'], 'always'),  # the later one wins
    ],
)
def test_color_flag_works_before_or_after_the_subcommand(argv: list[str], expected: str) -> None:
    assert session.parse_args(argv).color == expected


@pytest.mark.parametrize('argv', [['--color', 'sometimes', 'status'], ['--no-color', 'status']])
def test_color_flag_rejects_unknown_values_and_the_old_spelling(argv: list[str]) -> None:
    with pytest.raises(SystemExit):
        session.parse_args(argv)


class _FakeKernel32:
    """Stands in for ``ctypes.windll.kernel32``'s console-mode calls."""

    def __init__(self, mode: int | None, set_ok: bool = True) -> None:
        self.mode = mode  # None: not a console (GetConsoleMode fails)
        self.set_ok = set_ok
        self.set_calls: list[int] = []

    def GetStdHandle(self, _which: int) -> int:
        return 7

    def GetConsoleMode(self, _handle: int, ref: Any) -> int:
        if self.mode is None:
            return 0
        ref._obj.value = self.mode
        return 1

    def SetConsoleMode(self, _handle: int, mode: int) -> int:
        self.set_calls.append(mode)
        return int(self.set_ok)


@pytest.mark.skipif(sys.platform != 'win32', reason='Windows console API')
@pytest.mark.parametrize(
    ('mode', 'set_ok', 'expected', 'set_calls'),
    [
        (None, True, False, []),  # stderr is not a console
        (0x0007, True, True, []),  # ANSI already on (e.g. Windows Terminal): nothing to change
        (0x0003, True, True, [0x0007]),  # classic console: switched on
        (0x0003, False, False, [0x0007]),  # console refuses: no color
    ],
)
def test_windows_console_ansi_is_enabled_or_color_is_skipped(
    monkeypatch: pytest.MonkeyPatch,
    mode: int | None,
    set_ok: bool,
    expected: bool,
    set_calls: list[int],
) -> None:
    import ctypes  # noqa: PLC0415

    fake = _FakeKernel32(mode, set_ok)
    monkeypatch.setattr(ctypes, 'windll', types.SimpleNamespace(kernel32=fake))
    assert misc._enable_windows_ansi() is expected
    assert fake.set_calls == set_calls


@pytest.mark.skipif(sys.platform == 'win32', reason='non-Windows terminals need no console mode')
def test_ansi_needs_no_setup_off_windows() -> None:
    assert misc._enable_windows_ansi() is True


# --- JSON lines -------------------------------------------------------------------------


def test_json_formatter_emits_one_parseable_object_per_record() -> None:
    record = logging.makeLogRecord(
        {
            'name': 'kirov_session_manager.session',
            'levelno': logging.WARNING,
            'levelname': 'WARNING',
            'msg': 'Kiro IDE: %s -- ünïcødé stays readable',
            'args': ('locked',),
            'scope': 'ide',
        }
    )
    line = misc.JsonFormatter().format(record)
    assert '\n' not in line
    assert '\x1b' not in line  # never any color codes
    entry = json.loads(line)
    assert entry == {
        'ts': entry['ts'],
        'level': 'WARNING',
        'scope': 'ide',
        'logger': 'kirov_session_manager.session',
        'msg': 'Kiro IDE: locked -- ünïcødé stays readable',
    }
    assert datetime.datetime.fromisoformat(entry['ts']).tzinfo is not None  # ISO 8601 with offset
    assert 'ünïcødé' in line  # ensure_ascii=False


def _boom() -> None:
    raise ValueError('boom')


def test_json_formatter_includes_the_traceback_and_stack() -> None:
    try:
        _boom()
    except ValueError:
        record = logging.makeLogRecord(
            {
                'name': 'x',
                'levelno': logging.ERROR,
                'levelname': 'ERROR',
                'msg': 'failed',
                'exc_info': sys.exc_info(),
                'stack_info': 'Stack (most recent call last):\n  frame',
            }
        )
    entry = json.loads(misc.JsonFormatter().format(record))
    assert entry['scope'] == 'ksm'  # no scope stamped: the engine default
    assert 'ValueError: boom' in entry['exc']
    assert entry['stack'].endswith('frame')


def test_json_output_wins_over_color_even_on_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(misc, 'stream_supports_color', lambda _s: True)
    root = logging.getLogger()
    old_handlers, old_level = root.handlers[:], root.level
    root.handlers = []
    try:
        misc.configure_logging(verbose=False, color='always', json_output=True)
        handler = root.handlers[0]
        assert isinstance(handler.formatter, misc.JsonFormatter)
        assert any(isinstance(f, misc.ScopeFilter) for f in handler.filters)  # the scope still lands in JSON
    finally:
        root.handlers, root.level = old_handlers, old_level


@pytest.mark.parametrize('argv', [['--log-json', 'renew'], ['renew', '--log-json']])
def test_log_json_flag_works_before_or_after_the_subcommand(argv: list[str]) -> None:
    assert session.parse_args(argv).log_json is True
    assert session.parse_args(['renew']).log_json is False
