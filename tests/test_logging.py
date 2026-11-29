"""Log presentation: the per-line scope tag ([ksm] / [cli] / [ide] / library name)."""

import argparse
import contextlib
import io
import logging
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
