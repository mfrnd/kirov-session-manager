"""Store selection (the --no-<store> flags), presence detection, and the renewal loop."""

import argparse
import contextlib
import io
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from kirov_session_manager import session, stores


def test_no_flags_selects_every_store() -> None:
    assert [s.key for s in session._select_stores(argparse.Namespace())] == ['cli', 'ide']


def test_no_cli_selects_ide_only() -> None:
    selected = session._select_stores(argparse.Namespace(no_cli=True, no_ide=False))
    assert [s.key for s in selected] == ['ide']
    assert isinstance(selected[0], stores.KiroIdeStore)


def test_no_ide_selects_cli_only() -> None:
    selected = session._select_stores(argparse.Namespace(no_cli=False, no_ide=True))
    assert [s.key for s in selected] == ['cli']
    assert isinstance(selected[0], stores.KiroCliStore)


def test_there_is_one_no_flag_per_store() -> None:
    args = session.parse_args(['--no-ide', 'renew'])
    assert {key: getattr(args, session._no_store_dest(key)) for key in session._STORE_FACTORIES} == {
        'cli': False,
        'ide': True,
    }


def test_excluding_every_store_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        session.parse_args(['--no-cli', '--no-ide', 'renew'])
    assert 'every store is excluded' in capsys.readouterr().err


class _RecordingSession(stores.StoreSession):
    """A no-op StoreSession for exercising the orchestration without a real store."""

    def read_token(self) -> dict[str, Any]:
        return {}

    def read_registration(self) -> dict[str, Any]:
        return {}

    def read_profile(self) -> dict[str, str] | None:
        return None

    def write_token(self, token: dict[str, Any]) -> None: ...

    def write_registration(self, registration: dict[str, Any]) -> None: ...

    def write_profile(self, profile: dict[str, str]) -> None: ...


class _FakeStore(stores.AuthStore):
    def __init__(self, key: str, *, installed: bool = True) -> None:
        self.key = key
        self.app_label = f'Fake {key}'
        self._installed = installed

    @property
    def location(self) -> str:
        return f'fake:{self.key}'

    @property
    def install_dir(self) -> Path:
        return Path(f'/fake/{self.key}')

    def installed(self) -> bool:
        return self._installed

    @contextlib.contextmanager
    def open(self, *, read_only: bool = False) -> Iterator[stores.StoreSession]:
        yield _RecordingSession()


def test_run_once_iterates_every_installed_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def fake_cycle(_args: argparse.Namespace, sess: stores.StoreSession) -> int:
        seen.append(type(sess).__name__)
        return 0

    monkeypatch.setattr(session, '_select_stores', lambda _a: [_FakeStore('cli'), _FakeStore('ide')])
    monkeypatch.setattr(session, '_renew_cycle', fake_cycle)
    assert session.run_once(argparse.Namespace()) == 0
    assert len(seen) == 2  # both installed -> both renewed  # noqa: PLR2004


def test_run_once_skips_not_installed_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def fake_cycle(_args: argparse.Namespace, _sess: stores.StoreSession) -> int:
        seen.append('x')
        return 0

    monkeypatch.setattr(
        session,
        '_select_stores',
        lambda _a: [_FakeStore('cli', installed=True), _FakeStore('ide', installed=False)],
    )
    monkeypatch.setattr(session, '_renew_cycle', fake_cycle)
    assert session.run_once(argparse.Namespace()) == 0
    assert len(seen) == 1  # the not-installed IDE was skipped


def test_status_reports_unavailable_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # CLI app dir present but its DB file missing -> reported, not crashed.
    app_dir = tmp_path / 'Kiro-Cli'
    app_dir.mkdir()
    monkeypatch.setattr(session.CONFIG, 'cli_db', app_dir / 'data.sqlite3')
    buf = io.StringIO()
    session.log.handlers = [logging.StreamHandler(buf)]
    session.log.propagate = False
    session.log.setLevel(logging.INFO)
    session.cmd_status(argparse.Namespace(no_probe=True, no_cli=False, no_ide=True))
    assert 'store unavailable' in buf.getvalue()


def test_status_reports_not_installed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'ide_app_dir', tmp_path / 'absent')
    buf = io.StringIO()
    session.log.handlers = [logging.StreamHandler(buf)]
    session.log.propagate = False
    session.log.setLevel(logging.INFO)
    session.cmd_status(argparse.Namespace(no_probe=True, no_cli=True, no_ide=False))
    assert 'not installed' in buf.getvalue()
