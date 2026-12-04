"""Shared fixtures: a temp auth store, temp sidecar state, an established fake
Chrome profile, and a scriptable fake Playwright layer (session.py imports
playwright lazily, so injecting `sys.modules['playwright.sync_api']` is enough)."""

from __future__ import annotations

import json
import sqlite3
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from kirov_session_manager import session, stores, wsl

SAMPLE_TOKEN: dict[str, Any] = {
    'access_token': 'access-A',
    'refresh_token': 'refresh-A',
    'expires_at': '2026-07-23T09:00:00+00:00',
    'oauth_flow': 'Pkce',
    'region': 'eu-central-1',
    'scopes': ['codewhisperer:completions'],
    'start_url': 'https://example.awsapps.com/start/',
}
SAMPLE_REG: dict[str, Any] = {
    'client_id': 'client-id-A',
    'client_secret': 'client-secret-A',
    'client_secret_expires_at': '2030-10-19T14:08:21Z',  # a usable client: not expired
    'oauth_flow': 'Pkce',
    'region': 'eu-central-1',
    'scopes': ['codewhisperer:completions'],
}


SAMPLE_PROFILE = {'arn': 'arn:aws:codewhisperer:eu-central-1:111:profile/AAA', 'profile_name': 'SampleProfile'}


@pytest.fixture(autouse=True)
def _no_real_wsl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Never let a test reach the host's real WSL: ``wsl.exe`` reads as absent, so the
    ``wsl-cli`` store (registered on Windows) skips as "WSL is not installed". Tests of
    the store and the bridge patch `wsl` explicitly."""
    monkeypatch.setattr(wsl, 'wsl_exe', lambda: None)
    monkeypatch.setattr(wsl, 'default_distro', lambda: '')


def write_store(
    db: Path,
    token: dict[str, Any] | None,
    reg: dict[str, Any] | None,
    profile: dict[str, str] | None = SAMPLE_PROFILE,
) -> None:
    con = sqlite3.connect(db)
    con.execute('CREATE TABLE IF NOT EXISTS auth_kv(key TEXT PRIMARY KEY, value TEXT)')
    con.execute('CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value)')
    con.execute('DELETE FROM auth_kv')
    con.execute('DELETE FROM state')
    if token is not None:
        con.execute('INSERT INTO auth_kv(key, value) VALUES(?, ?)', (stores.TOKEN_KEY, json.dumps(token)))
    if reg is not None:
        con.execute('INSERT INTO auth_kv(key, value) VALUES(?, ?)', (stores.REG_KEY, json.dumps(reg)))
    if profile is not None:
        con.execute('INSERT INTO state(key, value) VALUES(?, ?)', (stores.PROFILE_KEY, json.dumps(profile)))
    con.commit()
    con.close()


@pytest.fixture
def kiro_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> SimpleNamespace:
    """Redirect every filesystem touch point of session.py into tmp_path."""
    db = tmp_path / 'data.sqlite3'
    write_store(db, dict(SAMPLE_TOKEN), dict(SAMPLE_REG))
    profile = tmp_path / 'chrome-profile'
    profile.mkdir()
    (profile / 'Default').mkdir()  # non-empty => "established"
    monkeypatch.setattr(session.CONFIG, 'cli_db', db)
    monkeypatch.setattr(session.CONFIG, 'state_file', tmp_path / 'refresh-state.json')
    monkeypatch.setattr(session.CONFIG, 'ded_profile', profile)
    monkeypatch.setattr(session.CONFIG, 'debug_shot', tmp_path / 'debug.png')
    monkeypatch.setattr(session.CONFIG, 'region', 'eu-central-1')
    monkeypatch.setattr(session.CONFIG, 'start_url', 'https://example.awsapps.com/start/')
    # Keep the IDE store (selected by default now) pointed at absent tmp locations so
    # default 'both' operations stay isolated: ide_app_dir is missing -> the IDE reads
    # as "not installed" and is skipped, so CLI-focused tests stay single-store.
    monkeypatch.setattr(session.CONFIG, 'ide_token_file', tmp_path / 'ide' / 'cache' / 'kiro-auth-token.json')
    monkeypatch.setattr(session.CONFIG, 'ide_profile_file', tmp_path / 'ide' / 'profile.json')
    monkeypatch.setattr(session.CONFIG, 'ide_app_dir', tmp_path / 'ide-app-absent')
    return SimpleNamespace(db=db, profile=profile, state=tmp_path / 'refresh-state.json', tmp=tmp_path)


class FakePWError(Exception):
    """Stands in for playwright.sync_api.Error."""


class TargetClosedError(FakePWError):
    """Stands in for Playwright's TargetClosedError.

    The NAME matters: `session._browser_closed` identifies a vanished target by
    class name (Playwright only exports the real class from a private module), so
    a stand-in that is merely a subclass would not exercise the same branch.
    """


class FakeElement:
    def __init__(
        self,
        name: str,
        on_click: Callable[[], None] | None = None,
        blocked_by: Callable[[], bool] | None = None,
    ) -> None:
        self.name = name
        self.on_click = on_click
        self.blocked_by = blocked_by  # models an overlay intercepting the click

    def is_visible(
        self,
    ) -> bool:
        return True

    def inner_text(
        self,
    ) -> str:
        return self.name

    def get_attribute(
        self,
        _key: str,
    ) -> str | None:
        return None

    def click(
        self,
        timeout: float | None = None,
    ) -> None:
        if self.blocked_by is not None and self.blocked_by():
            raise FakePWError('subtree intercepts pointer events')
        if self.on_click:
            self.on_click()


class FakePage:
    """Scriptable consent/login page. Tests set the fields they need."""

    #: The page-state knobs a `script` entry may set. Each models a view or marker the
    #: real pages carry (see session.py's APPROVE_SELECTORS / SUCCESS_SELECTOR /
    #: PORTAL_MARKER_SELECTOR), so tests say WHICH view is showing rather than which
    #: label it renders.
    STATE_KNOBS: ClassVar[tuple[str, ...]] = (
        'user_code_view',
        'consent_view',
        'stray_primary_button',
        'success',
        'portal',
        'login_input',
    )

    def __init__(
        self,
    ) -> None:
        # Every view of the live sign-in app is served on this one route.
        self.url = 'https://eu-central-1.signin.aws/platform/d-0000000000/login'
        self.user_code_view = False  # device flow: the device-code view and its confirm button
        self.consent_view = False  # PKCE flow: the consent view and its allow-access button
        # A primary button OUTSIDE the device-code view: the sign-in app tags every view's
        # primary action `test-primary-button`, so only a lookup scoped to the device-code
        # view is guaranteed to mean "confirm the user code".
        self.stray_primary_button = False
        self.stray_clicked = False  # set if that stray button was ever clicked
        self.success = False  # the 'request approved' marker is visible
        self.portal = False  # the AWS access portal's own markup -> the session is live
        self.login_input = False  # a sign-in form field -> the session is gone
        # `window.$Config.iErrorCode` on a Microsoft Entra error page (None: not one).
        self.entra_error_code: int | None = None
        self.evaluate_raises = False  # page mid-navigation: every evaluate() raises
        self.on_approve: Callable[[], None] | None = None  # extra effect of an approve click
        self.goto_error: bool | str = False
        self.on_goto: Callable[[str], None] | None = None
        self.cookie_banner = False  # AWS awsccc overlay present -> intercepts clicks
        self.cookie_accept_missing = False  # banner up but no accept button -> evaluate() fallback
        self.wait_raises_after: int | None = None  # nth wait_for_timeout call raises (window closed)
        # Chrome's extension-registry verdict for the SSO extension, as
        # `chrome://extensions-internals/` would report it. A list is consumed one
        # entry per read (modeling an extension that becomes usable over time); the
        # last entry sticks.
        self.extension_states: list[str] = ['ENABLED']
        self.extension_reads = 0
        # Optional redirect script: each wait_for_timeout pops the next dict and
        # applies its url + any STATE_DEFAULTS knob to self (models a page that
        # navigates over time). The last entry sticks. None -> static page.
        self.script: list[dict[str, Any]] | None = None
        self.context_closed = False  # set by FakeContext.close (lets tests assert cleanup)
        self._waits = 0

    def goto(
        self,
        url: str,
        wait_until: str | None = None,
    ) -> None:
        if self.goto_error == 'closed':
            raise TargetClosedError('Target page, context or browser has been closed')
        if self.goto_error:
            raise FakePWError('boom on goto')
        self.url = url
        if self.on_goto:
            self.on_goto(url)

    def wait_for_timeout(
        self,
        _ms: float,
    ) -> None:
        self._waits += 1
        if self.wait_raises_after is not None and self._waits > self.wait_raises_after:
            raise FakePWError('window closed')
        if self.script:
            state = self.script.pop(0) if len(self.script) > 1 else self.script[0]
            self.url = str(state.get('url', self.url))
            for knob in self.STATE_KNOBS:
                setattr(self, knob, bool(state.get(knob, getattr(self, knob))))

    def query_selector_all(
        self,
        _sel: str,
    ) -> list[FakeElement]:
        return []

    #: Which page knob each markup selector session.py asks for maps to. The sign-in
    #: app's generic primary button is NOT in here: whether a lookup finds it depends
    #: on its scope, which `_primary_button` models.
    SELECTOR_KNOBS: ClassVar[tuple[tuple[str, str], ...]] = (
        ('input[type=email]', 'login_input'),
        ('allow-access-button', 'consent_view'),
        ('consent-success-component', 'success'),
        ('portal-header', 'portal'),
    )

    def query_selector(
        self,
        sel: str,
    ) -> FakeElement | None:
        if 'awsccc' in sel:  # the cookie-banner accept button
            return self._cookie_accept_button()
        if 'test-primary-button' in sel:
            return self._primary_button(scoped='query-param-user-code' in sel)
        for marker, knob in self.SELECTOR_KNOBS:
            if marker in sel:
                if not getattr(self, knob):
                    return None
                if knob == 'consent_view':
                    return FakeElement('allow access', on_click=self._approve, blocked_by=lambda: self.cookie_banner)
                return FakeElement(knob)
        return None

    def _cookie_accept_button(
        self,
    ) -> FakeElement | None:
        if self.cookie_banner and not self.cookie_accept_missing:
            return FakeElement('accept', on_click=self._accept_cookies)
        return None

    def _primary_button(
        self,
        scoped: bool,
    ) -> FakeElement | None:
        """The sign-in app's generic primary button (`test-primary-button`).

        :param scoped: The lookup is confined to the device-code view's container.
            Unscoped, it also finds a primary button on any other view.
        """
        if self.stray_primary_button and not scoped:
            return FakeElement('stray primary button', on_click=self._click_stray)
        if self.user_code_view:
            return FakeElement('confirm the user code', on_click=self._approve, blocked_by=lambda: self.cookie_banner)
        return None

    def inner_text(
        self,
        _sel: str,
    ) -> str:
        """Stands in for the JSON that `chrome://extensions-internals/` renders."""
        self.extension_reads += 1
        state = self.extension_states.pop(0) if len(self.extension_states) > 1 else self.extension_states[0]
        if state == 'ABSENT':
            return json.dumps([])
        reasons = ['DISABLE_CORRUPTED'] if state == 'CORRUPTED' else ([] if state == 'ENABLED' else ['DISABLE_RELOAD'])
        return json.dumps(
            [
                {
                    'id': session.SSO_EXTENSION_ID,
                    'registry_status': 'ENABLED' if state == 'ENABLED' else 'DISABLED',
                    'disable_reasons': reasons,
                }
            ]
        )

    def evaluate(
        self,
        script: str,
    ) -> object:
        if self.evaluate_raises:
            raise FakePWError('Execution context was destroyed, most likely because of a navigation')
        if '$Config' in script:  # the Entra error-code read in _device_compliance_refused
            return self.entra_error_code
        # Models the overlay-removal fallback in _dismiss_cookie_banner.
        if self.cookie_banner:
            self.cookie_banner = False
            return True
        return False

    def _accept_cookies(
        self,
    ) -> None:
        self.cookie_banner = False

    def _click_stray(
        self,
    ) -> None:
        self.stray_clicked = True

    def screenshot(
        self,
        path: str,
    ) -> None:
        Path(path).write_bytes(b'png')

    def _approve(
        self,
    ) -> None:
        self.success = True
        if self.on_approve:
            self.on_approve()


class FakeContext:
    def __init__(
        self,
        page: FakePage,
    ) -> None:
        self.pages = [page]
        self.closed = False

    def new_page(
        self,
    ) -> FakePage:
        return self.pages[0]

    def close(
        self,
    ) -> None:
        self.closed = True
        for page in self.pages:
            page.context_closed = True


class FakePlaywright:
    def __init__(
        self,
        page: FakePage,
        launch_error: bool | str = False,
    ) -> None:
        self._page = page
        self._launch_error = launch_error
        self.chromium = self

    def launch_persistent_context(self, **_kw: Any) -> FakeContext:
        if self._launch_error == 'closed':
            raise TargetClosedError('Target page, context or browser has been closed')
        if self._launch_error == 'not-installed':
            raise FakePWError(
                "Chromium distribution 'chrome' is not found at /opt/google/chrome/chrome\n"
                'Run "playwright install chrome"'
            )
        if self._launch_error:
            raise FakePWError('profile is locked')
        return FakeContext(self._page)

    # context-manager protocol for `with sync_playwright() as p:`
    def __enter__(
        self,
    ) -> FakePlaywright:
        return self

    def __exit__(
        self,
        *exc: object,
    ) -> None:
        return None


@pytest.fixture
def fake_browser(
    monkeypatch: pytest.MonkeyPatch,
) -> SimpleNamespace:
    """Inject a fake playwright.sync_api; returns the scriptable page + a knob
    for launch failures."""
    page = FakePage()
    control = SimpleNamespace(page=page, launch_error=False)

    def sync_playwright() -> FakePlaywright:
        return FakePlaywright(page, launch_error=control.launch_error)

    fake_module = SimpleNamespace(sync_playwright=sync_playwright, Error=FakePWError)
    monkeypatch.setitem(sys.modules, 'playwright.sync_api', fake_module)
    # make the browser-flow deadlines snappy
    monkeypatch.setattr(session.CONFIG, 'consent_wait_timeout_seconds', 0.05)
    monkeypatch.setattr(session.CONFIG, 'session_probe_timeout_seconds', 0.05)
    monkeypatch.setattr(session.CONFIG, 'pkce_auth_timeout_seconds', 0.2)
    monkeypatch.setattr(session.CONFIG, 'setup_timeout_seconds', 0.05)
    monkeypatch.setattr(session.CONFIG, 'sso_extension_timeout_seconds', 0.05)
    monkeypatch.setattr(session.CONFIG, 'silent_login_timeout_seconds', 0.05)
    monkeypatch.setattr(session.CONFIG, 'extension_poll_ms', 1)
    # The fake browser has no extension machinery, and reading the real machine's
    # Chrome policy would make these tests host-dependent; tests that care about the
    # force-install wait opt back in explicitly.
    monkeypatch.setattr(session, '_sso_extension_forced', lambda: False)
    return control


@pytest.fixture
def profile_live(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stub the renew preflight's session probe to "logged in".

    Every renewal now preflights the dedicated profile, so a test that exercises the
    pipeline past that point has to say which side of the check it is on.
    """
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LIVE')


@pytest.fixture
def silent_login(
    monkeypatch: pytest.MonkeyPatch,
) -> Callable[[str], list[bool]]:
    """Stub `attempt_silent_login` to a fixed verdict; returns a call recorder.

    Tests that reach the preflight with a dead session have to say whether the
    device can vouch for itself, which is what decides between "healed silently" and
    "this needs a human".
    """

    def _stub(
        verdict: str,
    ) -> list[bool]:
        calls: list[bool] = []

        def fake(
            _start_url: str,
            headless: bool = True,
        ) -> str:
            calls.append(headless)
            return verdict

        monkeypatch.setattr(session, 'attempt_silent_login', fake)
        return calls

    return _stub
