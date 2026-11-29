"""Browser-driven flows against the scriptable fake Playwright layer: the silent
PRT-backed login, setup, device-flow consent approval, and the PKCE authorize round
trip."""

import logging
import re
import shutil
import urllib.parse
import urllib.request
from types import SimpleNamespace
from typing import Any

import pytest
from test_oidc import FakeOIDC

from kirov_session_manager import session
from kirov_session_manager.exceptions import (
    BrowserClosedError,
    BrowserNotInstalledError,
    ChromeLaunchError,
    ProfileNotReadyError,
    ProfileWipeError,
    SetupTimeoutError,
    TokenError,
)


def _never_called(*_a: object, **_k: object) -> str:
    """Stand-in for a call the test asserts does NOT happen."""
    msg = 'this must not be called'
    raise AssertionError(msg)


def test_approve_approved_after_clicking(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
) -> None:
    fake_browser.page.user_code_view = True
    with caplog.at_level(logging.INFO):
        assert session.approve_in_dedicated('https://consent', headless=True) == 'APPROVED'
    # The log names the action, not the attribute that happened to match.
    assert 'clicked the approve control: confirm the user code' in caplog.text


def test_every_approve_selector_is_modelled_by_the_fake_page(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    """Keeps the fake page honest about production's selector list.

    Without this, adding a selector to `APPROVE_SELECTORS` that the fake does not
    recognize leaves every consent test passing against a page that never offers the
    new control -- i.e. green tests for a walker that cannot click anything.
    """
    page = fake_browser.page
    page.user_code_view = True
    page.consent_view = True
    for intent, selector in session.APPROVE_SELECTORS:
        assert page.query_selector(selector) is not None, f'fake page does not model {intent!r}: {selector}'


def test_approve_selectors_are_test_ids_only() -> None:
    """Every approve control is found by the pages' own test ids and nothing else: no
    text or role engine (`text=`, `:has-text()`, `role=`), which would match the
    rendered labels and so depend on the user's display language."""
    test_ids_only = re.compile(r'\[data-testid="[a-z-]+"\]( \[data-testid="[a-z-]+"\])*')
    for intent, selector in session.APPROVE_SELECTORS:
        assert test_ids_only.fullmatch(selector), f'{intent!r} is not a test-id selector: {selector}'


def test_approve_never_clicks_a_primary_button_outside_the_device_code_view(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    """`test-primary-button` is the sign-in app's generic id for any view's primary
    action, and every view is served on the same route -- so a primary button that is
    not inside the device-code view must never be taken for "confirm the user code"."""
    page = fake_browser.page
    page.stray_primary_button = True
    assert session.approve_in_dedicated('https://consent', headless=True) == 'UNKNOWN'
    assert page.stray_clicked is False


def test_approve_sign_in_form_wins_over_an_approve_control(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    """A visible sign-in form is conclusive even next to an approve control: the
    second line of defense behind the scoped selector, so the walker can never click
    through a sign-in and report a bogus approval."""
    fake_browser.page.login_input = True
    fake_browser.page.user_code_view = True
    assert session.approve_in_dedicated('https://consent', headless=True) == 'LOGIN_REQUIRED'
    assert fake_browser.page.success is False  # nothing was clicked


def test_approve_immediate_success_page(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    fake_browser.page.success = True
    assert session.approve_in_dedicated('https://consent', headless=True) == 'APPROVED'


def test_approve_login_form_detected(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    fake_browser.page.login_input = True
    assert session.approve_in_dedicated('https://consent', headless=True) == 'LOGIN_REQUIRED'


def test_approve_login_url_without_form_is_ignored(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    # A sign-in URL with NO visible form is a transient redirect, not a logout:
    # we must NOT bail. With no consent button ever appearing, it ends as UNKNOWN.
    fake_browser.page.on_goto = lambda _u: setattr(fake_browser.page, 'url', 'https://x.awsapps.com/start/#/login')
    assert session.approve_in_dedicated('https://consent', headless=True) == 'UNKNOWN'


def test_approve_dismisses_cookie_banner_then_clicks(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    # AWS's cookie-consent overlay intercepts the consent click (the fake blocks
    # the click while cookie_banner is up). The flow must dismiss it first, then
    # click through to APPROVED.
    page = fake_browser.page
    page.cookie_banner = True
    page.user_code_view = True
    assert session.approve_in_dedicated('https://consent', headless=True) == 'APPROVED'
    assert page.cookie_banner is False  # was dismissed


def test_approve_removes_cookie_overlay_when_accept_button_missing(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    # Fallback path: banner up but no accept button found -> the overlay is removed
    # via evaluate() so the click can land.
    page = fake_browser.page
    page.cookie_banner = True
    page.cookie_accept_missing = True  # no accept button -> _dismiss falls back to evaluate()
    page.user_code_view = True
    assert session.approve_in_dedicated('https://consent', headless=True) == 'APPROVED'
    assert page.cookie_banner is False  # removed by the evaluate() fallback


def test_approve_transient_login_redirect_then_consent(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    # Regression: SSO re-auth (only the access-portal cookie cleared) bounces through
    # sign-in urls before the consent page settles, WITHOUT ever rendering a form.
    # Detection keys on the visible form, so the redirect never trips LOGIN_REQUIRED
    # and the consent button wins once the page settles.
    page = fake_browser.page
    page.on_goto = lambda _u: setattr(
        page,
        'url',
        'https://example.awsapps.com/start/#/signin',
    )  # login-ish url, no form
    page.script = [
        {'url': 'https://idp.corp.example/adfs/ls'},  # redirecting
        {'url': 'https://eu-central-1.signin.aws/platform/d-0000000000/login', 'user_code_view': True},  # settled
    ]
    assert session.approve_in_dedicated('https://consent', headless=True) == 'APPROVED'


def test_approve_unknown_saves_screenshot(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    assert session.approve_in_dedicated('https://consent', headless=True) == 'UNKNOWN'
    assert session.CONFIG.debug_shot.exists()


def test_approve_accepts_a_fresh_profile(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A profile that does not exist yet is created and used: the silent login
    establishes its session on the way, so there is nothing to send a human to."""
    fresh = kiro_env.tmp / 'missing'
    monkeypatch.setattr(session.CONFIG, 'ded_profile', fresh)
    fake_browser.page.user_code_view = True
    assert session.approve_in_dedicated('https://consent', headless=True) == 'APPROVED'
    assert fresh.is_dir()


def test_approve_launch_failure_is_chrome_error(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    fake_browser.launch_error = True
    with pytest.raises(ChromeLaunchError):
        session.approve_in_dedicated('https://consent', headless=True)


def test_approve_goto_failure_wraps_to_token_error(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    fake_browser.page.goto_error = True
    with pytest.raises(TokenError):
        session.approve_in_dedicated('https://consent', headless=True)


@pytest.mark.parametrize(
    ('err', 'expected'),
    [
        (SimpleNamespace(), False),  # not an exception at all -- name check must not throw
        (Exception('Target page, context or browser has been closed'), True),
        (Exception('Browser has disconnected'), True),
        (Exception('net::ERR_CONNECTION_REFUSED'), False),
        (Exception('Timeout 30000ms exceeded'), False),
    ],
)
def test_browser_closed_detects_gone_targets_by_message(
    err: object,
    expected: bool,
) -> None:
    assert session._browser_closed(err) is expected  # type: ignore[arg-type]


def test_browser_closed_detects_gone_targets_by_class_name() -> None:
    """Playwright hides TargetClosedError in a private module, so the name is the contract."""
    err = type('TargetClosedError', (Exception,), {})('nothing matchable in this text')
    assert session._browser_closed(err) is True


def test_approve_closed_browser_is_not_blamed_on_a_busy_profile(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    """A window the user closed must NOT be reported as "something else holds the lock"."""
    fake_browser.page.goto_error = 'closed'
    with pytest.raises(BrowserClosedError) as excinfo:
        session.approve_in_dedicated('https://consent', headless=True)
    assert 'closed' in str(excinfo.value)
    assert 'already open' not in str(excinfo.value)
    assert excinfo.value.retryable is True


def test_launch_closed_browser_is_distinguished_from_a_busy_profile(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    fake_browser.launch_error = 'closed'
    with pytest.raises(BrowserClosedError):
        session.approve_in_dedicated('https://consent', headless=True)
    # ...while a genuinely busy profile still reports the lock, with its own advice.
    fake_browser.launch_error = True
    with pytest.raises(ChromeLaunchError) as excinfo:
        session.approve_in_dedicated('https://consent', headless=True)
    assert 'already open' in str(excinfo.value)


def test_browser_not_installed_is_its_own_error(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    # A missing browser channel is distinct from a busy profile and names the remedy.
    fake_browser.launch_error = 'not-installed'
    with pytest.raises(BrowserNotInstalledError) as excinfo:
        session.approve_in_dedicated('https://consent', headless=True)
    assert '--browser' in str(excinfo.value)


def test_browser_not_installed_detection() -> None:
    assert session._browser_not_installed(Exception("distribution 'msedge' is not found at /x")) is True
    assert session._browser_not_installed(Exception('Run "playwright install chrome"')) is True
    assert session._browser_not_installed(Exception('profile is locked')) is False


def test_browser_flag_overrides_channel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'browser_channel', 'chrome')
    args = session.parse_args(['--browser', 'msedge', 'renew'])
    assert args.browser == 'msedge'
    session._apply_cli_overrides(args)
    assert session.CONFIG.browser_channel == 'msedge'


def test_setup_closed_before_login_page_says_no_session_was_saved(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Closing the window early is a clean outcome -- never a raw Playwright traceback."""
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'LOGIN_REQUIRED')
    fake_browser.page.goto_error = 'closed'
    with pytest.raises(BrowserClosedError) as excinfo:
        session.do_setup('https://start')
    assert 'kirov-session-manager setup' in str(excinfo.value)
    assert fake_browser.page.context_closed is True  # the context was torn down anyway


def test_setup_browser_failure_before_login_page_is_not_called_a_close(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A browser that broke is a different diagnosis from one the user closed."""
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'LOGIN_REQUIRED')
    fake_browser.page.goto_error = True
    with pytest.raises(ChromeLaunchError) as excinfo:
        session.do_setup('https://start')
    assert 'before the login page was ready' in str(excinfo.value)


def test_do_setup_returns_without_asking_when_the_silent_login_works(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The point of the whole change: `setup` normally asks nobody anything, so it
    must never open a window or wait for one to close."""
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'LIVE')
    page = fake_browser.page
    page.wait_raises_after = 0  # any wait would raise -> proves nothing waited
    session.do_setup('https://start')
    assert page._waits == 0


def test_do_setup_falls_back_to_the_window_when_a_human_is_needed(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'ded_profile', kiro_env.tmp / 'new-profile')
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'LOGIN_REQUIRED')
    fake_browser.page.wait_raises_after = 1  # user closes the window
    session.do_setup('https://start')
    assert (kiro_env.tmp / 'new-profile').is_dir()


def test_do_setup_manual_skips_the_silent_login(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`--manual` exists for picking another account, so it must not be short-circuited
    by a silent login that would just re-establish the same one."""
    monkeypatch.setattr(session, 'attempt_silent_login', _never_called)
    fake_browser.page.wait_raises_after = 1  # user closes the window
    session.do_setup('https://start', manual=True)


def test_do_setup_blocked_browser_still_offers_the_manual_sign_in(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An interactive sign-in can satisfy a policy the device PRT alone cannot, so a
    blocked silent login is a warning, not the end of the command."""
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'BLOCKED')
    fake_browser.page.wait_raises_after = 1
    with caplog.at_level(logging.WARNING):
        session.do_setup('https://start')
    assert 'non-compliant' in caplog.text


def test_do_setup_reset_wipes_existing_profile(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    marker = kiro_env.profile / 'Default'
    fake_browser.page.wait_raises_after = 1
    session.do_setup('https://start', reset=True, manual=True)
    assert not marker.exists()  # wiped, then recreated empty


def test_do_setup_wipe_failure(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(
        _p: object,
    ) -> None:
        raise OSError('file in use')

    monkeypatch.setattr(shutil, 'rmtree', boom)
    with pytest.raises(ProfileWipeError):
        session.do_setup('https://start', reset=True, manual=True)


def test_do_setup_timeout_when_window_never_closes(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session.CONFIG, 'poll_tick_ms', 1)
    with pytest.raises(SetupTimeoutError):
        session.do_setup('https://start', manual=True)


def _pkce_oidc(
    monkeypatch: pytest.MonkeyPatch,
) -> FakeOIDC:
    fake = FakeOIDC(
        [
            {'clientId': 'cid-N', 'clientSecret': 'cs-N', 'clientSecretExpiresAt': 1790000000},
            {'accessToken': 'access-P', 'refreshToken': 'refresh-P', 'expiresIn': 3600},
        ]
    )
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    return fake


def _redirect_to_callback(
    authorize_url: str,
) -> None:
    """Complete the OAuth redirect the way the browser would after an approval.

    GETs the real loopback callback server that pkce_login started, which is how the
    authorization code gets captured.
    """
    q = urllib.parse.parse_qs(urllib.parse.urlparse(authorize_url).query)
    callback = f'{q["redirect_uri"][0]}?code=fake-code&state={q["state"][0]}'
    with urllib.request.urlopen(callback) as resp:  # noqa: S310 -- fixed loopback URL
        assert resp.status == 200  # noqa: PLR2004


def _capture_code_on_goto(
    _monkeypatch: pytest.MonkeyPatch,
    fake_browser: SimpleNamespace,
) -> None:
    """Make the fake browser redirect back as soon as the authorize URL is opened."""

    def redirect(
        url: str,
    ) -> None:
        if 'redirect_uri' in url:  # not e.g. the extension-registry navigation
            _redirect_to_callback(url)

    fake_browser.page.on_goto = redirect


def _capture_code_on_allow(
    fake_browser: SimpleNamespace,
) -> None:
    """Make the authorize URL land on the consent view, and redirect back only once
    its "allow access" control is clicked."""
    page = fake_browser.page
    opened: list[str] = []

    def land_on_consent_view(
        url: str,
    ) -> None:
        if 'redirect_uri' in url:
            opened.append(url)
            page.consent_view = True

    page.on_goto = land_on_consent_view
    page.on_approve = lambda: _redirect_to_callback(opened[-1])


def test_pkce_login_full_round_trip(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The fake browser 'redirects' by GETting the real loopback callback server."""
    _pkce_oidc(monkeypatch)
    _capture_code_on_goto(monkeypatch, fake_browser)
    reg, resp = session.pkce_login('eu-central-1', 'https://start', ['scope-a'], headless=True)
    assert reg['client_id'] == 'cid-N'
    assert reg['oauth_flow'] == 'Pkce'
    assert resp['refreshToken'] == 'refresh-P'


def test_pkce_login_clicks_allow_access_on_the_consent_view(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The live PKCE authorize URL lands on the consent view, whose only way forward is
    its "allow access" control; no code arrives until that is clicked."""
    _pkce_oidc(monkeypatch)
    _capture_code_on_allow(fake_browser)
    with caplog.at_level(logging.INFO):
        _reg, resp = session.pkce_login('eu-central-1', 'https://start', ['scope-a'], headless=True)
    assert resp['accessToken'] == 'access-P'
    assert 'clicked the approve control: allow access' in caplog.text


def test_pkce_login_expired_session_detected_by_login_page(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _pkce_oidc(monkeypatch)
    fake_browser.page.login_input = True
    with pytest.raises(ProfileNotReadyError):
        session.pkce_login('eu-central-1', 'https://start', ['scope-a'], headless=True)


def test_pkce_login_closed_browser_is_reported_as_a_close(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _pkce_oidc(monkeypatch)
    fake_browser.page.goto_error = 'closed'
    with pytest.raises(BrowserClosedError):
        session.pkce_login('eu-central-1', 'https://start', ['scope-a'], headless=True)


def test_pkce_login_no_code_no_click_maps_to_profile_not_ready(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _pkce_oidc(monkeypatch)  # nothing clickable, no redirect -> deadline passes
    with pytest.raises(ProfileNotReadyError):
        session.pkce_login('eu-central-1', 'https://start', ['scope-a'], headless=True)


def test_pkce_login_accepts_a_fresh_profile(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verified for real against the org: the whole PKCE authorization completes on a
    brand-new profile with no human, because the device vouches for itself."""
    fresh = kiro_env.tmp / 'missing'
    monkeypatch.setattr(session.CONFIG, 'ded_profile', fresh)
    _pkce_oidc(monkeypatch)
    _capture_code_on_goto(monkeypatch, fake_browser)
    _reg, resp = session.pkce_login('eu-central-1', 'https://start', ['scope-a'], headless=True)
    assert resp['accessToken'] == 'access-P'
    assert fresh.is_dir()


def test_launch_passes_profile_dir(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    captured: dict[str, Any] = {}

    class Spy:
        def __init__(
            self,
        ) -> None:
            self.chromium = self

        def launch_persistent_context(self, **kw: Any) -> Any:
            captured.update(kw)
            return SimpleNamespace(pages=[fake_browser.page], close=lambda: None)

    spy: Any = Spy()
    session._launch(spy, headless=True)
    assert captured['user_data_dir'] == str(session.CONFIG.ded_profile)
    assert captured['headless'] is True
    assert captured['channel'] == 'chrome'


def test_launch_withholds_sso_blocking_default_args(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    """Playwright's hermetic-test switches kill the extension machinery that carries
    the device's PRT; without them withheld, Conditional Access blocks the IdP step."""
    captured: dict[str, Any] = {}

    class Spy:
        def __init__(
            self,
        ) -> None:
            self.chromium = self

        def launch_persistent_context(self, **kw: Any) -> Any:
            captured.update(kw)
            return SimpleNamespace(pages=[fake_browser.page], close=lambda: None)

    spy: Any = Spy()
    session._launch(spy, headless=True)
    ignored = captured['ignore_default_args']
    assert '--disable-extensions' in ignored
    assert '--disable-background-networking' in ignored
    assert set(session.SSO_BLOCKING_DEFAULT_ARGS) <= set(ignored)


def test_sso_extension_installed_tracks_the_profile_dir(
    kiro_env: SimpleNamespace,
) -> None:
    assert session._sso_extension_installed() is False
    ext = session.CONFIG.ded_profile / 'Default' / 'Extensions' / session.SSO_EXTENSION_ID
    ext.mkdir(parents=True)
    assert session._sso_extension_installed() is True


def test_sso_extension_forced_reads_chrome_policy(
    kiro_env: SimpleNamespace,
) -> None:
    """Platform-agnostic smoke test: it answers, never raises, whatever the host."""
    assert isinstance(session._sso_extension_forced(), bool)


def test_await_sso_extension_skips_when_not_forced(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unmanaged machines never get the extension, so they must not pay the wait."""
    monkeypatch.setattr(session, '_sso_extension_forced', lambda: False)
    before = fake_browser.page._waits
    session._await_sso_extension(fake_browser.page)
    assert fake_browser.page._waits == before


def test_await_sso_extension_waits_for_enabled_not_merely_present(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The race that used to force a manual login: the extension's directory appears
    seconds before Chrome has enabled it, and only ENABLED can carry the device PRT."""
    monkeypatch.setattr(session, '_sso_extension_forced', lambda: True)
    monkeypatch.setattr(session.CONFIG, 'sso_extension_timeout_seconds', 5)
    reads_until_enabled = 3
    fake_browser.page.extension_states = ['DISABLED', 'DISABLED', 'ENABLED']
    assert session._await_sso_extension(fake_browser.page) == 'ENABLED'
    assert fake_browser.page.extension_reads == reads_until_enabled  # kept asking until Chrome said yes


def test_await_sso_extension_reports_a_corrupted_extension(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Corruption never heals in place (Chrome re-downloads and re-flags it on every
    launch), so it is reported at once instead of waited out."""
    monkeypatch.setattr(session, '_sso_extension_forced', lambda: True)
    monkeypatch.setattr(session.CONFIG, 'sso_extension_timeout_seconds', 5)
    fake_browser.page.extension_states = ['CORRUPTED']
    assert session._await_sso_extension(fake_browser.page) == 'CORRUPTED'
    assert fake_browser.page.extension_reads == 1  # no waiting


def test_sso_extension_state_maps_chromes_registry(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    page = fake_browser.page
    for reported, expected in (
        ('ENABLED', 'ENABLED'),
        ('CORRUPTED', 'CORRUPTED'),
        ('DISABLED', 'DISABLED'),
        ('ABSENT', 'ABSENT'),
    ):
        page.extension_states = [reported]
        assert session._sso_extension_state(page) == expected


def test_sso_extension_state_unreadable_registry_is_unknown(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    """Never a failure, only "no verdict": the login is still worth attempting."""
    fake_browser.page.goto_error = True
    assert session._sso_extension_state(fake_browser.page) == 'UNKNOWN'


def test_await_sso_extension_warns_but_never_raises(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing extension degrades to a warning: the login is still worth attempting."""
    monkeypatch.setattr(session, '_sso_extension_forced', lambda: True)
    monkeypatch.setattr(session, '_sso_extension_installed', lambda: True)
    monkeypatch.setattr(session.CONFIG, 'sso_extension_timeout_seconds', 0)
    fake_browser.page.extension_states = ['DISABLED']
    assert session._await_sso_extension(fake_browser.page) == 'DISABLED'


def test_probe_reports_live_session(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    # The portal's own markup is the positive signal -- no waiting out a timer.
    fake_browser.page.portal = True
    assert session.probe_profile_session('https://start', headless=True) == 'LIVE'


def test_probe_without_any_marker_is_unknown_not_assumed_live(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    """Inferring "live" from an absent sign-in form reads an error page, an app
    landing page and a blank tab all as success, so it is not inferred at all."""
    assert session.probe_profile_session('https://start', headless=True) == 'UNKNOWN'


@pytest.mark.parametrize(
    ('entra_error_code', 'expected'),
    [
        (53000, 'BLOCKED'),  # DeviceNotCompliant
        (53001, 'BLOCKED'),  # DeviceNotDomainJoined
        (53003, 'UNKNOWN'),  # BlockedByConditionalAccess -- a policy block, not about the device
        (700038, 'UNKNOWN'),  # an unrelated Entra error (invalid application id)
    ],
)
def test_probe_detects_the_conditional_access_block_page(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    entra_error_code: int,
    expected: str,
) -> None:
    """A successful sign-in that the IdP then refuses: `setup` is NOT the remedy, so
    it must not be reported as an expired session. Recognized by Entra's AADSTS code
    rather than the page's wording (which follows the display language), and only the
    device-state codes get the device advice."""
    fake_browser.page.entra_error_code = entra_error_code
    assert session.probe_profile_session('https://start', headless=True) == expected


def test_device_compliance_check_mid_navigation_is_no_verdict(
    fake_browser: SimpleNamespace,
) -> None:
    fake_browser.page.evaluate_raises = True
    assert session._device_compliance_refused(fake_browser.page) is False


def test_probe_detects_expired_session(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    fake_browser.page.login_input = True
    assert session.probe_profile_session('https://start', headless=True) == 'LOGIN_REQUIRED'


def test_probe_waits_out_a_redirect_before_calling_it_live(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The sign-in form paints only after the IdP hand-off settles; a single snapshot
    # right after goto() would have called this session live.
    monkeypatch.setattr(session.CONFIG, 'session_probe_timeout_seconds', 5)
    monkeypatch.setattr(session.CONFIG, 'poll_tick_ms', 1)
    fake_browser.page.script = [
        {'url': 'https://idp.corp.example/adfs/ls'},
        {'login_input': True},
    ]
    assert session.probe_profile_session('https://start', headless=True) == 'LOGIN_REQUIRED'


def test_probe_login_url_without_form_is_not_a_logout(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    # A sign-in URL with no visible form is a transient redirect; it must not be
    # reported as a logout (it reaches no verdict, which callers carry on past).
    fake_browser.page.on_goto = lambda _u: setattr(fake_browser.page, 'url', 'https://x.awsapps.com/start/#/login')
    assert session.probe_profile_session('https://start', headless=True) == 'UNKNOWN'


def test_probe_browser_failure_is_inconclusive_not_fatal(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    # The probe is advisory: it must never be the reason a renewal does not happen.
    fake_browser.page.goto_error = True
    assert session.probe_profile_session('https://start', headless=True) == 'UNKNOWN'


def test_probe_creates_a_missing_profile_instead_of_refusing(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fresh = kiro_env.tmp / 'missing'
    monkeypatch.setattr(session.CONFIG, 'ded_profile', fresh)
    fake_browser.page.portal = True
    assert session.probe_profile_session('https://start', headless=True) == 'LIVE'
    assert fresh.is_dir()


def test_silent_login_succeeds_without_a_human(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    """The headline: the device's PRT establishes the session, so nothing is asked
    of anyone. Verified end to end against the real org on a fresh profile."""
    fake_browser.page.portal = True
    assert session.attempt_silent_login('https://start', headless=True) == 'LIVE'


def test_silent_login_reports_when_the_idp_wants_a_human(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    fake_browser.page.login_input = True
    assert session.attempt_silent_login('https://start', headless=True) == 'LOGIN_REQUIRED'


def test_silent_login_wipes_a_corrupted_profile_and_retries(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A corrupted extension cannot log in and cannot recover in place, so the one
    thing that does fix it -- a wiped profile -- is tried once, automatically."""
    monkeypatch.setattr(session, '_sso_extension_forced', lambda: True)
    page = fake_browser.page
    page.extension_states = ['CORRUPTED']
    marker = kiro_env.profile / 'Default'
    assert marker.exists()
    attempts: list[int] = []

    def second_attempt_is_clean(
        start_url: str,
        headless: bool,
    ) -> tuple[str, str]:
        attempts.append(1)
        if len(attempts) == 1:
            return 'LOGIN_REQUIRED', 'CORRUPTED'
        return 'LIVE', 'ENABLED'

    monkeypatch.setattr(session, '_silent_login_attempt', second_attempt_is_clean)
    assert session.attempt_silent_login('https://start', headless=True) == 'LIVE'
    expected_attempts = 2  # the first one, then the retry on the wiped profile
    assert len(attempts) == expected_attempts
    assert not marker.exists()  # the profile really was wiped


def test_silent_login_does_not_wipe_when_it_worked_anyway(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A live session beats a corrupted extension: do not throw the session away."""
    marker = kiro_env.profile / 'Default'
    monkeypatch.setattr(session, '_silent_login_attempt', lambda *_a: ('LIVE', 'CORRUPTED'))
    assert session.attempt_silent_login('https://start', headless=True) == 'LIVE'
    assert marker.exists()


def test_ensure_logged_in_skips_the_login_when_the_session_is_live(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A live session must not pay for a second browser launch."""
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LIVE')
    monkeypatch.setattr(session, 'attempt_silent_login', _never_called)
    assert session._ensure_logged_in('https://start', headless=True) == 'LIVE'


def test_ensure_logged_in_does_not_retry_a_blocked_browser(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Conditional Access refuses the same browser every time; retrying is waste."""
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'BLOCKED')
    monkeypatch.setattr(session, 'attempt_silent_login', _never_called)
    assert session._ensure_logged_in('https://start', headless=True) == 'BLOCKED'


def test_ensure_logged_in_heals_a_dead_session(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LOGIN_REQUIRED')
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'LIVE')
    assert session._ensure_logged_in('https://start', headless=True) == 'LIVE'


def test_probe_busy_profile_is_a_chrome_launch_error(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    fake_browser.launch_error = True
    with pytest.raises(ChromeLaunchError):
        session.probe_profile_session('https://start', headless=True)


def test_probe_closes_the_context(
    kiro_env: SimpleNamespace,
    fake_browser: SimpleNamespace,
) -> None:
    # The renewal launches the same profile moments later, so the probe must not
    # leave the Chrome lock held.
    session.probe_profile_session('https://start', headless=True)
    assert fake_browser.page.context_closed is True
