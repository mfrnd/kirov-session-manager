"""Runtime configuration: one dataclass holding every env-backed setting, with
built-in defaults overridden by `KIRO_*` environment variables and, in turn, by
CLI arguments (highest precedence). Every env-backed setting has a matching CLI
flag; `session.main()` applies the CLI overlay via `_apply_cli_overrides` after
this dataclass is built from the environment."""

from __future__ import annotations

import math
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from kirov_session_manager.exceptions import ConfigurationError
from kirov_session_manager.misc import validate_wsl_distro

if TYPE_CHECKING:
    from collections.abc import Mapping

#: The tool runs on Windows and Linux (incl. WSL); macOS falls into the Linux/XDG
#: branch untested. Kiro lays its files out per-OS, so defaults are resolved from the
#: platform rather than hard-coded to Windows.
_WINDOWS = sys.platform == 'win32'


def _data_home() -> Path:
    """Per-user data root: ``%LOCALAPPDATA%`` on Windows, ``$XDG_DATA_HOME`` on Linux.

    Where the Kiro CLI keeps its store (``Kiro-Cli`` / ``kiro-cli``) and where this
    tool keeps its own data.

    :return: The data-home directory.
    """
    if _WINDOWS:
        return Path(os.environ.get('LOCALAPPDATA') or Path.home() / 'AppData' / 'Local')
    return Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local' / 'share')


def _config_home() -> Path:
    """Per-user config root: ``%APPDATA%`` on Windows, ``$XDG_CONFIG_HOME`` on Linux.

    The Electron userData base for the Kiro IDE (app name ``Kiro`` on both).

    :return: The config-home directory.
    """
    if _WINDOWS:
        return Path(os.environ.get('APPDATA') or Path.home() / 'AppData' / 'Roaming')
    return Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')


def _cli_app_dir() -> Path:
    """The Kiro CLI's data directory (holds ``data.sqlite3``).

    ``%LOCALAPPDATA%\\Kiro-Cli`` on Windows, ``~/.local/share/kiro-cli`` on Linux (note
    the different casing). Verified against live Windows and WSL installs.

    :return: The CLI data directory.
    """
    return _data_home() / ('Kiro-Cli' if _WINDOWS else 'kiro-cli')


def _ide_app_dir() -> Path:
    """The Kiro IDE's Electron userData directory.

    ``%APPDATA%\\Kiro`` on Windows, ``~/.config/Kiro`` on Linux.

    :return: The IDE userData directory.
    """
    return _config_home() / 'Kiro'


#: All of this tool's own local data lives under ONE folder; the individual items stay
#: env-overridable (e.g. point the Chrome profile elsewhere via KIRO_REFRESH_PROFILE).
_DATA_DIR = _data_home() / 'kirov-session-manager'


#: Playwright browser channels the dedicated profile may use. Shared by the ``--browser``
#: flag and ``KIRO_BROWSER`` so the two accept exactly the same values.
BROWSER_CHANNELS = ('chrome', 'msedge', 'chrome-beta', 'chrome-dev', 'msedge-beta', 'msedge-dev')


def parse_positive_float(
    raw: str,
    name: str,
) -> float:
    """Parse a finite, strictly positive number from an env var.

    :param raw: The raw value.
    :param name: The setting's name, for the error message.
    :return: The parsed value.
    :raises ConfigurationError: Not a number, not finite, or not > 0.
    """
    try:
        value = float(raw)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value <= 0:
        raise ConfigurationError(f'{name}={raw!r} must be a positive number.')
    return value


@dataclass
class Config:
    """Every runtime tunable of the tool in one place.

    Instances are built via `from_env` (defaults + `KIRO_*` env overrides).
    """

    #: Kiro CLI's SQLite data store -- token, client registration and Q Developer
    #: profile (env: KIRO_CLI_DB; flag: --cli-db). %LOCALAPPDATA%\Kiro-Cli on Windows,
    #: ~/.local/share/kiro-cli on Linux.
    cli_db: Path = field(default_factory=lambda: _cli_app_dir() / 'data.sqlite3')
    #: Kiro IDE's session token in the standard AWS SSO token cache -- the IDE
    #: counterpart of `cli_db` (env: KIRO_IDE_TOKEN_FILE; flag: --ide-token-file).
    #: Under ~/.aws on every OS (the AWS SDK's own location), so this needs no per-OS
    #: branch. The matching client registration is the `<clientIdHash>.json` sibling.
    ide_token_file: Path = field(
        default_factory=lambda: Path.home() / '.aws' / 'sso' / 'cache' / 'kiro-auth-token.json'
    )
    #: Kiro IDE's selected Q Developer profile (env: KIRO_IDE_PROFILE_FILE; flag:
    #: --ide-profile-file). Under the IDE's Electron userData dir (%APPDATA%\Kiro on
    #: Windows, ~/.config/Kiro on Linux).
    ide_profile_file: Path = field(
        default_factory=lambda: _ide_app_dir() / 'User' / 'globalStorage' / 'kiro.kiroagent' / 'profile.json'
    )
    #: The Kiro IDE's userData directory, used only to detect whether the IDE is
    #: installed (env: KIRO_IDE_APP_DIR; flag: --ide-app-dir). The IDE token lives under
    #: ~/.aws, shared with the AWS CLI, so the token path cannot distinguish "Kiro IDE
    #: installed" -- this dir (%APPDATA%\Kiro / ~/.config/Kiro) can. The CLI's install
    #: dir is just its store's parent, so it needs no separate setting.
    ide_app_dir: Path = field(default_factory=_ide_app_dir)
    #: The dedicated Chrome profile dir (env: KIRO_REFRESH_PROFILE).
    ded_profile: Path = field(default_factory=lambda: _DATA_DIR / 'chrome-profile')
    #: Sidecar file tracking the refresh token's expiry (env: KIRO_STATE).
    state_file: Path = field(default_factory=lambda: _DATA_DIR / 'refresh-state.json')
    #: The org's IdC session duration -- the refresh token's lifetime from mint
    #: (env: KIRO_REFRESH_TTL_HOURS).
    refresh_ttl_hours: float = 8.0
    #: AWS region of the sso-oidc endpoint (env: KIRO_REGION; no vendor-specific default).
    region: str = ''
    #: IdC start URL (env: KIRO_START_URL; no tenant-specific default).
    start_url: str = ''
    # OAuth scopes are deliberately NOT configurable: each Kiro app registers a fixed
    # set, so they are constants of the store backends (stores.CLI_SCOPES / IDE_SCOPES).
    #: Pin a specific Q Developer profile, by ARN or by profile name (env:
    #: KIRO_PROFILE_ARN). The pin wins in every selected store: a store holding a
    #: different profile is switched to it (with a warning that a running Kiro may need
    #: a restart), checked on every renew cycle, including skipped ones. Empty -> keep a
    #: stored profile, else use the single available one, or the first with a warning.
    profile_arn: str = ''
    #: Diagnostic screenshot target. It can show account details, so it lives in the
    #: tool's own data directory rather than the (shared, predictable) working directory.
    debug_shot: Path = field(default_factory=lambda: _DATA_DIR / 'renew_approve_debug.png')
    #: Playwright browser channel for the dedicated profile (env: KIRO_BROWSER; one of
    #: `BROWSER_CHANNELS`). Default 'chrome'. On Linux, 'msedge' is the browser that
    #: integrates with the Microsoft identity broker for Entra Conditional Access
    #: (see ARCHITECTURE/README).
    browser_channel: str = 'chrome'
    #: The WSL distro whose Kiro CLI the ``wsl-cli`` store renews (env: KIRO_WSL_DISTRO;
    #: flag: --wsl-distro; Windows only). Empty -> the user's default distro. It is only
    #: ever acted on while it is already running: this tool never starts WSL.
    wsl_distro: str = ''
    # --- Timing settings (no env-var mappings as of now). *_ms values feed
    # --- Playwright (which takes milliseconds); *_seconds values feed time.monotonic()
    # --- arithmetic / sqlite / the OIDC poll loop.
    #: Scheduler: quick-retry delay after a RETRYABLE cycle failure.
    retry_delay_seconds: int = 5
    #: Scheduler: quick retries in a row before giving up (exit with the error's code).
    max_quick_retries: int = 3
    #: sqlite busy-wait before failing (a running Kiro may hold the lock).
    db_timeout_seconds: int = 5
    #: ``wsl-cli`` store: how long one ``wsl.exe`` call (running-check or helper) may take.
    wsl_timeout_seconds: int = 30
    #: Interactive setup: wait for the user to close the window.
    setup_timeout_seconds: int = 15 * 60
    #: How long to wait for Chrome to force-install AND ENABLE the Microsoft SSO
    #: extension in the dedicated profile before navigating to the IdP. Spent in
    #: full only on a fresh profile, and only on machines whose policy
    #: force-installs it (observed: ~5s from launch to ENABLED).
    sso_extension_timeout_seconds: int = 60
    #: Cadence of the extension-readiness poll. Each tick navigates a page to
    #: `chrome://extensions-internals/`, so it is deliberately slower than the DOM
    #: polls -- the extension takes seconds, not milliseconds, to come up.
    extension_poll_ms: int = 1500
    #: Silent (PRT-backed) login: how long to watch for a verdict -- the portal, a
    #: sign-in form, or the Conditional Access block page. Generous because it
    #: covers the whole IdC -> IdP -> IdC redirect chain (observed: ~11-13s), and
    #: it is only ever spent in full when no verdict is reached at all.
    silent_login_timeout_seconds: int = 60
    #: Device flow: wait for a consent button / success page / login form.
    consent_wait_timeout_seconds: int = 25
    #: Session probe (renew preflight, `status`): how long to watch the start URL for
    #: a sign-in form before concluding the SSO session is still live. Absence is the
    #: verdict, so this is also what a LIVE probe costs -- long enough to outlast the
    #: IdP redirect hand-off, short enough that `status` stays usable.
    session_probe_timeout_seconds: int = 6
    #: PKCE flow: wait for the authorization-code capture.
    pkce_auth_timeout_seconds: int = 60
    #: HTTP timeout for the ListAvailableProfiles call (Q Developer profile resolution).
    profile_api_timeout_seconds: int = 20
    #: Device flow: click through at most this many consent pages.
    max_consent_steps: int = 5
    #: Fast DOM poll tick.
    poll_tick_ms: int = 500
    #: Slower tick while the page is mid-navigation.
    nav_retry_tick_ms: int = 1000
    #: Let the page settle (no button visible yet / after a PKCE click).
    page_settle_ms: int = 1500
    #: Device flow: settle after clicking a consent button.
    click_settle_ms: int = 2000
    #: Playwright click timeout.
    click_timeout_ms: int = 5000
    #: create-token poll floor (AWS often reports interval=1).
    min_device_poll_seconds: int = 3
    #: Extra wait per SlowDownException.
    slowdown_backoff_seconds: int = 5
    #: Cadence of the "still waiting..." progress log.
    progress_note_seconds: int = 15
    #: Fallback when the API response omits `interval`.
    default_device_poll_seconds: int = 5
    #: Fallback when the API response omits `expiresIn`.
    default_device_code_ttl_seconds: int = 600
    #: Poll cap when the browser could NOT confirm the approval (result UNKNOWN):
    #: don't burn the full device-code TTL; long enough to cover "clicked
    #: successfully but missed the success page".
    unconfirmed_poll_cap_seconds: int = 90

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
    ) -> Config:
        """Build a Config from defaults overridden by `KIRO_*` environment variables.

        :param env: The environment mapping to read; ``None`` uses ``os.environ``.
        :return: The populated Config instance.
        """
        e = os.environ if env is None else env
        cfg = cls()
        if 'KIRO_CLI_DB' in e:
            cfg.cli_db = Path(e['KIRO_CLI_DB'])
        if 'KIRO_IDE_TOKEN_FILE' in e:
            cfg.ide_token_file = Path(e['KIRO_IDE_TOKEN_FILE'])
        if 'KIRO_IDE_PROFILE_FILE' in e:
            cfg.ide_profile_file = Path(e['KIRO_IDE_PROFILE_FILE'])
        if 'KIRO_IDE_APP_DIR' in e:
            cfg.ide_app_dir = Path(e['KIRO_IDE_APP_DIR'])
        if 'KIRO_REFRESH_PROFILE' in e:
            cfg.ded_profile = Path(e['KIRO_REFRESH_PROFILE'])
        if 'KIRO_STATE' in e:
            cfg.state_file = Path(e['KIRO_STATE'])
        if 'KIRO_REFRESH_TTL_HOURS' in e:
            cfg.refresh_ttl_hours = parse_positive_float(e['KIRO_REFRESH_TTL_HOURS'], 'KIRO_REFRESH_TTL_HOURS')
        if 'KIRO_REGION' in e:
            cfg.region = e['KIRO_REGION']
        if 'KIRO_START_URL' in e:
            cfg.start_url = e['KIRO_START_URL']
        if 'KIRO_PROFILE_ARN' in e:
            cfg.profile_arn = e['KIRO_PROFILE_ARN']
        if 'KIRO_BROWSER' in e:
            if e['KIRO_BROWSER'] not in BROWSER_CHANNELS:
                raise ConfigurationError(
                    f'KIRO_BROWSER={e["KIRO_BROWSER"]!r} is not a supported browser channel '
                    f'(choose one of: {", ".join(BROWSER_CHANNELS)}).'
                )
            cfg.browser_channel = e['KIRO_BROWSER']
        if 'KIRO_WSL_DISTRO' in e:
            cfg.wsl_distro = validate_wsl_distro(e['KIRO_WSL_DISTRO']) if e['KIRO_WSL_DISTRO'] else ''
        return cfg
