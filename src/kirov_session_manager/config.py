"""Runtime configuration: one dataclass holding every env-backed setting, with
built-in defaults overridden by `KIRO_*` environment variables and, in turn, by
CLI arguments (highest precedence). Every env-backed setting has a matching CLI
flag; `session.main()` applies the CLI overlay via `_apply_cli_overrides` after
this dataclass is built from the environment."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from kirov_session_manager.exceptions import ConfigurationError

if TYPE_CHECKING:
    from collections.abc import Mapping

_LOCALAPPDATA = Path(os.environ.get('LOCALAPPDATA', ''))
#: All of this tool's local data lives under ONE folder; the individual items stay
#: env-overridable (e.g. point the Chrome profile elsewhere via KIRO_REFRESH_PROFILE).
_DATA_DIR = _LOCALAPPDATA / 'kirov-session-manager'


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
    #: profile (env: KIRO_CLI_DB; flag: --cli-db).
    cli_db: Path = field(default_factory=lambda: _LOCALAPPDATA / 'Kiro-Cli' / 'data.sqlite3')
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
    # set, so they are a constant of the store backend (stores.CLI_SCOPES).
    #: Pin a specific Q Developer profile ARN (env: KIRO_PROFILE_ARN). Only matters
    #: when the account exposes multiple profiles and kiro-cli has none stored yet;
    #: empty -> use the single available one, or the first with a warning.
    profile_arn: str = ''
    #: Diagnostic screenshot target. It can show account details, so it lives in the
    #: tool's own data directory rather than the (shared, predictable) working directory.
    debug_shot: Path = field(default_factory=lambda: _DATA_DIR / 'renew_approve_debug.png')

    # --- Timing settings (no env-var mappings as of now). *_ms values feed
    # --- Playwright (which takes milliseconds); *_seconds values feed time.monotonic()
    # --- arithmetic / sqlite / the OIDC poll loop.
    #: Scheduler: quick-retry delay after a RETRYABLE cycle failure.
    retry_delay_seconds: int = 5
    #: Scheduler: quick retries in a row before giving up (exit with the error's code).
    max_quick_retries: int = 3
    #: sqlite busy-wait before failing (a running Kiro may hold the lock).
    db_timeout_seconds: int = 5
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
        return cfg
