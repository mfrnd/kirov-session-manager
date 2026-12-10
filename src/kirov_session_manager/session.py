#!/usr/bin/env python3
"""
Renew the Kiro CLI SSO-OIDC *session* (mint a brand-new refresh token) hands-off,
using a DEDICATED Chrome profile that keeps its own IAM Identity Center login.

Design
------
* Reuse the existing client via the Device Authorization flow. The device flow needs
  no redirect URI, so Kiro's already-registered client (client_id/secret) is reused
  as-is; only the token row in the auth store is rewritten. If the registration is
  missing (e.g. after `kiro-cli logout`), the tool re-registers a client the SAME way
  kiro-cli does -- a public client with the PKCE authorization_code + refresh_token
  grants -- and completes that flow via the dedicated profile. (Verified end-to-end
  that the Kiro backend accepts tokens minted this way.) The refresh_token grant does
  NOT rotate the refresh token, so a fresh authorization is required either way.
* Approve the device request in a DEDICATED Chrome profile (its own --user-data-dir,
  separate from the Default profile). Benefits:
    - No lock conflict: the main Chrome can stay open.
    - No cookie extraction / App-Bound-Encryption problem: Chrome decrypts its own
      cookies while it drives the page.
    - Headless and fully automatable.
* Log that profile in WITHOUT a human. On an Entra-joined machine the Microsoft SSO
  extension hands Chrome the device's Primary Refresh Token and the IdP completes the
  sign-in from that alone -- no credentials, no MFA prompt, no window to close. The
  one thing that must be waited for is Chrome ENABLING that extension (its files land
  on disk seconds earlier, and only an enabled extension carries the PRT); navigating
  sooner is what makes a login fall back to a sign-in form.
  So the profile's persisted session is an optimization, not a precondition: `setup`
  normally asks nobody anything, and a renewal re-establishes a lapsed session itself
  instead of stopping until a human runs `setup`. Only a device that cannot vouch for
  itself (no PRT, unmanaged machine, a policy demanding interactive sign-in) still
  needs `setup` -- every renewal preflights for that before spending a request,
  `--schedule` reports it before announcing its loop (and keeps polling, since `setup`
  can run in another terminal while it waits), and `status` reports it on demand.
* Drive the consent pages by their MARKUP, never by their labels: the pages are
  localized (a deployment may render German inside an lang="en" document), so matching text
  would be a per-locale guess, and a mis-click there is a DENIED authorization. There
  is no label-matching fallback -- if AWS renames the attributes the walker stops and
  says so (see APPROVE_SELECTORS). The IdP's Conditional Access refusal is likewise
  recognized by its AADSTS error code, never by its wording
  (see DEVICE_COMPLIANCE_ERROR_CODES).
* Both token clocks matter. The refresh token is the org's IdC session ceiling and
  controls when a full browser authorization is needed. The access token is much
  shorter-lived; Kiro refreshes it while running, but may delete the token row when
  started after it has expired. Scheduled mode therefore refreshes it directly
  before the next cycle using the refresh-token grant (no browser). Neither the auth
  store nor create-token reveals the refresh-token expiry, so this tool tracks it in
  a sidecar: every mint records the token fingerprint plus
  (mint time + KIRO_REFRESH_TTL_HOURS).

Usage (this is a uv-managed project; `uv run` auto-syncs the declared deps)
-----
    uv run kirov-session-manager setup                                  # log the dedicated profile in
    uv run kirov-session-manager setup --manual                         # force the browser window
    uv run kirov-session-manager setup --reset                          # wipe the profile first, set up from scratch
    uv run kirov-session-manager renew                                  # hands-off refresh (headless)
    uv run kirov-session-manager renew --headed                         # same, but show the browser
    uv run kirov-session-manager renew --check-expiry 30                # browser renewal only if <30 min refresh TTL
    uv run kirov-session-manager renew --schedule 15 --check-expiry 60  # poll every 15 min
    uv run kirov-session-manager status                                 # session/token status + profile SSO liveness
    uv run kirov-session-manager status --no-probe                      # ...without the few-second browser check
    uv run kirov-session-manager -v renew                               # verbose (DEBUG) logging

Dependencies (playwright, boto3) are declared in pyproject.toml; `uv add` was used
to add them. The OIDC calls go through a boto3 sso-oidc client (see _oidc_client);
they are unauthenticated bootstrap calls, so the client is built UNSIGNED and no AWS
credentials are resolved. `uv run` uses the project's .venv automatically -- no manual
venv/pip activation needed.

Local data (dedicated Chrome profile, refresh-expiry state) lives under
%LOCALAPPDATA%\\kirov-session-manager\\ by default. Env overrides: KIRO_CLI_DB (the
Kiro CLI data store), KIRO_IDE_TOKEN_FILE / KIRO_IDE_PROFILE_FILE / KIRO_IDE_APP_DIR
(the Kiro IDE store), KIRO_REFRESH_PROFILE (point the dedicated profile dir elsewhere),
KIRO_REGION, KIRO_START_URL (used to self-heal after logout), KIRO_STATE
(refresh-expiry sidecar file), KIRO_BROWSER (browser channel), KIRO_REFRESH_TTL_HOURS
(the org's IdC session duration, default 8), KIRO_PROFILE_ARN (pin the Q Developer
profile), KIRO_WSL_DISTRO (Windows only: the distro of the wsl-cli store). OAuth
scopes are not configurable: each Kiro app registers a fixed set
(stores.CLI_SCOPES / IDE_SCOPES). Each setting has a matching CLI flag that wins over
the env var (CLI > env > default): the data / SSO-instance settings are global and
precede the subcommand (--cli-db, --ide-token-file, --ide-profile-file, --ide-app-dir,
--wsl-distro, --state, --refresh-profile, --region, --start-url, --browser), while
--refresh-ttl-hours and --profile-arn are renew-scoped (they only affect a renewal).
Run with the Kiro CLI closed so it does not lock the sqlite auth store.
At the default log level secrets are never logged (only fingerprints and lengths).
`-v` is a debugging switch for authentication problems: at DEBUG, botocore logs full
request and response bodies, which include client secrets, codes and tokens. That is
deliberate and useful when diagnosing auth failures; treat verbose output as secret.
Exit codes: 0 = success, non-zero = failure.
"""

# cspell:ignore automatable awscccp domcontentloaded SSOOIDC SUBKEY
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime
import hashlib
import http.client
import http.server
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

import boto3
from botocore import UNSIGNED
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from kirov_session_manager.config import BROWSER_CHANNELS, Config, parse_positive_float
from kirov_session_manager.exceptions import (
    ApplicationError,
    ApprovalTimeoutError,
    BrowserClosedError,
    BrowserNotInstalledError,
    ChromeLaunchError,
    ConfigurationError,
    DbWriteError,
    DeviceAuthError,
    DeviceComplianceError,
    NoRefreshTokenError,
    ProfileNotReadyError,
    ProfileWipeError,
    RegisterClientError,
    SetupTimeoutError,
    StoreError,
    TokenError,
    VerificationError,
)
from kirov_session_manager.misc import (
    COLOR_MODES,
    atomic_write_json,
    configure_logging,
    log_expected_failure,
    log_scope,
    parse_expiry,
    read_json_dict,
    require_https,
    sha12,
    validate_region,
    validate_wsl_distro,
)
from kirov_session_manager.stores import (
    AuthStore,
    KiroCliStore,
    KiroIdeStore,
    KiroWslCliStore,
    StoreSession,
)

if TYPE_CHECKING:
    # Annotation-only imports: playwright stays a lazy runtime import (see do_setup
    # et al.) and botocore's client type is not needed at runtime.
    from collections.abc import Callable, Generator

    from mypy_boto3_sso_oidc.client import SSOOIDCClient
    from mypy_boto3_sso_oidc.type_defs import CreateTokenResponseTypeDef, StartDeviceAuthorizationResponseTypeDef
    from playwright.sync_api import BrowserContext, Page, Playwright

log = logging.getLogger(__name__)

# Q Developer control plane (AWS JSON 1.0, bearer-authed). Reverse-engineered from
# kiro-cli: ListAvailableProfiles returns the profiles the SSO user is entitled to.
Q_ENDPOINT = 'https://q.{region}.amazonaws.com/'
Q_LIST_PROFILES_TARGET = 'AmazonCodeWhispererService.ListAvailableProfiles'
MAX_PROFILE_PAGES = 20  # pagination safety cap for ListAvailableProfiles
MAX_PROFILE_RESPONSE_BYTES = 1_000_000  # ListAvailableProfiles replies are tiny; refuse anything absurd


def _load_config() -> Config:
    """Build the process configuration, turning a malformed ``KIRO_*`` value into a
    clean exit instead of an import-time traceback.

    ``CONFIG`` is created when this module is imported, so a bad environment value
    would otherwise surface as a raw exception from the import itself.

    :return: The configuration (defaults + environment).
    """
    try:
        return Config.from_env()
    except ConfigurationError as e:
        sys.stderr.write(f'configuration error: {e}\n')
        raise SystemExit(e.code) from e


#: The process-wide configuration: defaults -> KIRO_* env vars -> CLI args (main()).
CONFIG = _load_config()
# The labels quoted below are verbatim from observed live pages (German display
# language), so the spell checker is off for this block rather than the German being
# added to the project dictionary. They are there to recognize a screenshot by --
# nothing in this tool ever matches them.
# cspell:disable
# Grounded against the live IAM Identity Center pages. Every view below is served by
# the same Cloudscape (awsui) sign-in app on the same route,
# `<region>.signin.aws/platform/<directory>/login`, so neither the host nor the path
# tells them apart -- the views' own test ids do. The walk is driven by those ids
# rather than by the labels: the labels are rendered in the SSO user's display language
# (a deployment may render German inside a `lang="en"` document), the ids are the same in
# every language. Dumped from the live pages:
#
# Device-code view (device flow) -- "Autorisierungsanforderung":
#   container ...... data-testid="query-param-user-code"  (the view's own id)
#   confirm ........ data-testid="test-primary-button"    "Bestätigen und fortfahren"
#   cancel ......... data-testid="test-cancel-button"     "Abbrechen"
# Consent view (PKCE flow) -- "kiro-cli den Zugriff auf Ihre Daten gewähren?":
#   allow .......... data-testid="allow-access-button"    "Zugriff zulassen"
#   deny ........... data-testid="deny-access-button"     "Zugriff verweigern"
#   details ........ data-testid="scope-expandable-link"  "Details einblenden" (the trap)
# Success view -- "Anforderung genehmigt":
#   marker ......... data-testid="consent-success-component"
# Both flows share one walker (`_approve_control`), so a device flow that is followed
# by the consent view gets its "allow" clicked as well.
# cspell:enable
#: Device flow: confirm the user code. The button's own id is the sign-in app's generic
#: name for a view's primary action -- it says "primary", not "confirm the user code",
#: and the app renders every view on the same route -- so it is looked up only INSIDE
#: the device-code view's own container. A primary button anywhere else (a sign-in step,
#: an error view) can therefore never be taken for the confirm button.
CONFIRM_USER_CODE_SELECTOR = '[data-testid="query-param-user-code"] [data-testid="test-primary-button"]'
#: PKCE flow: allow access. This id already names exactly this control (the consent
#: view's container carries no test id to scope it by), and it can match neither the
#: deny button nor the details link.
ALLOW_ACCESS_SELECTOR = '[data-testid="allow-access-button"]'
#: Every approve control, as ``(intent, selector)``. The intent is what gets logged, so
#: a log line says what was clicked rather than which attribute happened to match.
APPROVE_SELECTORS: tuple[tuple[str, str], ...] = (
    ('confirm the user code', CONFIRM_USER_CODE_SELECTOR),
    ('allow access', ALLOW_ACCESS_SELECTOR),
)
#: The approval succeeded (the success view).
SUCCESS_SELECTOR = '[data-testid="consent-success-component"]'
# There is deliberately NO label-matching fallback behind these selectors. Matching
# the rendered labels would mean guessing the SSO user's display language, and a tool
# that quietly falls back to guessing is worse than one that stops: a mis-click on a
# consent page is a DENIED authorization or an expanded "Details" accordion, and
# either way the renewal fails later and less clearly. Nor are the ids of a retired UI
# kept around "just in case": an id that is no longer served can only ever match
# something it was not written for. If AWS renames these attributes, the walker stops
# finding its controls, reports UNKNOWN with a screenshot, and the constants above are
# what needs updating -- loudly, once, here.
#: Microsoft's "Single Sign On" / Windows Accounts helper extension. On an
#: Entra-joined machine this is what hands Chrome the device's Primary Refresh
#: Token, which is how a Conditional Access "require compliant device" rule is
#: satisfied. Without it the IdP federation step of the IdC login dead-ends on the
#: block page (see `DEVICE_COMPLIANCE_ERROR_CODES`) -- a successful sign-in that is
#: then refused.
SSO_EXTENSION_ID = 'ppnbnpeolgkicgegkbkbjmhlideopiji'
#: Chrome policy key listing the extensions the org force-installs.
_FORCELIST_SUBKEY = r'SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist'
#: Chrome's own extension registry, rendered as JSON. This is the only authoritative
#: answer to "is the SSO extension actually loaded?": the on-disk directory appears
#: BEFORE Chrome has verified and enabled the extension, and it stays behind when
#: Chrome disables it -- so a directory check reports "ready" for a profile whose
#: extension will never load (see `_sso_extension_state`).
EXT_INTERNALS_URL = 'chrome://extensions-internals/'
#: Chrome's verdict that the extension's files failed content verification. Observed
#: for real: once a profile is in this state Chrome re-downloads the extension on
#: every launch and re-flags it (copies `1.0.11_0` .. `1.0.11_14` piled up in one
#: profile), the SSO extension never loads, and every login falls back to the IdP's
#: sign-in form. Only wiping the profile fixes it, which `attempt_silent_login` does.
EXT_CORRUPTED_REASON = 'DISABLE_CORRUPTED'
#: Grounded against the real AWS access portal: the landing page carries these test
#: ids once the session is live. Markup rather than text, so the check does not
#: depend on the portal's display language (one observed title was the German
# cspell:disable-next-line
#: 'Konten | AWS access portal').
PORTAL_MARKER_SELECTOR = '[data-testid="portal-header"], [data-testid="accounts"], [data-testid="applications"]'
#: Microsoft Entra renders its error pages from an inline `window.$Config` object that
#: carries the page's AADSTS code as a NUMBER, `iErrorCode`. Unlike the page's wording
#: it does not follow the display language (checked on a live Entra error page rendered
#: in de-DE and en-US: same code). Evaluates to that code, or ``null`` on any page that
#: is not an Entra error page.
_ENTRA_ERROR_CODE_JS = (
    "() => { const c = window.$Config; return c && typeof c.iErrorCode === 'number' ? c.iErrorCode : null; }"
)
#: The AADSTS codes of Conditional Access refusing the DEVICE (the page titled "You
#: can't get there from here"). The sign-in itself SUCCEEDS and is then refused because
#: the browser could not prove the device's state -- no Primary Refresh Token reached
#: the IdP -- so this is NOT a "log in again" condition: `setup` cannot fix it (see
#: DeviceComplianceError). Per Microsoft's AADSTS error-code reference:
#:   53000 DeviceNotCompliant ...... the policy requires a compliant device
#:   53001 DeviceNotDomainJoined ... the policy requires a domain-joined device
#: Any other Entra error (e.g. 53003, a policy block that is not about the device) is
#: deliberately NOT in here: it would get advice about the SSO extension that does not
#: apply, so it stays a generic failure instead.
DEVICE_COMPLIANCE_ERROR_CODES = frozenset({53000, 53001})
#: Playwright's default switch list is tuned for hermetic test browsers and turns
#: off exactly the machinery enterprise SSO rides on. They must be withheld from
#: the dedicated profile (see `_launch`), or the whole flow dies at the IdP:
#:   --disable-extensions .............. kills ALL extensions, including the
#:       policy-force-installed Microsoft SSO one -> no PRT -> Conditional Access block.
#:   --disable-component-extensions-with-background-pages ... same, for Chrome's
#:       bundled identity/signin component extensions.
#:   --disable-background-networking ... stops Chrome's extension updater from
#:       starting, so on a FRESH profile the force-installed extension is never
#:       even downloaded.
#:   --disable-component-update ........ blocks the component updater the
#:       extension install path leans on for its CRX verification bits.
SSO_BLOCKING_DEFAULT_ARGS = (
    '--disable-extensions',
    '--disable-component-extensions-with-background-pages',
    '--disable-background-networking',
    '--disable-component-update',
)
#: VS Code's JavaScript "auto attach" exports these into every integrated-terminal
#: process. They are meant for Node apps under debug; Playwright's Node driver
#: inherits them regardless (see `_detach_node_debugger`).
_JS_DEBUG_ENV = ('VSCODE_INSPECTOR_OPTIONS', 'JS_DEBUG_CALLBACK_ID')
#: The js-debug bootloader injected via NODE_OPTIONS, quoted or bare.
_JS_DEBUG_REQUIRE = re.compile(r'--require\s+(?:"[^"]*js-debug[^"]*"|\S*js-debug\S*)', re.IGNORECASE)


def _read_refresh_state() -> dict[str, dict[str, Any]]:
    """The sidecar as a ``{fingerprint: entry}`` map, migrating the legacy form.

    The file holds one entry per refresh token (keyed by its `sha12` fingerprint) so
    several tokens -- one per selected store -- are tracked independently instead
    of clobbering each other. The older single-record shape
    (``{"refresh_token_sha12": ...}``) is migrated to a one-entry map on read.

    :return: The fingerprint->entry map, or ``{}`` if absent/unreadable.
    """
    raw = read_json_dict(CONFIG.state_file)
    if not raw:
        return {}
    tokens = raw.get('tokens')
    if isinstance(tokens, dict):
        return {k: v for k, v in tokens.items() if isinstance(v, dict)}
    # Legacy single-record format: fold it into the keyed map under its fingerprint.
    fp = raw.get('refresh_token_sha12')
    if isinstance(fp, str) and isinstance(raw.get('expires_at'), str):
        return {fp: {k: raw[k] for k in ('minted_at', 'expires_at', 'ttl_hours') if k in raw}}
    return {}


def _prune_expired(
    tokens: dict[str, dict[str, Any]],
    now: datetime.datetime,
) -> dict[str, dict[str, Any]]:
    """Drop entries whose tracked expiry is already past, so the file stays bounded.

    Unparseable entries are kept (conservative -- a bad timestamp should not silently
    discard tracking).

    :param tokens: The fingerprint->entry map.
    :param now: The reference time.
    :return: The map without expired entries.
    """
    kept: dict[str, dict[str, Any]] = {}
    for fp, entry in tokens.items():
        exp = entry.get('expires_at')
        try:
            if not isinstance(exp, str) or parse_expiry(exp) > now:
                kept[fp] = entry
        except (ValueError, TypeError):
            kept[fp] = entry
    return kept


def _tracked_refresh_expiry(
    refresh_token: str,
) -> datetime.datetime | None:
    """When the given refresh token expires -- if this tool minted (and tracked) it.

    Looks the token up by fingerprint, so each selected store's own refresh token
    is tracked independently.

    :param refresh_token: The refresh token to look up.
    :return: The tracked expiry, or ``None`` if unknown: no/unreadable state file, or
        no entry for this token (it was created outside this tool, e.g. by
        `kiro-cli login`, or belongs to a different store not yet minted here).
    """
    if not refresh_token:
        return None
    entry = _read_refresh_state().get(sha12(refresh_token))
    if not entry or not isinstance(entry.get('expires_at'), str):
        if CONFIG.state_file.is_file():
            log.debug('no tracked expiry for this refresh token (minted elsewhere / different store)')
        return None
    try:
        return parse_expiry(entry['expires_at'])
    except (ValueError, TypeError) as e:
        log.debug('could not parse tracked refresh expiry: %s', e)
        return None


def _record_refresh_mint(
    refresh_token: str,
    minted_at: datetime.datetime,
) -> None:
    """Persist the freshly minted refresh token's fingerprint and derived expiry
    (``minted_at`` + ``KIRO_REFRESH_TTL_HOURS``, the org's IdC session duration).

    Read-modify-write so several stores' tokens accumulate side by side (keyed by
    fingerprint); expired entries are pruned on the way. A write failure is non-fatal:
    the renewal itself already succeeded; losing the state only costs one extra mint
    on the next cold start.

    :param refresh_token: The refresh token that was just minted.
    :param minted_at: When it was minted (UTC).
    """
    expires_at = minted_at + datetime.timedelta(hours=CONFIG.refresh_ttl_hours)
    tokens = _prune_expired(_read_refresh_state(), minted_at)
    tokens[sha12(refresh_token)] = {
        'minted_at': minted_at.isoformat(timespec='seconds'),
        'expires_at': expires_at.isoformat(timespec='seconds'),
        'ttl_hours': CONFIG.refresh_ttl_hours,
    }
    try:
        atomic_write_json(CONFIG.state_file, {'tokens': tokens})
        log.info(
            'refresh-token expiry tracked: %s (ttl %.1f h)',
            expires_at.isoformat(timespec='seconds'),
            CONFIG.refresh_ttl_hours,
        )
    except OSError as e:
        log.warning('could not write refresh-token state %s: %s (next cold start will re-mint)', CONFIG.state_file, e)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect.

    `urllib` forwards the ``Authorization`` header across a redirect to another host.
    The Q Developer endpoint never legitimately redirects, so a redirect is treated as
    an error instead of being followed with a bearer token attached.
    """

    def redirect_request(self, *_a: object, **_k: object) -> None:
        """Decline to build a follow-up request (urllib then raises `HTTPError`)."""
        return


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect)


def _list_available_profiles(
    access_token: str,
    region: str,
) -> list[dict[str, str]]:
    """Call ``AmazonCodeWhispererService.ListAvailableProfiles`` (Q Developer control
    plane, AWS JSON 1.0, bearer-authed) for the profiles this token is entitled to.

    :param access_token: The bearer access token.
    :param region: AWS region hosting the Q Developer endpoint (the session region).
    :return: The available profiles, each with ``arn`` / ``profileName``. Entries that
        are not objects with a string ``arn`` are dropped.
    :raises ConfigurationError: `region` is not a valid region name (it is placed in
        the URL the bearer token is sent to).
    :raises ValueError: The reply is not valid JSON or is implausibly large.
    :raises TypeError: The reply is JSON but not an object.
    """
    url = Q_ENDPOINT.format(region=validate_region(region))
    profiles: list[dict[str, str]] = []
    next_token: str | None = None
    for _ in range(MAX_PROFILE_PAGES):
        payload = {'nextToken': next_token} if next_token else {}
        req = urllib.request.Request(  # noqa: S310 -- fixed https AWS endpoint
            url,
            data=json.dumps(payload).encode(),
            method='POST',
            headers={
                'X-Amz-Target': Q_LIST_PROFILES_TARGET,
                'Content-Type': 'application/x-amz-json-1.0',
                'Authorization': f'Bearer {access_token}',
            },
        )
        with _NO_REDIRECT_OPENER.open(req, timeout=CONFIG.profile_api_timeout_seconds) as resp:
            body = resp.read(MAX_PROFILE_RESPONSE_BYTES + 1)
        if len(body) > MAX_PROFILE_RESPONSE_BYTES:
            raise ValueError('ListAvailableProfiles reply is implausibly large')
        data = json.loads(body)
        if not isinstance(data, dict):
            raise TypeError('ListAvailableProfiles reply is not a JSON object')
        profiles.extend(p for p in data.get('profiles') or [] if isinstance(p, dict) and isinstance(p.get('arn'), str))
        next_token = data.get('nextToken')
        if not next_token:
            break
    return profiles


def _profile_matches_pin(
    profile: dict[str, str],
    name_key: str,
) -> bool:
    """Whether `profile` is the one the ``--profile-arn`` / ``KIRO_PROFILE_ARN`` pin names.

    The single place the pin is interpreted: it may be given as the profile's ARN or as
    its profile name. Callers pass which key holds the name, because the API
    (``profileName``) and the canonical store model (``profile_name``) differ.

    :param profile: A profile from the API or from a store.
    :param name_key: The key holding the profile's name in `profile`.
    :return: ``True`` if a pin is set and names this profile.
    """
    pin = CONFIG.profile_arn
    return bool(pin) and pin in (profile.get('arn'), profile.get(name_key))


def _select_profile(
    profiles: list[dict[str, str]],
) -> dict[str, str] | None:
    """Choose which profile to store: the CONFIG.profile_arn pin if set, else the
    sole one, else the first (warning that others exist).

    :param profiles: The available profiles from `_list_available_profiles`.
    :return: The chosen profile, or ``None`` if the list is empty.
    """
    if CONFIG.profile_arn:
        for p in profiles:
            if _profile_matches_pin(p, 'profileName'):
                return p
        log.warning(
            '--profile-arn / KIRO_PROFILE_ARN=%s is not among the available profiles; falling back.',
            CONFIG.profile_arn,
        )
    if not profiles:
        return None
    if len(profiles) > 1:
        chosen = profiles[0]
        # List EVERY candidate with its arn (marking the default), so the user can
        # copy the arn of whichever one they want -- including the current default --
        # into --profile-arn / KIRO_PROFILE_ARN to pin it.
        listing = '\n'.join(
            f'  {p.get("arn")}  {p.get("profileName")}' + ('  <- using (default)' if p is chosen else '')
            for p in profiles
        )
        log.warning(
            '%d Q Developer profiles available; defaulting to the first. '
            'Pin one with --profile-arn ARN (or KIRO_PROFILE_ARN):\n%s',
            len(profiles),
            listing,
        )
    return profiles[0]


def _ensure_profile(
    access_token: str,
    region: str,
    store: StoreSession,
) -> None:
    """Make the store's Q Developer profile match what it should be, so chat requests
    carry the right profileArn.

    Two cases need work; every other one returns without a network call:
      * no profile is stored -- kiro-cli wipes it at ``logout``, and a freshly minted
        login has none, so every chat request would fail 'profileArn is required';
      * a ``--profile-arn`` / ``KIRO_PROFILE_ARN`` pin (ARN or profile name) names a
        different profile than the one stored -- the pin is an explicit choice and wins.
    The profiles are resolved the way kiro-cli does (ListAvailableProfiles), and the
    chosen one is written in the store's own shape.

    When a profile that was already stored is REPLACED, a warning names the app (each
    store gets its own) and says a running instance may need a restart: the Kiro CLI
    and IDE read the profile when they start, so a running one keeps sending the old
    profileArn until it is restarted.

    Best-effort: a failure here never fails the (already successful) renewal. A pin
    that matches none of the available profiles never replaces a stored profile with
    an arbitrary default.

    :param access_token: A valid bearer access token for this store's session.
    :param region: The session region hosting the Q Developer endpoint.
    :param store: The open store session to read/write the profile through.
    """
    app = store.app_label
    existing = store.read_profile()
    if existing is not None and (not CONFIG.profile_arn or _profile_matches_pin(existing, 'profile_name')):
        return  # already selected and not contradicting an explicit pin -- leave it
    try:
        profiles = _list_available_profiles(access_token, region)
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
        TypeError,
        http.client.HTTPException,
        ConfigurationError,
    ) as e:
        log.warning(
            "%s: could not list Q Developer profiles (%s); chat may fail with 'profileArn is required' "
            'or keep using the previously stored profile.',
            app,
            e,
        )
        return
    chosen = _select_profile(profiles)
    if chosen is None:
        log.warning(
            "%s: no Q Developer profile available for this token; chat will fail with 'profileArn "
            "is required'. Check the IAM Identity Center assignment.",
            app,
        )
        return
    if existing is not None and not _profile_matches_pin(chosen, 'profileName'):
        return  # the pin matched nothing; don't replace the stored profile with an arbitrary default
    try:
        store.write_profile({'arn': chosen['arn'], 'profile_name': chosen.get('profileName', '')})
    except DbWriteError as e:
        log.warning('%s: could not store the Q Developer profile: %s', app, e)
        return
    if existing is not None and existing.get('arn') != chosen['arn']:
        log.warning(
            '%s: Q Developer profile changed from %s (%s) to %s (%s). A %s that is already running may need '
            'to be restarted for the profile change to take effect.',
            app,
            existing.get('profile_name') or '?',
            existing.get('arn'),
            chosen.get('profileName') or '?',
            chosen['arn'],
            app,
        )
        return
    log.info('%s: established Q Developer profile %s (%s)', app, chosen.get('profileName'), chosen['arn'])


@contextlib.contextmanager
def open_store() -> Generator[tuple[sqlite3.Connection, dict[str, str]]]:
    """Open the CLI auth store, yielding the legacy ``(con, rows)`` pair.

    A thin compatibility wrapper over `KiroCliStore`: the renewal engine now talks to
    stores through the `StoreSession` abstraction, but `load_rows` and the store tests
    still want the raw connection plus an ``auth_kv`` snapshot. The store owns and
    closes the connection on the way out.

    :return: Context manager yielding ``(con, rows)`` -- the live writable connection
        and a snapshot of the ``auth_kv`` table.
    :raises StoreError: The DB is missing (non-retryable) or unreadable (retryable).
    """
    with KiroCliStore(CONFIG).open() as sess:
        yield sess.con, sess.rows


def load_rows() -> dict[str, str]:
    """Read-only snapshot of auth_kv; no connection escapes to the caller.

    :return: The ``auth_kv`` table as a key -> value dict.
    """
    with KiroCliStore(CONFIG).open(read_only=True) as sess:
        return sess.rows


def _launch(
    p: Playwright,
    headless: bool,
) -> BrowserContext:
    """Launch the dedicated Chrome profile as a persistent context.

    :param p: The active sync-Playwright driver.
    :param headless: Run the browser without a visible window.
    :return: The launched persistent browser context.
    """
    return p.chromium.launch_persistent_context(
        user_data_dir=str(CONFIG.ded_profile),
        channel=CONFIG.browser_channel,
        headless=headless,
        args=['--profile-directory=Default', '--no-first-run', '--no-default-browser-check'],
        # Keep Playwright's hermetic-test switches away from this profile: they
        # disable the extension machinery that carries the device's Primary Refresh
        # Token, and the org's Conditional Access policy refuses a browser that
        # cannot present it (see SSO_BLOCKING_DEFAULT_ARGS).
        ignore_default_args=list(SSO_BLOCKING_DEFAULT_ARGS),
    )


def _detach_node_debugger() -> None:
    """Keep VS Code's JavaScript auto-attach away from Playwright's Node driver.

    VS Code's integrated terminal exports ``NODE_OPTIONS=--require .../js-debug/
    bootloader.js`` plus ``VSCODE_INSPECTOR_OPTIONS`` so it can debug Node processes
    started from the terminal. Playwright's driver is a Node process, so it inherits
    them and comes up with a debugger attached -- and a debugged Node process does
    NOT exit when its work is done: it prints 'Waiting for the debugger to
    disconnect...' and blocks on the debug session.

    The visible symptom is `setup` appearing to hang AFTER the browser window is
    closed, which is also the moment the user is told the command is finished -- so
    the stall reads as a bug in this tool. Nothing here is ever debugged from the
    JavaScript side, so the variables are simply dropped for our child processes.

    Only the js-debug parts of ``NODE_OPTIONS`` are removed; any other flags the user
    set there survive.
    """
    for var in _JS_DEBUG_ENV:
        os.environ.pop(var, None)
    node_options = os.environ.get('NODE_OPTIONS')
    if not node_options:
        return
    cleaned = _JS_DEBUG_REQUIRE.sub('', node_options).strip()
    if cleaned == node_options:
        return
    log.debug('dropping the VS Code js-debug bootloader from NODE_OPTIONS for child processes')
    if cleaned:
        os.environ['NODE_OPTIONS'] = cleaned
    else:
        os.environ.pop('NODE_OPTIONS', None)


def _sso_extension_forced() -> bool:
    """Whether Chrome policy force-installs the Microsoft SSO extension on this machine.

    Read from the registry rather than assumed, so unmanaged machines (where the
    extension will never appear) do not pay the wait in `_await_sso_extension`. The
    force-install/PRT mechanism is Windows-only, so this is a no-op elsewhere -- the
    ``sys.platform`` guard also keeps mypy from type-checking the Windows-only
    ``winreg`` calls on other platforms.

    :return: ``True`` if `SSO_EXTENSION_ID` appears in Chrome's ExtensionInstallForcelist.
    """
    if sys.platform != 'win32':
        return False
    import winreg  # noqa: PLC0415 -- Windows-only

    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(root, _FORCELIST_SUBKEY) as key:
                count = winreg.QueryInfoKey(key)[1]
                for i in range(count):
                    value = winreg.EnumValue(key, i)[1]
                    if isinstance(value, str) and value.startswith(SSO_EXTENSION_ID):
                        return True
        except OSError as e:
            log.debug('no Chrome force-install policy under this root (%s)', e)
    return False


def _sso_extension_installed() -> bool:
    """Whether the Microsoft SSO extension's files are present in the dedicated profile.

    Presence on disk is NOT readiness: Chrome creates the directory before the
    extension is verified and enabled, and leaves it behind when the extension is
    disabled. This answers only "has Chrome ever downloaded it here?", which is
    enough to decide whether a machine should pay the readiness wait at all;
    `_sso_extension_state` answers whether the extension actually works.

    :return: ``True`` if the extension's directory exists under the profile.
    """
    return (CONFIG.ded_profile / 'Default' / 'Extensions' / SSO_EXTENSION_ID).is_dir()


def _sso_extension_state(
    page: Page,
) -> str:
    """Ask Chrome whether the Microsoft SSO extension is actually loaded.

    Reads `EXT_INTERNALS_URL`, which renders Chrome's extension registry as JSON --
    the authoritative source, because it reports both ``registry_status`` and the
    ``disable_reasons``. That makes a present-but-disabled extension (the state that
    silently breaks every login) distinguishable from a working one.

    Navigates the page it is given, so callers must call it BEFORE sending that page
    to the IdP.

    :param page: A page of the dedicated context, navigated to Chrome's registry.
    :return: ``'ENABLED'``, ``'CORRUPTED'`` (wipe the profile to recover),
        ``'DISABLED'`` (disabled for some other reason), ``'ABSENT'`` (not
        registered at all), or ``'UNKNOWN'`` -- the last meaning the registry could
        not be read, which is never treated as a failure, only as "no verdict".
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415

    try:
        page.goto(EXT_INTERNALS_URL, wait_until='domcontentloaded')
        entries = json.loads(page.inner_text('body'))
    except (PWError, json.JSONDecodeError, TypeError) as e:
        log.debug('could not read %s (%s); extension state unknown', EXT_INTERNALS_URL, e)
        return 'UNKNOWN'
    if not isinstance(entries, list):
        log.debug('%s did not render a list; extension state unknown', EXT_INTERNALS_URL)
        return 'UNKNOWN'
    for entry in entries:
        if not isinstance(entry, dict) or entry.get('id') != SSO_EXTENSION_ID:
            continue
        reasons = entry.get('disable_reasons') or []
        if entry.get('registry_status') == 'ENABLED' and not reasons:
            return 'ENABLED'
        if EXT_CORRUPTED_REASON in reasons:
            return 'CORRUPTED'
        log.debug(
            'the SSO extension is registered but not usable: status=%s reasons=%s',
            entry.get('registry_status'),
            reasons,
        )
        return 'DISABLED'
    return 'ABSENT'


def _await_sso_extension(
    page: Page,
) -> str:
    """Wait until the Microsoft SSO extension is ENABLED, before the login navigates.

    Chrome installs and verifies policy-forced extensions asynchronously, moments
    AFTER the browser is usable, so navigating to the start URL first is a race: the
    IdP is reached by a browser that cannot present the device's PRT, and the sign-in
    then either falls back to the IdP's own sign-in form (exactly what the silent
    login exists to avoid) or is refused outright by Conditional Access.

    Readiness is Chrome's ``ENABLED`` verdict, NOT the presence of the extension's
    directory: on a fresh profile that directory appears seconds before the extension
    is usable, and in a profile whose extension Chrome has flagged
    ``DISABLE_CORRUPTED`` it is there forever while the extension never loads.

    Never fatal: without the extension a login is still worth attempting (it merely
    has to survive without device-compliance signaling), and it is the caller that
    decides what to do about ``'CORRUPTED'``.

    :param page: A page of the dedicated context; it gets navigated to Chrome's
        extension registry, so pass one that has not reached the IdP yet.
    :return: The final `_sso_extension_state` verdict.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415

    if not _sso_extension_installed() and not _sso_extension_forced():
        # Unmanaged machine: the extension will never appear, so do not pay the wait.
        log.debug('the Microsoft SSO extension is neither present nor force-installed by policy')
        return 'ABSENT'
    deadline = time.monotonic() + CONFIG.sso_extension_timeout_seconds
    announced = False
    while True:
        state = _sso_extension_state(page)
        if state == 'ENABLED':
            if announced:
                log.info('Microsoft SSO extension is enabled.')
            return state
        if state == 'CORRUPTED':
            # Terminal without a wipe: Chrome re-downloads the extension on every
            # launch and re-flags it, so waiting only piles up unusable copies.
            log.warning(
                'Chrome has flagged the Microsoft SSO extension as corrupted in the dedicated '
                'profile. It will never load there, so the IdP cannot see this device as '
                'compliant; the profile has to be wiped to recover.'
            )
            return state
        if time.monotonic() >= deadline:
            # cspell:disable
            log.warning(
                'The Microsoft SSO extension did not become usable within %ss (state: %s). The '
                'login is still attempted, but expect it to need a manual sign-in, or to end on '
                '"You can\'t get there from here" / "Der Wechsel von hier nach dort ist nicht '
                'moeglich" -- which is the device-compliance check refusing the browser. Check '
                'Chrome policy and retry.',
                CONFIG.sso_extension_timeout_seconds,
                state,
            )
            # cspell:enable
            return state
        if not announced:
            log.info(
                'Waiting for Chrome to install and enable the Microsoft SSO extension (%s) in '
                'the dedicated profile; the IdP needs it to see this device as compliant...',
                SSO_EXTENSION_ID,
            )
            announced = True
        try:
            page.wait_for_timeout(CONFIG.extension_poll_ms)
        except PWError as e:
            log.debug('browser closed while waiting for the SSO extension: %s', e)
            return 'UNKNOWN'


def _profile_established() -> bool:
    """Whether the dedicated Chrome profile has actually been set up.

    A leftover EMPTY directory (e.g. from a canceled `setup`, which creates the
    dir before the browser launches) does not count as established.

    :return: ``True`` if the profile directory exists and is non-empty.
    """
    return CONFIG.ded_profile.is_dir() and any(CONFIG.ded_profile.iterdir())


#: What marks a directory as a Chrome user-data dir. `_wipe_profile` refuses to delete
#: a non-empty directory that has none of these, so a mistyped ``--refresh-profile``
#: cannot turn ``setup --reset`` into "delete this folder".
_CHROME_PROFILE_MARKERS = ('Default', 'Local State')


def _wipe_profile(
    reason: str,
) -> None:
    """Delete the dedicated Chrome profile.

    Deletion is guarded: the path must not be a filesystem root or the user's home
    directory, and a non-empty directory must look like a Chrome profile
    (`_CHROME_PROFILE_MARKERS`). The location is user-configurable
    (``--refresh-profile`` / ``KIRO_REFRESH_PROFILE``), so it is not trusted blindly.

    :param reason: Why it is being wiped (logged, so the user sees the cause).
    :raises ProfileWipeError: The path is unsafe to delete, or a browser still holds
        files in the profile.
    """
    profile = CONFIG.ded_profile
    if not profile.exists():
        return
    resolved = profile.resolve()
    if resolved == Path(resolved.anchor) or resolved == Path.home().resolve():
        raise ProfileWipeError(f'refusing to wipe {resolved}: it is a filesystem root or your home directory.')
    if profile.is_symlink() or (
        any(resolved.iterdir()) and not any((resolved / marker).exists() for marker in _CHROME_PROFILE_MARKERS)
    ):
        raise ProfileWipeError(
            f'refusing to wipe {resolved}: it does not look like a Chrome profile directory '
            f'(no {" / ".join(_CHROME_PROFILE_MARKERS)}). Check --refresh-profile / KIRO_REFRESH_PROFILE, '
            f'or delete the folder yourself.'
        )
    log.info('wiping the dedicated profile at %s (%s)', profile, reason)
    try:
        shutil.rmtree(profile)
    except OSError as e:
        raise ProfileWipeError(
            f'could not wipe the dedicated profile: {e}\n'
            f'Close any browser still using it (dedicated renewals, the Playwright MCP) and retry.'
        ) from e


def _browser_closed(
    err: BaseException,
) -> bool:
    """Whether a Playwright error means the browser/page is simply GONE.

    Playwright raises `TargetClosedError` for a vanished target but only exports it
    from `playwright._impl._errors` -- a private module this tool will not import,
    since a rename there would break the import itself rather than this one check.
    The class NAME is part of the public error surface (it is what users see in
    tracebacks), so it is matched by name, with the message as a second chance for
    the calls that report a closed target as a plain `Error`.

    This is the difference between "a human closed the window" and "the browser
    broke", and the two want opposite advice -- see `BrowserClosedError`.

    :param err: The exception raised by a Playwright call.
    :return: ``True`` if the target is gone rather than misbehaving.
    """
    if type(err).__name__ == 'TargetClosedError':
        return True
    text = str(err).lower()
    return 'has been closed' in text or 'target closed' in text or 'browser has disconnected' in text


def _browser_not_installed(
    err: BaseException,
) -> bool:
    """Whether a Playwright launch error means the selected browser is not installed.

    Playwright reports a missing channel distinctively, e.g. "Chromium distribution
    'chrome' is not found at .../chrome. Run \"playwright install chrome\"" (observed),
    or "Executable doesn't exist at ...". Matched by that signature so it can be told
    apart from a busy profile (`ChromeLaunchError`) and get its own advice.

    :param err: The exception raised by the launch.
    :return: ``True`` if the browser binary is absent.
    """
    text = str(err).lower()
    return 'is not found at' in text or "executable doesn't exist" in text or 'playwright install' in text


def _launch_profile(
    p: Playwright,
    headless: bool,
) -> BrowserContext:
    """Launch the dedicated profile, translating launch failures into typed errors.

    Single place for what used to be the same try/except repeated at every flow's
    entry: four copies of the "is it busy?" advice drift, and one of them was wrong
    whenever the real cause was a closed window rather than a held lock.

    :param p: The active sync-Playwright driver.
    :param headless: Run the browser without a visible window.
    :raises BrowserClosedError: The browser went away during launch (user closed it).
    :raises BrowserNotInstalledError: The selected browser channel is not installed.
    :raises ChromeLaunchError: The profile could not be launched (usually busy).
    :return: The launched persistent browser context.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415

    try:
        return _launch(p, headless=headless)
    except PWError as e:
        if _browser_closed(e):
            raise BrowserClosedError(
                f'the dedicated browser closed while it was starting up: {e}\n'
                f'Nothing is wrong with the profile -- just re-run the command and leave the window open.'
            ) from e
        if _browser_not_installed(e):
            raise BrowserNotInstalledError(
                f"the selected browser '{CONFIG.browser_channel}' is not installed, so the dedicated "
                f'profile could not launch: {e}\n'
                f'Install that browser, or choose another with --browser / KIRO_BROWSER (e.g. chrome, msedge).'
            ) from e
        raise ChromeLaunchError(
            f"could not launch the dedicated browser profile ('{CONFIG.browser_channel}'): {e}\n"
            f'If a dedicated browser is already open (a dedicated renewal, the Playwright MCP), '
            f'close it and retry.'
        ) from e


def _silent_login_attempt(
    start_url: str,
    headless: bool,
) -> tuple[str, str]:
    """One attempt at a hands-off login in the dedicated profile.

    :param start_url: The IAM Identity Center start URL to open.
    :param headless: Drive the browser without a visible window.
    :raises ChromeLaunchError: The profile could not be launched (usually busy).
    :return: ``(verdict, extension_state)`` -- the `_login_verdict` reached (or
        ``'UNKNOWN'``) together with the `_sso_extension_state` this attempt ran
        with, which is what tells the caller a retry is worth anything.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415
    from playwright.sync_api import sync_playwright  # noqa: PLC0415

    with sync_playwright() as p:
        ctx = _launch_profile(p, headless=headless)
        ext = 'UNKNOWN'
        try:
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            # Readiness BEFORE the navigation: this is the race that otherwise sends a
            # browser without the device's PRT to the IdP and turns a silent login
            # into a sign-in form.
            ext = _await_sso_extension(page)
            page.goto(start_url, wait_until='domcontentloaded')
            deadline = time.monotonic() + CONFIG.silent_login_timeout_seconds
            while time.monotonic() < deadline:
                verdict = _login_verdict(page)
                if verdict is not None:
                    return verdict, ext
                page.wait_for_timeout(CONFIG.poll_tick_ms)
            log.debug('silent login reached no verdict within %ss', CONFIG.silent_login_timeout_seconds)
            return 'UNKNOWN', ext  # noqa: TRY300
        except PWError as e:
            # Advisory like the probe: a browser failure here must not become the
            # reason a renewal does not happen.
            log.debug('silent login failed in the browser (%s); verdict unknown', e)
            return 'UNKNOWN', ext
        finally:
            with contextlib.suppress(PWError):
                ctx.close()


def attempt_silent_login(
    start_url: str,
    headless: bool = True,
) -> str:
    """Log the dedicated profile in to IAM Identity Center WITHOUT a human.

    On an Entra-joined machine the Microsoft SSO extension hands Chrome the device's
    Primary Refresh Token, and the IdP completes the sign-in from that alone -- no
    credentials typed, no MFA prompt, no window for anyone to close. Verified end to
    end against the real org on a BRAND-NEW profile: start URL -> IdC -> IdP -> back
    at the portal in ~11-13s, headless as well as headed, and the full PKCE
    authorization (consent click included) in ~15s.

    This is what makes the profile's PERSISTED login optional. The session is
    re-established on demand, so an expired one stops being a precondition that only
    a human can restore -- which used to be the one failure no renewal could survive.

    A profile whose SSO extension Chrome has flagged corrupted can never log in
    silently, and Chrome does not repair it in place, so that single case is retried
    once on a wiped profile. Nothing else is retried here: the caller's own retry
    policy applies.

    :param start_url: The IAM Identity Center start URL to log in to.
    :param headless: Drive the browser without a visible window.
    :raises ChromeLaunchError: The profile could not be launched (usually busy).
    :raises ProfileWipeError: A corrupted profile could not be wiped for the retry.
    :return: ``'LIVE'`` (logged in), ``'LOGIN_REQUIRED'`` (the IdP insists on a
        human), ``'BLOCKED'`` (refused as non-compliant), or ``'UNKNOWN'``.
    """
    _ensure_profile_dir()
    log.info('attempting a silent login into the dedicated profile (headless=%s)...', headless)
    verdict, ext = _silent_login_attempt(start_url, headless)
    if verdict != 'LIVE' and ext == 'CORRUPTED':
        # The extension cannot recover in place; a fresh profile reinstalls it clean.
        _wipe_profile('Chrome had flagged the Microsoft SSO extension there as corrupted')
        _ensure_profile_dir()
        log.info('retrying the silent login on a freshly wiped profile...')
        verdict, _ = _silent_login_attempt(start_url, headless)
    if verdict == 'LIVE':
        log.info('silent login succeeded -- the dedicated profile is logged in, nobody was asked.')
    else:
        log.info('silent login did not establish a session (verdict: %s).', verdict)
    return verdict


def _ensure_logged_in(
    start_url: str,
    headless: bool,
) -> str:
    """Make sure the dedicated profile has a live SSO session, silently if it does not.

    Probes first, because a live session is the normal case and the probe is the
    cheaper question; only a genuine ``LOGIN_REQUIRED`` is worth a login attempt
    (``BLOCKED`` would be refused again, and ``UNKNOWN`` means the real flow should
    just try).

    :param start_url: The IAM Identity Center start URL.
    :param headless: Drive the browser without a visible window.
    :return: The final verdict -- see `probe_profile_session`.
    """
    verdict = probe_profile_session(start_url, headless=headless)
    if verdict != 'LOGIN_REQUIRED':
        return verdict
    log.info("the dedicated profile's SSO session is gone; no human needed if the device can vouch for itself.")
    return attempt_silent_login(start_url, headless=headless)


def do_setup(
    start_url: str,
    reset: bool = False,
    manual: bool = False,
) -> None:
    """Log the dedicated profile in, asking the human only if that is unavoidable.

    Tries the silent, PRT-backed login first (`attempt_silent_login`): on a managed,
    Entra-joined machine that establishes the session in seconds without a window,
    which is the normal outcome and makes this command a formality. Only when the
    IdP actually insists on a person does it fall back to the interactive flow -- a
    HEADED browser that waits for the window to be CLOSED (rather than blocking on
    input(), which keeps the event loop pumped and avoids the fragile
    sync-Playwright + stdin interaction on Windows).

    :param start_url: The IAM Identity Center start URL to log in to.
    :param reset: Wipe the dedicated profile first and set it up from scratch.
    :param manual: Skip the silent attempt and go straight to the browser window.
        For picking a different account, or re-authenticating against a policy that
        the device's PRT cannot satisfy on its own.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415
    from playwright.sync_api import sync_playwright  # noqa: PLC0415

    if reset:
        _wipe_profile('--reset')
    # Identify first-time setup even without --reset: a missing or empty profile
    # means there is no SSO session to reuse yet.
    if _profile_established():
        log.info('Reusing the existing dedicated profile.')
    else:
        log.info('Fresh dedicated profile (first-time setup).')
    _ensure_profile_dir()

    if manual:
        log.info('--manual: skipping the silent login and opening a browser window.')
    else:
        verdict = attempt_silent_login(start_url, headless=True)
        if verdict == 'LIVE':
            log.info(
                'Setup complete -- no interaction was needed. Renewals can now run '
                'hands-off; re-run this only if a renewal ever reports otherwise.'
            )
            return
        if verdict == 'BLOCKED':
            # The sign-in worked and the IdP refused the browser as non-compliant.
            # Worth trying by hand anyway: an interactive sign-in can satisfy a policy
            # that the device's PRT alone does not.
            log.warning(
                'The IdP refused the browser as non-compliant (its "You can\'t get there from '
                'here" page), so the device could not vouch for itself. Falling back to a manual '
                'sign-in, which may still satisfy the policy; if it does not, the Microsoft SSO '
                'extension or the device PRT is the thing to check (dsregcmd /status).'
            )
        else:
            log.info('A silent login was not possible (verdict: %s), so this needs a human.', verdict)
    log.info('Opening a dedicated Chrome profile at: %s', CONFIG.ded_profile)
    log.info('Starting browser (this can take several seconds the first time)...')
    # KeyboardInterrupt propagates to main() (the context managers close the browser
    # on the way up); main() is the single place that handles Ctrl+C.
    with sync_playwright() as p:
        ctx = _launch_profile(p, headless=False)
        try:
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            _await_sso_extension(page)
            page.goto(start_url, wait_until='domcontentloaded')
        except PWError as e:
            # Closed before the login page was even reached: a clean outcome, but NOT a
            # saved session -- say so, rather than letting a raw Playwright error escape
            # as a traceback (which would read as a bug in the tool).
            with contextlib.suppress(PWError):
                ctx.close()
            if _browser_closed(e):
                raise BrowserClosedError(
                    'the browser was closed before the login page finished loading, so no session '
                    'was saved. Re-run:\n  uv run kirov-session-manager setup'
                ) from e
            raise ChromeLaunchError(f'the browser failed before the login page was ready: {e}') from e
        log.info(
            'Log in to %s, complete any MFA, then CLOSE the browser window when done. '
            'Closing is the "I am finished" signal; Chrome then flushes the profile to '
            'disk, so the command can take a few more seconds to exit -- it is done when '
            'it prints "Session saved to the dedicated profile."',
            start_url,
        )
        # Pump the loop until the user closes the window (wait_for_timeout raises
        # once the context is gone), with an overall safety cap.
        deadline = time.monotonic() + CONFIG.setup_timeout_seconds
        while time.monotonic() < deadline:
            try:
                page.wait_for_timeout(CONFIG.poll_tick_ms)
            except PWError:
                break  # browser/context closed by the user -> done
        else:
            with contextlib.suppress(PWError):
                ctx.close()
            raise SetupTimeoutError(
                f'setup timed out after {CONFIG.setup_timeout_seconds // 60} minutes without the window being closed'
            )
        # Acknowledge the close BEFORE the teardown blocks: Chrome still has to write
        # the freshly-minted SSO cookies out, and Playwright waits for that process to
        # exit. Without this line the terminal just sits there, which reads as a hang.
        log.info('Browser closed -- saving the session (waiting for Chrome to finish writing the profile)...')
        # Tear the context down HERE rather than leaving it to the `with` block, so the
        # flush happens between the two log lines and is attributable.
        with contextlib.suppress(PWError):
            ctx.close()
    log.info('Session saved to the dedicated profile.')


def _visible(
    page: Page,
    selector: str,
) -> bool:
    """Whether `selector` matches a visible element on the page.

    :param page: The page to inspect (mid-navigation is fine -- that reads as False).
    :param selector: A CSS selector.
    :return: ``True`` if a matching element is present and visible.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415

    try:
        el = page.query_selector(selector)
        return el is not None and el.is_visible()
    except PWError as e:
        log.debug('selector lookup failed for %s (page mid-navigation?): %s', selector, e)
        return False


def _approve_control(
    page: Page,
) -> tuple[Any, str] | tuple[None, None]:
    """The approve control on the consent page currently shown, if there is one.

    Identified purely by the pages' own markup (`APPROVE_SELECTORS`), which is the
    same in every display language. Nothing falls back to reading labels: see the
    note on `APPROVE_SELECTORS` for why a guess is worse than a stop here.

    :param page: The page currently showing a consent page.
    :return: ``(element, intent)`` -- the control and what clicking it does, for the
        log line -- or ``(None, None)`` when no approve control is visible, including
        while the page is mid-navigation, so callers simply retry.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415

    for intent, selector in APPROVE_SELECTORS:
        try:
            el = page.query_selector(selector)
        except PWError as e:
            log.debug('_approve_control: %s lookup failed (page mid-navigation?): %s', selector, e)
            return None, None
        try:
            if el is not None and el.is_visible():
                return el, intent
        except PWError as e:
            log.debug('_approve_control: skipping a stale/detached element: %s', e)
    return None, None


def _consent_succeeded(
    page: Page,
) -> bool:
    """Whether the 'request approved' success page is showing.

    Markup only (`SUCCESS_SELECTOR`); the page's wording is never consulted.

    :param page: The page to inspect.
    :return: ``True`` if the approval is confirmed.
    """
    return _visible(page, SUCCESS_SELECTOR)


def _device_compliance_refused(
    page: Page,
) -> bool:
    """Whether the IdP is refusing the browser because it could not prove the device's state.

    Read from the AADSTS code Microsoft Entra renders into its error page
    (`DEVICE_COMPLIANCE_ERROR_CODES`), never from the page's wording, which follows
    the user's display language. Every other page -- AWS's own, Entra's sign-in form,
    an Entra error with a different code -- reads as ``False``.

    :param page: The page to inspect (mid-navigation is fine -- that reads as False).
    :return: ``True`` if Conditional Access refused the device.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415

    try:
        code = page.evaluate(_ENTRA_ERROR_CODE_JS)
    except PWError as e:
        log.debug('_device_compliance_refused: lookup failed (page mid-navigation?): %s', e)
        return False
    if code in DEVICE_COMPLIANCE_ERROR_CODES:
        log.debug('Conditional Access refused the device (AADSTS%s).', code)
        return True
    return False


def _login_verdict(
    page: Page,
) -> str | None:
    """Read the page for a verdict on the profile's SSO session.

    All three signals are positive sightings, so a verdict is conclusive the moment
    it appears and nothing has to be inferred from a timer:
      * the AWS access portal's own markup -> the session is live;
      * a visible sign-in form -> the session is gone (a form paints only on a
        genuine logout, never during the transient redirects of an SSO re-auth);
      * Entra's device-compliance error code -> the sign-in worked and was refused.

    :param page: The page to inspect (mid-navigation is fine -- that reads as None).
    :return: ``'LIVE'``, ``'LOGIN_REQUIRED'``, ``'BLOCKED'``, or ``None`` when the
        page has not reached any of them yet.
    """
    if _visible(page, PORTAL_MARKER_SELECTOR):
        return 'LIVE'
    if _sign_in_form_visible(page):
        return 'LOGIN_REQUIRED'
    if _device_compliance_refused(page):
        return 'BLOCKED'
    return None


def _ensure_profile_dir() -> None:
    """Create the dedicated Chrome profile directory if it is not there yet.

    A missing or empty profile is no longer a reason to refuse: the silent,
    PRT-backed login establishes the SSO session on demand, so a fresh profile is a
    valid starting point for every flow rather than an error to send the human to
    `setup` for.
    """
    CONFIG.ded_profile.mkdir(parents=True, exist_ok=True)


def _dismiss_cookie_banner(
    page: Page,
) -> None:
    """Get AWS's cookie-consent banner out of the way before a consent click.

    The 'awsccc' banner overlays the page (``div#awsccc-sb-ux-c``) and intercepts
    pointer events, so the consent-button click times out with
    '... subtree intercepts pointer events'. Prefer clicking its Accept-all button;
    fall back to removing the overlay element outright. A no-op when the banner is
    absent, and never fatal.

    Neither branch is a one-off: the banner comes back on the next page, on a reload
    and in the next browser launch even though the `awsccc` / `awscccp` cookies are
    already set, and on the portal landing page its Accept button is not even
    rendered (only the overlay is), which leaves the removal branch as the only one
    that works there. Hence this runs before EVERY consent click rather than once
    per profile.

    :param page: The Playwright page currently showing a consent page.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415

    try:
        accept = page.query_selector('button[data-id="awsccc-cb-btn-accept"], button#awsccc-cb-btn-accept')
        if accept is not None and accept.is_visible():
            accept.click(timeout=CONFIG.click_timeout_ms)
            log.info('accepted the AWS cookie-consent banner')
            page.wait_for_timeout(CONFIG.page_settle_ms)
            return
        # Banner present but the accept button was not found: drop the intercepting
        # overlay so the click can land (it may reappear on the next page, which is
        # why this runs before every consent click).
        removed = page.evaluate(
            "() => { const o = document.getElementById('awsccc-sb-ux-c'); if (o) { o.remove(); return true; } "
            'return false; }',
        )
        if removed:
            log.info('removed the AWS cookie-consent overlay')
            page.wait_for_timeout(CONFIG.page_settle_ms)
    except PWError as e:
        log.debug('cookie-banner dismiss failed (continuing): %s', e)


def _sign_in_form_visible(
    page: Page,
) -> bool:
    """Whether the page is showing a sign-in form (i.e. the SSO session is gone).

    We deliberately do NOT treat sign-in URLs as logout: SSO re-auth redirects
    transiently through login/signin urls WITHOUT ever rendering a form, while a
    genuine logout paints the form -- so the visible input is the race-free signal
    (no timers, no waiting for a "stable" page).

    :param page: The page to inspect (mid-navigation is fine -- that reads as False).
    :return: ``True`` if an email or password input is visible.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415

    try:
        field = page.query_selector('input[type=email], input[type=password]')
        return field is not None and field.is_visible()
    except PWError as e:
        log.debug('sign-in form lookup failed (page mid-navigation?): %s', e)
        return False


def probe_profile_session(
    start_url: str,
    headless: bool = True,
) -> str:
    """Ask the dedicated profile whether its IAM Identity Center session is still live.

    Cheap and side-effect-free where it counts: it opens the start URL and looks for
    a sign-in form, so it spends no device-authorization request, approves nothing,
    and touches neither the auth store nor the sidecar state. It does take the
    dedicated profile's Chrome lock for a few seconds.

    Every verdict is a positive sighting (`_login_verdict`): the portal's own
    markup, a sign-in form, or the Conditional Access block page, whichever appears
    first. Seeing none of them is reported as ``'UNKNOWN'`` rather than guessed at;
    an org whose portal markup differs from ours gets an honest "no verdict", which
    callers already treat as "carry on".

    :param start_url: The IAM Identity Center start URL to open.
    :param headless: Drive the browser without a visible window.
    :raises ChromeLaunchError: The profile could not be launched (usually busy).
    :return: ``'LIVE'``, ``'LOGIN_REQUIRED'``, ``'BLOCKED'`` (the IdP refused the
        browser as non-compliant), or ``'UNKNOWN'`` -- the last meaning the browser
        never reached a verdict, which callers treat as "carry on", never as a
        reason to block a renewal.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415
    from playwright.sync_api import sync_playwright  # noqa: PLC0415

    _ensure_profile_dir()
    with sync_playwright() as p:
        ctx = _launch_profile(p, headless=headless)
        try:
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            page.goto(start_url, wait_until='domcontentloaded')
            # Poll rather than snapshot once: a slow IdP hand-off must not read as a
            # live session merely because nothing has painted yet.
            deadline = time.monotonic() + CONFIG.session_probe_timeout_seconds
            while time.monotonic() < deadline:
                verdict = _login_verdict(page)
                if verdict is not None:
                    return verdict
                page.wait_for_timeout(CONFIG.poll_tick_ms)
            # Nothing positive within the window, so there is no verdict to report.
            # This deliberately does NOT infer "live" from the absent sign-in form:
            # that inference reads the portal, an app landing page, an error page and
            # a blank tab all as success. UNKNOWN costs nothing -- callers treat it as
            # "carry on", and the real flow has its own grounded detection.
            log.debug('no positive marker within %ss; no verdict', CONFIG.session_probe_timeout_seconds)
            return 'UNKNOWN'  # noqa: TRY300
        except PWError as e:
            # The probe is advisory: a browser failure here must never become the
            # reason a renewal does not happen, so it degrades to no verdict.
            log.debug('session probe failed (%s); verdict unknown', e)
            return 'UNKNOWN'
        finally:
            with contextlib.suppress(PWError):
                ctx.close()


def _preflight_profile(
    start_url: str,
    headless: bool,
) -> None:
    """Make sure the profile can authorize BEFORE the renewal spends a device code.

    The consent walker would otherwise discover a dead session only after
    `start_device_auth` has been called -- costing a wasted request, an orphaned
    device code, and a slower, later failure. A dead session is no longer fatal
    though: `_ensure_logged_in` re-establishes it silently, and only an IdP that
    insists on a human (or refuses the device) stops the renewal here.

    :param start_url: The IAM Identity Center start URL to probe.
    :param headless: Drive the probe browser without a visible window.
    :raises ProfileNotReadyError: No session, and the silent login could not get one.
    :raises DeviceComplianceError: The IdP refused the browser as non-compliant.
    """
    verdict = _ensure_logged_in(start_url, headless)
    if verdict == 'BLOCKED':
        raise DeviceComplianceError(
            'the IdP refused the dedicated browser as non-compliant, so the sign-in cannot '
            'complete. Check that the Microsoft SSO extension is enabled in the dedicated '
            'profile and that this device still has a PRT (dsregcmd /status).'
        )
    if verdict == 'LOGIN_REQUIRED':
        raise ProfileNotReadyError(
            "the dedicated profile's SSO session has expired and the silent login could not "
            're-establish it, so the IdP wants a human. Re-run:\n  uv run kirov-session-manager setup'
        )
    if verdict != 'LIVE':
        # Inconclusive: the real flow has its own grounded detection, so let it try
        # rather than block a renewal on a probe that reached no verdict.
        log.warning('preflight could not confirm the profile is logged in; continuing with the renewal.')


def approve_in_dedicated(
    url: str,
    headless: bool,
) -> str:
    """Approve the device request in the dedicated profile.

    Walks the IAM Identity Center consent views, clicking the approve control each
    one shows, until the success view appears. Which control is which is decided by
    the views' own markup (see `APPROVE_SELECTORS`), so the walk does not depend on
    the display language, and the details link (`scope-expandable-link`) and the
    cancel/deny buttons can never be mistaken for the approve button.

    :param url: The ``verificationUriComplete`` consent URL from device authorization.
    :param headless: Drive the browser without a visible window.
    :return: ``'APPROVED'``, ``'LOGIN_REQUIRED'``, or ``'UNKNOWN'``.
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415
    from playwright.sync_api import sync_playwright  # noqa: PLC0415

    _ensure_profile_dir()
    with sync_playwright() as p:
        ctx = _launch_profile(p, headless=headless)
        try:
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            # The consent page federates to the IdP whenever the profile's session has
            # lapsed, and that hop needs the SSO extension -- so readiness is settled
            # before the page is sent anywhere near it.
            _await_sso_extension(page)
            page.goto(url, wait_until='domcontentloaded')

            # Wait for a consent control, the success page, or a sign-in form. The form
            # only paints on a genuine logout -- it never appears during the transient
            # redirects of an SSO re-auth -- so a single sighting is conclusive; no
            # stability timer needed. It is checked BEFORE the approve control as a
            # second line of defense: `CONFIRM_USER_CODE_SELECTOR` already confines the
            # generic primary-button id to the device-code view, and a visible form
            # settles "is this a sign-in?" whatever else the page shows.
            deadline = time.monotonic() + CONFIG.consent_wait_timeout_seconds
            while time.monotonic() < deadline:
                if _consent_succeeded(page):
                    log.info('approval confirmed (before any click).')
                    return 'APPROVED'
                if _sign_in_form_visible(page):
                    log.warning('dedicated profile is NOT logged in (saw a sign-in form).')
                    return 'LOGIN_REQUIRED'
                if _approve_control(page)[0] is not None:
                    break
                page.wait_for_timeout(CONFIG.poll_tick_ms)

            # Click the approve control on each consent page.
            for i in range(1, CONFIG.max_consent_steps + 1):
                if _consent_succeeded(page):
                    log.info('approval confirmed (success page %d).', i)
                    return 'APPROVED'
                if _sign_in_form_visible(page):
                    log.warning('dedicated profile is NOT logged in (saw a sign-in form).')
                    return 'LOGIN_REQUIRED'
                control, intent = _approve_control(page)
                if control is None:
                    page.wait_for_timeout(CONFIG.page_settle_ms)
                    continue
                _dismiss_cookie_banner(page)  # else its overlay intercepts the click
                try:
                    control.click(timeout=CONFIG.click_timeout_ms)
                    log.info('clicked the approve control: %s', intent)
                except PWError as e:
                    log.warning('click failed for the approve control (%s): %s', intent, e)
                page.wait_for_timeout(CONFIG.click_settle_ms)

            if _consent_succeeded(page):
                log.info('approval confirmed (success page %d).', CONFIG.max_consent_steps)
                return 'APPROVED'

            # Could not confirm -- capture a screenshot to diagnose.
            try:
                CONFIG.debug_shot.parent.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(CONFIG.debug_shot))
                log.warning('could NOT confirm approval; saved screenshot -> %s', CONFIG.debug_shot)
            except (PWError, OSError) as e:
                log.debug('could not save diagnostic screenshot: %s', e)
            return 'UNKNOWN'  # noqa: TRY300
        except PWError as e:
            # A window that simply went away is a human closing it, not a broken
            # browser -- saying so is the difference between an actionable message
            # and a puzzling one. Both are retryable: the device code is re-minted.
            if _browser_closed(e):
                raise BrowserClosedError(
                    'the dedicated browser was closed before the approval finished, so the device '
                    'request could not be confirmed. Your saved tokens are untouched -- just re-run '
                    'the command (leave the window alone while it works; it closes itself).'
                ) from e
            # Boundary wrap: an escaped Playwright error (goto, wait, ...) is an expected
            # transient browser failure, not a bug -- surface it as a retryable TokenError.
            raise TokenError(f'browser failed during consent approval: {e}') from e
        finally:
            with contextlib.suppress(PWError):
                ctx.close()


@contextlib.contextmanager
def _loopback_callback(
    state: str,
) -> Generator[tuple[str, dict[str, str]]]:
    """Serve the PKCE redirect target on a loopback port, for the duration of the block.

    The server is bound to an OS-assigned port BEFORE the redirect URI is chosen (so
    there is no window in which another process can take the port), and it answers
    until the block exits, when it is shut down and its socket closed -- on every
    path, so a failed attempt cannot leak a port or a thread into a long-running
    scheduler. Only ``GET /oauth/callback`` carrying the expected ``state`` is
    accepted; anything else (a stray request, a favicon fetch, another local
    process probing the port) gets a 404 and is ignored, so it can neither consume
    the one real redirect nor inject a code.

    :param state: The OAuth ``state`` value the redirect must carry.
    :return: Context manager yielding ``(redirect_uri, captured)``; ``captured`` is
        filled with the redirect's query parameters once a valid redirect arrives.
    :raises TokenError: No loopback port could be bound.
    """
    captured: dict[str, str] = {}

    class _CB(http.server.BaseHTTPRequestHandler):
        def do_GET(
            self,
        ) -> None:
            """Capture the OAuth redirect's query params into ``captured``."""
            parsed = urllib.parse.urlparse(self.path)
            query = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            if parsed.path != '/oauth/callback' or not secrets.compare_digest(
                query.get('state', '').encode(), state.encode()
            ):
                self.send_error(404)
                return
            captured.update(query)
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b'<html><body><h3>Kiro session renewed. This tab can be closed.</h3></body></html>')

        def log_message(self, *a: object, **b: object) -> None:
            """Suppress the default HTTP-server console logging.

            :param a: Ignored positional args of the base implementation.
            :param b: Ignored keyword args of the base implementation.
            """

    try:
        srv = http.server.HTTPServer(('127.0.0.1', 0), _CB)
    except OSError as e:
        raise TokenError(f'could not open a loopback port for the PKCE redirect: {e}') from e
    thread = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{srv.server_port}/oauth/callback', captured
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def pkce_login(  # noqa: PLR0915 -- one linear OAuth flow; splitting hurts traceability
    region: str,
    start_url: str,
    scopes: list[str],
    headless: bool,
) -> tuple[dict[str, Any], CreateTokenResponseTypeDef]:
    """Register a public client the SAME way kiro-cli does (PKCE: authorization_code
    + refresh_token) and complete the flow via the dedicated profile.

    Verified that the Kiro backend accepts tokens minted this way, so this is the
    correct recovery after `kiro-cli logout`.

    :param region: AWS region of the sso-oidc endpoint (e.g. ``eu-central-1``).
    :param start_url: The IAM Identity Center start URL (issuer).
    :param scopes: OAuth scopes to register and authorize.
    :param headless: Drive the browser without a visible window.
    :return: ``(registration, token_response)`` -- the auth-store registration row
        dict and the create-token response (accessToken / refreshToken / expiresIn).
    """
    from playwright.sync_api import Error as PWError  # noqa: PLC0415
    from playwright.sync_api import sync_playwright  # noqa: PLC0415

    validate_region(region)  # it is placed in the authorize URL below
    _ensure_profile_dir()

    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    state = secrets.token_urlsafe(16)
    clicked_any = False  # did we ever find a consent control? (no -> likely a login page)

    with _loopback_callback(state) as (redirect_uri, captured):
        # Register the client exactly like kiro-cli (public, PKCE grants, redirect URI).
        client = _oidc_client(region)
        try:
            reg = client.register_client(
                clientName='kiro-cli',
                clientType='public',
                grantTypes=['authorization_code', 'refresh_token'],
                redirectUris=[redirect_uri],
                issuerUrl=start_url,
                scopes=scopes,
            )
        except (BotoCoreError, ClientError) as e:
            raise RegisterClientError(f'register-client failed: {e}', retryable=_is_transient(e)) from e
        client_id, client_secret = reg['clientId'], reg['clientSecret']

        query = urllib.parse.urlencode(
            {
                'response_type': 'code',
                'client_id': client_id,
                'redirect_uri': redirect_uri,
                'state': state,
                'code_challenge_method': 'S256',
                'scopes': ' '.join(scopes),
                'code_challenge': challenge,
            }
        )
        authorize_url = f'https://oidc.{region}.amazonaws.com/authorize?{query}'

        with sync_playwright() as p:
            ctx = _launch_profile(p, headless=headless)
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                # The authorize URL federates to the IdP, which needs the SSO extension to
                # see this device as compliant -- settle readiness before navigating.
                _await_sso_extension(page)
                page.goto(authorize_url, wait_until='domcontentloaded')
                deadline = time.monotonic() + CONFIG.pkce_auth_timeout_seconds
                while time.monotonic() < deadline and not captured.get('code') and not captured.get('error'):
                    # A visible sign-in form only paints on a genuine logout, never during
                    # the transient redirects of an SSO re-auth -- so it is conclusive.
                    if _sign_in_form_visible(page):
                        raise ProfileNotReadyError(
                            "the dedicated profile's SSO session has expired and could not be "
                            're-established silently. Re-run:\n  uv run kirov-session-manager setup'
                        )
                    control, intent = _approve_control(page)
                    if control is None:
                        page.wait_for_timeout(CONFIG.nav_retry_tick_ms)  # retry until the deadline
                        continue
                    _dismiss_cookie_banner(page)  # else its overlay intercepts the click
                    try:
                        control.click(timeout=CONFIG.click_timeout_ms)
                        log.info('clicked the approve control: %s', intent)
                        clicked_any = True
                    except PWError as e:
                        log.debug('pkce_login: approve click failed (stale element?): %s', e)
                    page.wait_for_timeout(CONFIG.page_settle_ms)
            except PWError as e:
                if _browser_closed(e):
                    raise BrowserClosedError(
                        'the dedicated browser was closed before the sign-in finished. Your saved tokens '
                        'are untouched -- just re-run the command and leave the window alone while it works.'
                    ) from e
                # Boundary wrap: an escaped Playwright error is an expected transient browser
                # failure, not a bug -- surface it as a retryable TokenError.
                raise TokenError(f'browser failed during PKCE authorization: {e}') from e
            finally:
                with contextlib.suppress(PWError):
                    ctx.close()
        code = captured.get('code')
        denied = captured.get('error')

    if denied:
        raise TokenError(f'the authorization was refused by the IdP ({denied}).', retryable=False)
    if not code:
        if not clicked_any:
            # No consent control ever appeared and no code arrived: this is almost
            # certainly an unrecognized sign-in page, not a transient hiccup.
            raise ProfileNotReadyError(
                "no consent button was found and no authorization code arrived -- the dedicated profile's "
                'SSO session has likely expired or its cookies are gone. Re-run:\n'
                '  uv run kirov-session-manager setup'
            )
        raise TokenError('did not receive an authorization code before the timeout')

    try:
        token_response = client.create_token(
            clientId=client_id,
            clientSecret=client_secret,
            grantType='authorization_code',
            code=code,
            codeVerifier=verifier,
            redirectUri=redirect_uri,
        )
    except (BotoCoreError, ClientError) as e:
        raise TokenError(f'create-token failed: {e}') from e

    sec_exp = datetime.datetime.fromtimestamp(int(reg['clientSecretExpiresAt']), datetime.UTC).isoformat(
        timespec='seconds'
    )
    registration = {
        'client_id': client_id,
        'client_secret': client_secret,
        'client_secret_expires_at': sec_exp,
        'oauth_flow': 'Pkce',
        'region': region,
        'scopes': scopes,
    }
    return registration, token_response


def _is_transient(
    err: BaseException,
) -> bool:
    """Whether a boto failure is worth retrying.

    Network-level errors (BotoCoreError) and service throttling are transient; other
    API rejections (invalid/expired client, bad request) answer the same on every retry.

    :param err: The exception raised by a boto3 call.
    :return: ``True`` if a retry can plausibly succeed.
    """
    if isinstance(err, ClientError):
        return err.response.get('Error', {}).get('Code') in (
            'SlowDownException',
            'ThrottlingException',
            'InternalServerException',
        )
    return isinstance(err, BotoCoreError)


def _oidc_client(
    region: str,
) -> SSOOIDCClient:
    """A boto3 sso-oidc client.

    The OIDC bootstrap calls (register-client, start-device-authorization,
    create-token) are unauthenticated, so an UNSIGNED client is used to skip AWS
    credential resolution entirely.

    :param region: AWS region of the sso-oidc endpoint.
    :return: The unsigned boto3 ``sso-oidc`` client (typed via boto3-stubs).
    """
    return boto3.client('sso-oidc', region_name=region, config=BotoConfig(signature_version=UNSIGNED))


def _is_invalid_client(
    err: BaseException | None,
) -> bool:
    """Whether a boto failure is Identity Center rejecting the client itself.

    That is the one rejection a new client registration can fix (the PKCE login), so
    `_renew_cycle` falls back to it instead of failing.

    :param err: The exception raised by a boto3 call (``None`` if there was none).
    :return: ``True`` for ``InvalidClientException`` (an expired or revoked client).
    """
    return isinstance(err, ClientError) and err.response.get('Error', {}).get('Code') == 'InvalidClientException'


def _client_unusable(
    reg: dict[str, Any],
    now: datetime.datetime,
) -> str | None:
    """Why the stored client registration cannot be reused for a device flow, if it cannot.

    A client whose secret expires before a device code minted now would (the device-code
    lifetime) cannot finish the flow, so it counts as expired already. An absent or
    unparseable expiry does not disqualify it: Identity Center has the last word
    (see `_is_invalid_client`).

    :param reg: The stored client registration record (``{}`` if none).
    :param now: The current time (UTC).
    :return: ``None`` if reusable, else the reason (for the log line).
    """
    if not (reg.get('client_id') and reg.get('client_secret')):
        return 'no client registration found (post-logout?)'
    raw = reg.get('client_secret_expires_at')
    try:
        expires = parse_expiry(raw) if raw else None
    except (ValueError, TypeError, AttributeError):
        expires = None
    if expires is not None and expires <= now + datetime.timedelta(seconds=CONFIG.default_device_code_ttl_seconds):
        return f'the stored client registration expired at {expires.isoformat(timespec="seconds")}'
    return None


def start_device_auth(
    region: str,
    client_id: str,
    client_secret: str,
    start_url: str,
) -> StartDeviceAuthorizationResponseTypeDef:
    """Start the device-authorization flow with Kiro's registered client.

    :param region: AWS region of the sso-oidc endpoint.
    :param client_id: The registered OIDC client id.
    :param client_secret: The registered OIDC client secret.
    :param start_url: The IAM Identity Center start URL.
    :return: The start-device-authorization response (``verificationUriComplete``,
        ``deviceCode``, ``interval``, ``expiresIn``, ...).
    """
    try:
        return _oidc_client(region).start_device_authorization(
            clientId=client_id, clientSecret=client_secret, startUrl=start_url
        )
    except (BotoCoreError, ClientError) as e:
        # An invalid client never surfaces from here: `_renew_cycle` answers it with a
        # new client registration (see `_is_invalid_client`).
        raise DeviceAuthError(
            f'start-device-authorization failed: {e}',
            retryable=_is_transient(e),
        ) from e


def poll_token(
    region: str,
    client_id: str,
    client_secret: str,
    device_code: str,
    interval: int,
    expires_in: int,
) -> CreateTokenResponseTypeDef:
    """Poll create-token (device_code grant) until approval, expiry, or error.

    :param region: AWS region of the sso-oidc endpoint.
    :param client_id: The registered OIDC client id.
    :param client_secret: The registered OIDC client secret.
    :param device_code: The device code being approved in the browser.
    :param interval: Server-suggested poll interval in seconds (floored to
        ``CONFIG.min_device_poll_seconds``).
    :param expires_in: Device-code lifetime in seconds (the polling deadline).
    :return: The create-token response (accessToken / refreshToken / expiresIn).
    """
    client = _oidc_client(region)
    start = time.monotonic()
    deadline = start + expires_in
    wait = max(CONFIG.min_device_poll_seconds, interval)  # don't hammer the API; AWS often reports interval=1
    last_note = float('-inf')
    while time.monotonic() < deadline:
        time.sleep(wait)
        try:
            return client.create_token(
                clientId=client_id,
                clientSecret=client_secret,
                grantType='urn:ietf:params:oauth:grant-type:device_code',
                deviceCode=device_code,
            )
        except client.exceptions.AuthorizationPendingException:
            if time.monotonic() - last_note >= CONFIG.progress_note_seconds:
                log.info(
                    'still waiting for approval... %ds elapsed, ~%ds left',
                    int(time.monotonic() - start),
                    int(deadline - time.monotonic()),
                )
                last_note = time.monotonic()
        except client.exceptions.SlowDownException:
            wait += CONFIG.slowdown_backoff_seconds
            log.debug('slow_down: backing off to %ds', wait)
        except client.exceptions.ExpiredTokenException as e:
            raise ApprovalTimeoutError('device code expired before approval was completed') from e
        except (BotoCoreError, ClientError) as e:
            raise TokenError(f'create-token failed: {e}') from e
    raise ApprovalTimeoutError(
        'timed out waiting for approval (device code expired). '
        "If auto-approval didn't work, try:  uv run kirov-session-manager renew --headed"
    )


def refresh_access_token(
    region: str,
    client_id: str,
    client_secret: str,
    refresh_token: str,
) -> CreateTokenResponseTypeDef | None:
    """Refresh the short-lived access token without browser authorization.

    A non-transient API rejection means the refresh token can no longer be used;
    returning ``None`` lets the caller fall back to the full authorization flow.
    """
    try:
        return _oidc_client(region).create_token(
            clientId=client_id,
            clientSecret=client_secret,
            grantType='refresh_token',
            refreshToken=refresh_token,
        )
    except (BotoCoreError, ClientError) as e:
        if _is_transient(e):
            raise TokenError(f'access-token refresh failed transiently: {e}') from e
        code = (
            e.response.get('Error', {}).get('Code', type(e).__name__)
            if isinstance(e, ClientError)
            else type(e).__name__
        )
        log.warning('refresh-token grant was rejected (%s); falling back to full authorization.', code)
        return None


def _access_refresh_due(
    token: dict[str, Any],
    schedule_minutes: int | None,
    now: datetime.datetime,
) -> tuple[bool, int | None]:
    """Whether the access token can expire before the scheduler checks again."""
    if not token.get('access_token') or not token.get('expires_at'):
        return True, None
    try:
        remaining = int((parse_expiry(token['expires_at']) - now).total_seconds())
    except (TypeError, ValueError):
        return True, None
    # One minute absorbs scheduling/API latency. A one-shot invocation only repairs
    # an already-near-expiry token; scheduled mode protects the entire next interval.
    required = (schedule_minutes or 0) * 60 + 60
    return remaining <= required, remaining


def _store_access_refresh(
    store: StoreSession,
    token: dict[str, Any],
    response: CreateTokenResponseTypeDef,
    region: str,
    now: datetime.datetime,
) -> None:
    """Persist and verify a refresh-token-grant response."""
    access = response['accessToken']
    ttl = int(response['expiresIn'])
    old_refresh = token.get('refresh_token')
    refresh = response.get('refreshToken')
    rotated = bool(refresh and refresh != old_refresh)
    if rotated:
        token['refresh_token'] = refresh
    token['access_token'] = access
    token['expires_at'] = (now + datetime.timedelta(seconds=ttl)).isoformat(timespec='seconds')
    store.write_token(token)
    stored = store.read_token()
    if (
        stored.get('access_token') != access
        or not stored.get('expires_at')
        or parse_expiry(stored['expires_at']) <= now
    ):
        raise VerificationError('access-token refresh verification failed')
    if rotated:
        assert refresh is not None  # narrowed by `rotated`
        _record_refresh_mint(refresh, now)
    _ensure_profile(access, region, store)
    log.info(
        'access token refreshed without browser authorization; expires_at=%s (~%ds); refresh token rotated? %s',
        stored['expires_at'],
        int((parse_expiry(stored['expires_at']) - now).total_seconds()),
        rotated,
    )


def _positive_int(
    raw: str,
) -> int:
    """argparse type: an integer > 0 (a zero/negative interval would crash or never run).

    :param raw: The raw argument.
    :return: The parsed integer.
    :raises argparse.ArgumentTypeError: Not an integer, or not > 0.
    """
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f'{raw!r} is not an integer') from None
    if value <= 0:
        raise argparse.ArgumentTypeError(f'{raw!r} must be greater than 0')
    return value


def _non_negative_int(
    raw: str,
) -> int:
    """argparse type: an integer >= 0.

    :param raw: The raw argument.
    :return: The parsed integer.
    :raises argparse.ArgumentTypeError: Not an integer, or negative.
    """
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f'{raw!r} is not an integer') from None
    if value < 0:
        raise argparse.ArgumentTypeError(f'{raw!r} must not be negative')
    return value


def _positive_hours(
    raw: str,
) -> float:
    """argparse type: a finite number of hours > 0.

    :param raw: The raw argument.
    :return: The parsed value.
    :raises argparse.ArgumentTypeError: Not a finite number > 0.
    """
    try:
        return parse_positive_float(raw, 'value')
    except ConfigurationError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def parse_args(
    argv: list[str] | None = None,
) -> argparse.Namespace:
    """Build and parse the CLI (subcommands ``setup`` / ``renew`` / ``status``).

    :param argv: Argument list to parse; ``None`` uses ``sys.argv[1:]``.
    :return: The parsed namespace (``command``, ``verbose``, and per-subcommand flags).
    """
    # `default=SUPPRESS` so a subcommand's -v / --color doesn't overwrite a top-level
    # one with its default: like -v, --color works before or after the subcommand.
    common = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    common.add_argument(
        '-v',
        '--verbose',
        action='store_true',
        default=argparse.SUPPRESS,
        help='Enable DEBUG-level logging.',
    )
    common.add_argument(
        '--color',
        choices=COLOR_MODES,
        default=argparse.SUPPRESS,
        help='Color the log: auto, always or never (see the top-level --color).',
    )
    common.add_argument(
        '--log-json',
        action='store_true',
        default=argparse.SUPPRESS,
        help='Log one JSON object per line (see the top-level --log-json).',
    )

    ap = argparse.ArgumentParser(
        allow_abbrev=False,  # exact flags only: e.g. --cli must not silently mean --cli-db
        description='Keep a Kiro CLI SSO-OIDC session alive via a dedicated Chrome profile.',
    )
    ap.add_argument(
        '-v',
        '--verbose',
        action='store_true',
        help='Enable DEBUG-level logging.',
    )
    ap.add_argument(
        '--color',
        choices=COLOR_MODES,
        default='auto',
        help=(
            'Color the log: auto (default; only on an interactive terminal, and not when '
            'NO_COLOR is set), always (e.g. for `less -R`; wins over NO_COLOR) or never.'
        ),
    )
    ap.add_argument(
        '--log-json',
        action='store_true',
        help=(
            'Log one JSON object per line (ts, level, scope, logger, msg; exc on errors) for '
            'log shippers and jq. Never colored.'
        ),
    )
    # --- Global config overrides: one per KIRO_* env var, CLI winning over env
    # (see _apply_cli_overrides). These identify the system the tool operates on --
    # data locations plus the SSO instance -- and every subcommand honors them, so
    # they live on the top-level parser and precede the subcommand:
    #   kirov-session-manager --cli-db PATH --region REGION renew
    # Default is None so "not given" is distinguishable from an explicit value.
    ap.add_argument(
        '--cli-db',
        type=Path,
        metavar='PATH',
        help="Kiro CLI's data store, data.sqlite3: token, client registration, profile (env KIRO_CLI_DB).",
    )
    ap.add_argument(
        '--ide-token-file',
        type=Path,
        metavar='PATH',
        help=(
            "Kiro IDE's session token, kiro-auth-token.json; its client registration and "
            'kiro-connection.json are read next to it (env KIRO_IDE_TOKEN_FILE).'
        ),
    )
    ap.add_argument(
        '--ide-profile-file',
        type=Path,
        metavar='PATH',
        help="Kiro IDE's Q Developer profile, kiroAgent profile.json (env KIRO_IDE_PROFILE_FILE).",
    )
    ap.add_argument(
        '--ide-app-dir',
        type=Path,
        metavar='DIR',
        help="Kiro IDE's userData dir; only detects that the IDE is installed (env KIRO_IDE_APP_DIR).",
    )
    if 'wsl-cli' in _STORE_FACTORIES:
        ap.add_argument(
            '--wsl-distro',
            type=_wsl_distro,
            metavar='NAME',
            help=(
                'WSL distro of the wsl-cli store (default: your default distro). Only acted on '
                'while it is running -- ksm never starts WSL (env KIRO_WSL_DISTRO).'
            ),
        )
    ap.add_argument('--state', type=Path, metavar='PATH', help='Refresh-expiry sidecar file (env KIRO_STATE).')
    ap.add_argument(
        '--refresh-profile',
        type=Path,
        metavar='DIR',
        help='Dedicated Chrome profile dir (env KIRO_REFRESH_PROFILE).',
    )
    ap.add_argument('--region', metavar='REGION', help='SSO-OIDC region; self-heal fallback (env KIRO_REGION).')
    ap.add_argument('--start-url', metavar='URL', help='IdC start URL; self-heal fallback (env KIRO_START_URL).')
    ap.add_argument(
        '--browser',
        metavar='CHANNEL',
        choices=list(BROWSER_CHANNELS),
        help=(
            'Playwright browser channel for the dedicated profile (default: chrome). On Linux, '
            'msedge integrates with the Microsoft identity broker for Entra Conditional Access '
            '(env KIRO_BROWSER, same choices).'
        ),
    )
    # Store selection is opt-OUT: by default every known store is acted on, and each
    # --no-<store> flag drops one. Any combination is allowed except dropping them
    # all (checked below, since that would leave nothing to do). Global (honored by
    # every subcommand), so they precede the subcommand. One flag per entry of
    # _STORE_FACTORIES, so a new store gets its flag automatically.
    for key in _STORE_FACTORIES:
        ap.add_argument(
            f'--no-{key}',
            dest=_no_store_dest(key),
            action='store_true',
            help=f'Skip the `{key}` store (see `status` for what each store is).',
        )
    sub = ap.add_subparsers(
        dest='command',
        required=True,
        metavar='{setup,renew,status}',
    )

    sp_setup = sub.add_parser(
        'setup',
        allow_abbrev=False,
        parents=[common],
        help=(
            'Log the dedicated Chrome profile in (silently if the device can vouch for itself). '
            'Not needed before `renew`, which bootstraps its own session -- use this when `renew` '
            'says a human is required, or for --manual / --reset.'
        ),
    )
    sp_setup.add_argument(
        '--reset',
        action='store_true',
        help='Wipe the dedicated Chrome profile first and set it up from scratch.',
    )
    sp_setup.add_argument(
        '--manual',
        action='store_true',
        help=(
            'Skip the silent login and open a browser window to sign in by hand. For '
            'picking a different account, or when a policy needs an interactive sign-in.'
        ),
    )

    sp_renew = sub.add_parser(
        'renew',
        allow_abbrev=False,
        parents=[common],
        help="Mint a fresh refresh token and write it to Kiro's auth store.",
    )
    sp_renew.add_argument(
        '--headed',
        action='store_true',
        help='Show the dedicated browser during renewal (default headless).',
    )
    sp_renew.add_argument(
        '--check-expiry',
        type=_non_negative_int,
        metavar='MINUTES',
        default=None,
        help=(
            'Only run browser authorization if the REFRESH token expires within MINUTES. '
            'A scheduled run still refreshes an access token that cannot survive to the '
            'next cycle. Refresh expiry is tracked in a sidecar; when unknown '
            '(cold start, or the token was minted outside this tool) a fresh token '
            'is minted immediately to establish tracking. Makes frequent runs cheap.'
        ),
    )
    sp_renew.add_argument(
        '--schedule',
        type=_positive_int,
        metavar='MINUTES',
        default=None,
        help=(
            'Keep running and perform a renewal cycle every MINUTES (obeys '
            '--check-expiry). Runs one cycle immediately, then loops. Ctrl+C to stop. '
            'Keep this SHORTER than --check-expiry, otherwise a poll can land above '
            'the window and the next one already past expiry -- the window is skipped.'
        ),
    )
    # Config overrides that only take effect during a renewal (nothing else reads
    # them), so they are renew-scoped rather than global. CLI wins over env.
    sp_renew.add_argument(
        '--refresh-ttl-hours',
        type=_positive_hours,
        metavar='HOURS',
        default=None,
        help=(
            "The org's IdC session duration -- the minted refresh token's assumed "
            'lifetime, recorded for --check-expiry tracking (env KIRO_REFRESH_TTL_HOURS).'
        ),
    )
    sp_renew.add_argument(
        '--profile-arn',
        metavar='ARN',
        default=None,
        help=(
            'Pin the Q Developer profile (ARN or profile name) for every selected store; a store '
            'holding a different one is switched, with a warning to restart a running Kiro '
            '(env KIRO_PROFILE_ARN).'
        ),
    )

    sp_status = sub.add_parser(
        'status',
        allow_abbrev=False,
        parents=[common],
        help='Show the current session/token status (never writes the auth store).',
    )
    sp_status.add_argument(
        '--no-probe',
        action='store_true',
        help=(
            "Skip the dedicated profile's SSO liveness check (which launches Chrome for a "
            'few seconds) and report only whether the profile directory exists.'
        ),
    )

    args = ap.parse_args(argv)
    if all(getattr(args, _no_store_dest(key)) for key in _STORE_FACTORIES):
        ap.error(
            'every store is excluded ('
            + ' '.join(f'--no-{key}' for key in _STORE_FACTORIES)
            + '), so there is nothing to act on'
        )
    return args


def _no_store_dest(
    key: str,
) -> str:
    """:return: The argparse attribute of the ``--no-<key>`` flag (e.g. ``no_cli``)."""
    return 'no_' + key.replace('-', '_')


#: Maps a store name to the backend that serves it.
_STORE_FACTORIES: dict[str, Callable[[Config], AuthStore]] = {
    'cli': KiroCliStore,
    'ide': KiroIdeStore,
}
if sys.platform == 'win32':
    # WSL is a Windows feature, so the store (and its --no-wsl-cli / --wsl-distro flags)
    # only exists there. Inside WSL, ksm reaches the same Kiro CLI store directly as `cli`.
    _STORE_FACTORIES['wsl-cli'] = KiroWslCliStore


def _wsl_distro(
    raw: str,
) -> str:
    """argparse ``type=`` for ``--wsl-distro`` (see `validate_wsl_distro`)."""
    try:
        return validate_wsl_distro(raw)
    except ConfigurationError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _select_stores(
    args: argparse.Namespace,
) -> list[AuthStore]:
    """Build the auth stores to act on: every store, minus any dropped by a --no-* flag.

    Selection is opt-out -- the default is all stores, in `_STORE_FACTORIES` order --
    and each ``--no-<store>`` flag drops one. `parse_args` rejects dropping all of them.

    :param args: Parsed CLI namespace (the ``no_<store>`` flags, any possibly absent).
    :return: One `AuthStore` per selected store, in `_STORE_FACTORIES` order.
    """
    return [
        factory(CONFIG) for key, factory in _STORE_FACTORIES.items() if not getattr(args, _no_store_dest(key), False)
    ]


def run_once(
    args: argparse.Namespace,
) -> int:
    """Perform one renewal cycle against each selected auth store.

    Every installed store gets its turn: a failure in one is remembered and the next
    store still runs, so a locked CLI database does not keep the IDE session from
    being renewed. The first failure is raised once all stores have been tried. The
    exception is a ``human_recoverable`` failure (the dedicated profile needs
    `setup`, or the device is refused): that profile is shared, so the remaining
    stores would fail identically and the run stops at once.

    :param args: Parsed CLI namespace (``no_cli`` / ``no_ide``, ``check_expiry``, ``headed``, ...).
    :return: ``0`` once at least one selected store has been renewed (or skipped by the
        check-expiry gate); ``1`` when no store could be acted on at all (none
        installed, or every installed one unusable) -- silence there would read as
        success to a scheduler or monitor.
    :raises ApplicationError: The first failure of the run, after every store was tried.
    """
    targets = _select_stores(args)
    processed = 0
    first_error: ApplicationError | None = None
    for store in targets:
        # Every line of this store's pass -- the shared flows it calls included --
        # carries the store's tag (see misc.log_scope).
        with log_scope(store.key):
            if not _report_presence(store):
                continue
            try:
                with store.open() as store_session:
                    _renew_cycle(args, store_session)
                processed += 1
            except StoreError as e:
                if e.retryable:
                    first_error = first_error or e
                    log.warning('%s: %s -- trying the remaining store(s)', store.app_label, e)
                    continue
                # A present-but-unusable store (e.g. missing DB) is logged and skipped so
                # the other selected stores still get their turn.
                log_expected_failure('%s: %s -- skipping', store.app_label, e)
            except ApplicationError as e:
                if e.human_recoverable:
                    raise  # the shared profile needs a human; every other store would fail the same way
                first_error = first_error or e
                log.warning('%s failed: %s -- trying the remaining store(s)', store.app_label, e)
    if first_error is not None:
        raise first_error
    if processed == 0:
        log.error('no Kiro store could be renewed: none of the selected stores is installed and usable.')
        return StoreError.code
    return 0


def _report_presence(
    store: AuthStore,
) -> bool:
    """Log whether `store` can be acted on, as one line per tool.

    :param store: The store to check.
    :return: ``True`` if usable (caller should act on it); ``False`` to skip.
    """
    reason = store.skip_reason()
    if reason is None:
        log.info('%s: installed; store at %s', store.app_label, store.location)
        return True
    log.info('%s: %s -- skipping', store.app_label, reason)
    return False


def _check_expiry_gate(
    args: argparse.Namespace,
    store: StoreSession,
    token: dict[str, Any],
    reg: dict[str, Any],
    region: str,
) -> bool:
    """The ``--check-expiry`` gate: decide whether the browser authorization can be avoided.

    Looks at both token clocks. A healthy refresh token plus an access token that
    survives to the next cycle skips the cycle outright; a healthy refresh token with a
    soon-to-expire access token is refreshed without the browser. Everything else
    (refresh token near its ceiling, untracked, the refresh grant rejected, or a grant
    that does not carry the access token past the next cycle) falls through to a full
    authorization.

    :param args: Parsed CLI namespace (``check_expiry``, ``schedule``).
    :param store: The open store session to write a refreshed access token through.
    :param token: The stored token record.
    :param reg: The stored client registration record.
    :param region: The SSO-OIDC region.
    :return: ``True`` if the cycle is complete (skipped or access-token-refreshed);
        ``False`` if a full authorization must run.
    """
    old_refresh = token.get('refresh_token', '')
    now = datetime.datetime.now(datetime.UTC)
    expiry = _tracked_refresh_expiry(old_refresh)
    if expiry is None:
        # Three states collapse into "untracked", and they are not equally benign:
        # an EMPTY token means the store holds no session at all, so this run is a
        # first login rather than a renewal -- worth saying out loud, because that
        # is the case most likely to need a live SSO session in the profile.
        reason = (
            'no refresh token in the auth store (Kiro is logged out)'
            if not old_refresh
            else 'refresh-token expiry unknown (cold start, or the token was minted outside this tool)'
        )
        log.info('%s; minting a fresh refresh token now to establish tracking.', reason)
        return False
    refresh_remaining = (expiry - now).total_seconds() / 60
    if refresh_remaining <= args.check_expiry:
        log.info(
            'refresh token expires in ~%d min (<= %d-min threshold); renewing.',
            int(refresh_remaining),
            args.check_expiry,
        )
        return False
    access_due, access_remaining = _access_refresh_due(token, args.schedule, now)
    if not access_due:
        log.info(
            'refresh token still valid for ~%d min (> %d-min threshold); '
            'access token valid for ~%d min; skipping renewal.',
            int(refresh_remaining),
            args.check_expiry,
            (access_remaining or 0) // 60,
        )
        # A skipped cycle must still honor a changed --profile-arn pin (and restore a
        # wiped profile); the stored access token is valid, and nothing is called
        # unless the profile actually needs work.
        _ensure_profile(token['access_token'], region, store)
        return True
    if not old_refresh or _client_unusable(reg, now) is not None:
        log.info(
            'refresh token still valid for ~%d min, but the access token cannot be refreshed '
            'without the browser (no refresh token, or no usable client registration); renewing.',
            int(refresh_remaining),
        )
        return False
    access_note = 'missing or unreadable' if access_remaining is None else f'expires in ~{access_remaining // 60} min'
    log.info(
        'refresh token still valid for ~%d min, but the access token %s; refreshing it without browser authorization.',
        int(refresh_remaining),
        access_note,
    )
    refreshed = refresh_access_token(region, reg['client_id'], reg['client_secret'], old_refresh)
    if refreshed is None:
        log.info('the refresh token could not be used; running the full browser authorization.')
        return False
    _store_access_refresh(store, token, refreshed, region, now)
    # IAM Identity Center may answer the grant with the still-valid access token and
    # its REMAINING lifetime rather than a fresh one; that token would then lapse
    # before the next cycle, so it does not count as a refresh.
    still_due, access_remaining = _access_refresh_due(token, args.schedule, now)
    if still_due:
        log.warning(
            'the refresh grant did not extend the access token (still expires in ~%d min, '
            'before the next check); running the full browser authorization instead.',
            (access_remaining or 0) // 60,
        )
    else:
        log.info('SUCCESS')
    return not still_due


def _start_with_stored_client(
    reg: dict[str, Any],
    region: str,
    start_url: str,
) -> tuple[StartDeviceAuthorizationResponseTypeDef | None, str]:
    """Start a device flow with the store's own client, if that client is still usable.

    An absent or expired client is not tried at all, and one Identity Center rejects is
    given up on: either way the caller registers a new client (the PKCE login) instead
    of failing a renewal that a new client can complete.

    :param reg: The stored client registration record (``{}`` if none).
    :param region: AWS region of the sso-oidc endpoint.
    :param start_url: The IAM Identity Center start URL.
    :return: ``(device-authorization response, '')`` when the stored client works, else
        ``(None, why it cannot be used)``.
    :raises DeviceAuthError: start-device-authorization failed for another reason.
    """
    unusable = _client_unusable(reg, datetime.datetime.now(datetime.UTC))
    if unusable is not None:
        return None, unusable
    log.info('[1/3] starting device authorization (reusing existing client)...')
    try:
        return start_device_auth(region, reg['client_id'], reg['client_secret'], start_url), ''
    except DeviceAuthError as e:
        if not _is_invalid_client(e.__cause__):
            raise
        return None, 'Identity Center rejected the stored client registration (expired or revoked)'


def _renew_cycle(  # noqa: PLR0915 -- one linear pipeline; splitting hurts traceability
    args: argparse.Namespace,
    store: StoreSession,
) -> int:
    """The renewal body: check-expiry gate -> device or PKCE flow -> write -> verify.

    :param args: Parsed CLI namespace (``check_expiry``, ``headed``, ...).
    :param store: The open store session the token/registration/profile are read
        from and written back through (owned by the caller's ``open`` context).
    :return: ``0`` on success or on a check-expiry skip.
    """
    token = store.read_token()
    reg = store.read_registration()

    region = validate_region(
        _required_setting(
            token.get('region') or reg.get('region') or CONFIG.region,
            'AWS region',
            '--region REGION / KIRO_REGION',
        )
    )
    start_url = require_https(
        _required_setting(
            token.get('start_url') or store.read_start_url() or CONFIG.start_url,
            'IAM Identity Center start URL',
            '--start-url URL / KIRO_START_URL',
        ),
        'IAM Identity Center start URL',
    )
    # The scopes the store itself records (the app's own registration) win; the
    # backend's fixed set is only the fallback for a store that records none.
    scopes = list(token.get('scopes') or reg.get('scopes') or store.default_scopes)
    old_refresh = token.get('refresh_token', '')

    if args.check_expiry is not None and _check_expiry_gate(args, store, token, reg, region):
        return 0

    log.info('OLD refresh_token sha256[:12]=%s len=%d', sha12(old_refresh), len(old_refresh))

    # Check the profile's SSO session before any request is spent on this renewal:
    # it is the only precondition here that no amount of retrying can fix.
    _preflight_profile(start_url, headless=not args.headed)

    new_reg: dict[str, Any] | None = None  # set only when a PKCE login registered a new client
    dev, unusable = _start_with_stored_client(reg, region, start_url)
    if dev is not None:
        client_id, client_secret = reg['client_id'], reg['client_secret']
        verify_url = dev['verificationUriComplete']
        try:
            require_https(verify_url, 'device verification URL')
        except ConfigurationError as e:
            # The browser is about to open this URL and click through it with a live SSO
            # session, so anything but an https URL is refused outright.
            raise DeviceAuthError(f'start-device-authorization returned an unusable URL: {e}', retryable=False) from e
        interval = dev.get('interval', CONFIG.default_device_poll_seconds)
        expires_in = dev.get('expiresIn', CONFIG.default_device_code_ttl_seconds)

        log.info('[2/3] approving in dedicated profile (headless=%s)...', not args.headed)
        result = approve_in_dedicated(verify_url, headless=not args.headed)
        if result == 'LOGIN_REQUIRED':
            # The preflight already established a session (or confirmed one), so a
            # sign-in form HERE means the IdP wants a human despite all that.
            raise ProfileNotReadyError(
                "the consent page asked for a sign-in, so the dedicated profile's session did not "
                'hold and could not be re-established silently. Re-run:\n  uv run kirov-session-manager setup'
            )
        log.info('approval result: %s', result)
        if result != 'APPROVED':
            log.warning(
                'auto-approval was not confirmed; polling anyway. If it times out, '
                're-run with --headed to watch the consent page: '
                'uv run kirov-session-manager renew --headed'
            )

        log.info('[3/3] polling create-token (device_code grant)...')
        if result != 'APPROVED':
            # Approval unconfirmed: don't burn the full device-code TTL polling for an
            # approval that likely never happened (see CONFIG.unconfirmed_poll_cap_seconds).
            expires_in = min(expires_in, CONFIG.unconfirmed_poll_cap_seconds)
        try:
            resp = poll_token(region, client_id, client_secret, dev['deviceCode'], interval, expires_in)
        except ApprovalTimeoutError as e:
            if result != 'APPROVED':
                raise ProfileNotReadyError(
                    f'approval was never confirmed and polling timed out ({e}); the dedicated '
                    f"profile's SSO session has likely expired or its cookies are gone. Re-run:\n"
                    f'  uv run kirov-session-manager setup\n'
                    f'Diagnostic screenshot: {CONFIG.debug_shot}'
                ) from e
            raise
    else:
        # No usable client: wiped (e.g. after `kiro-cli logout`), never present (a fresh
        # IDE login), expired or rejected. Register a new one the SAME way kiro-cli does
        # -- a public client with the PKCE authorization_code + refresh_token grants --
        # and complete the flow via the dedicated profile. Verified: the Kiro backend
        # accepts tokens minted this way, and the store persists the registration where
        # its app expects it.
        log.warning(
            '%s; performing PKCE login via the dedicated profile (headless=%s)...',
            unusable,
            not args.headed,
        )
        new_reg, resp = pkce_login(region, start_url, scopes, headless=not args.headed)
        log.info('registered a new Kiro-compatible client (secret expires %s)', new_reg['client_secret_expires_at'])

    new_access = resp['accessToken']
    new_refresh = resp.get('refreshToken')
    if not new_refresh:
        raise NoRefreshTokenError('token response contained no refreshToken')
    ttl = int(resp['expiresIn'])

    now = datetime.datetime.now(datetime.UTC)
    # Plain stdlib isoformat ('+00:00' offset) is fine here: kiro-cli's parser is
    # RFC3339-tolerant (verified by feeding it past expiries in both the fraction-less
    # 'Z' and '+00:00' forms -- it parsed, refreshed, and wrote back each time); only
    # its own WRITER uses the 7-digit-fraction 'Z' form.
    access_exp = (now + datetime.timedelta(seconds=ttl)).isoformat(timespec='seconds')
    token['access_token'] = new_access
    token['refresh_token'] = new_refresh
    token['expires_at'] = access_exp
    token['region'] = region
    token['scopes'] = scopes
    token['start_url'] = start_url
    token.setdefault('oauth_flow', 'Pkce')

    if new_reg is not None:
        # A new client is only meaningful together with the token minted through it, so
        # both are written as one unit (atomically where the store can).
        store.write_login(new_reg, token)
    else:
        store.write_token(token)

    stored = store.read_token()
    stored_exp = parse_expiry(stored['expires_at'])
    rotated = stored['refresh_token'] != old_refresh
    ok = stored['access_token'] == new_access and rotated and stored_exp > now
    if not ok:
        raise VerificationError('verification failed: values mismatch, refresh not rotated, or expiry not in future')

    log.info('VERIFIED OK')
    log.info('NEW refresh_token sha256[:12]=%s len=%d', sha12(stored['refresh_token']), len(stored['refresh_token']))
    log.info('refresh token rotated? %s', rotated)
    log.info('access expires_at=%s (~%ds)', stored['expires_at'], int((stored_exp - now).total_seconds()))
    _record_refresh_mint(stored['refresh_token'], now)
    # After a `kiro-cli logout` the profile is gone; re-establish it so chat works.
    _ensure_profile(new_access, region, store)
    log.info('SUCCESS')
    return 0


def _required_setting(
    value: str,
    name: str,
    remedy: str,
) -> str:
    """Return a tenant-specific setting or raise a clean configuration error."""
    if value:
        return value
    raise ConfigurationError(
        f'{name} is not available from Kiro auth state and has no public default. Provide it with {remedy}.'
    )


def _derive_start_url(
    args: argparse.Namespace | None = None,
) -> str:
    """
    :param args: Parsed CLI namespace; its ``--no-cli`` / ``--no-ide`` choose which
        stores are consulted (``None`` consults all).
    :return: The start URL from the first selected store that records one (the CLI's
        token row, or the IDE's ``kiro-connection.json``), else the env-overridable
        default (also used when no store exists yet -- first-time setup on a machine
        that never ran `kiro-cli login`). Stores are opened read-only.
    """
    for store in _select_stores(args or argparse.Namespace()):
        try:
            with log_scope(store.key), store.open(read_only=True) as sess:
                url = sess.read_token().get('start_url') or sess.read_start_url()
        except StoreError as e:
            with log_scope(store.key):
                log.debug('store not readable (%s); trying the next source', e)
            continue
        if url:
            return str(url)
    return _required_setting(
        CONFIG.start_url,
        'IAM Identity Center start URL',
        '--start-url URL / KIRO_START_URL',
    )


def cmd_setup(
    args: argparse.Namespace,
) -> int:
    """`setup` subcommand: log the dedicated profile in, interactively only if needed.

    :param args: Parsed CLI namespace (``reset``, ``manual``).
    :return: ``0`` on success.
    """
    do_setup(_derive_start_url(args), reset=args.reset, manual=args.manual)
    return 0


def _scheduler_preflight(
    args: argparse.Namespace,
) -> None:
    """Report the dedicated profile's SSO state before the scheduler announces its loop.

    Informational only -- the scheduler starts either way. It establishes the session
    itself when the device can vouch for itself, and when it cannot, a human can run
    `setup` in another terminal while the loop keeps polling. The point is that
    announcing a 24/7 loop without saying it is ALREADY stuck is how a dead scheduler
    goes unnoticed for hours.

    :param args: Parsed CLI namespace (``headed``).
    """
    try:
        verdict = _ensure_logged_in(_derive_start_url(args), headless=not args.headed)
    except ApplicationError as e:
        log.warning('preflight: could not check the dedicated profile (%s); the first cycle will find out.', e)
        return
    if verdict == 'LIVE':
        log.info('preflight: the dedicated profile is logged in.')
    elif verdict == 'BLOCKED':
        log.error(
            'preflight: the IdP refuses the dedicated browser as non-compliant, so every renewal '
            'will fail until that is fixed -- check that the Microsoft SSO extension is enabled in '
            'the dedicated profile and that this device still has a PRT (dsregcmd /status).\n'
            'Starting the scheduler anyway -- it keeps polling and picks up by itself once that is done.'
        )
    elif verdict == 'LOGIN_REQUIRED':
        log.error(
            'preflight: the dedicated profile is NOT logged in and could not log in silently, so '
            'every renewal will fail until this has run:\n  uv run kirov-session-manager setup\n'
            'Starting the scheduler anyway -- it keeps polling and picks up by itself once '
            'that is done.'
        )
    else:
        log.warning('preflight: could not confirm the dedicated profile is logged in; starting anyway.')


def cmd_renew(
    args: argparse.Namespace,
) -> int:
    """`renew` subcommand: one renewal cycle, or the scheduler loop with ``--schedule``.

    :param args: Parsed CLI namespace (``schedule``, ``check_expiry``, ``headed``).
    :return: ``0`` on success; a failed scheduled run exits with the failing
        error's ``code`` (non-retryable immediately, retryable after the quick
        retries are exhausted). A human-recoverable failure never exits: the loop
        keeps polling until the human has fixed it.
    """
    if not args.schedule:
        return run_once(args)

    _scheduler_preflight(args)
    log.info(
        'scheduler started: renewing every %d min%s (Ctrl+C to stop)',
        args.schedule,
        f', only when the refresh token is within {args.check_expiry} min of expiry'
        if args.check_expiry is not None
        else '',
    )
    if args.check_expiry is not None and args.schedule >= args.check_expiry:
        # A poll interval >= the renewal window can straddle it: one poll finds the
        # token above the threshold and skips, the next lands past expiry. Warn rather
        # than fail -- the operator may know their real TTL leaves margin.
        log.warning(
            'poll interval (%d min) is >= the --check-expiry window (%d min); a renewal '
            'can be skipped when a poll lands above the threshold and the next is already '
            'past expiry. Use a --schedule shorter than --check-expiry.',
            args.schedule,
            args.check_expiry,
        )
    # Every expected failure mode surfaces as ApplicationError (browser errors are
    # boundary-wrapped in approve_in_dedicated/pkce_login), so anything else is a genuine
    # bug and propagates -- Python prints the traceback and the process exits non-zero.
    # KeyboardInterrupt propagates to main(), the single place that handles Ctrl+C.
    quick_retries = 0
    while True:
        try:
            exit_code = run_once(args)
            if exit_code:
                # Nothing was renewable (no usable store); retrying in seconds cannot
                # help, so say so loudly and wait for the normal interval.
                log.error('this cycle renewed nothing (exit code %d); next cycle in %d min.', exit_code, args.schedule)
            # Reset the retry counter and wait the normal interval.
            quick_retries = 0
            time.sleep(args.schedule * 60)
            continue
        except ApplicationError as e:
            # Traceback attaches to this record in verbose mode; the decision logic
            # below runs OUTSIDE the handler (`e` does not survive the except block).
            log_expected_failure('renewal cycle failed (%s)', e)
            failure = e

        if failure.human_recoverable:
            # The tool cannot fix this, but the human can WITHOUT stopping the daemon
            # (`setup` runs in another terminal), so exiting would throw away a
            # scheduler that heals itself on the next poll. These cycles are cheap:
            # the preflight fails them before any device code is spent.
            log.error(
                'waiting for a human: run  uv run kirov-session-manager setup  -- still polling every '
                '%d min, and the next cycle picks up by itself once that is done.',
                args.schedule,
            )
            quick_retries = 0
            time.sleep(args.schedule * 60)
            continue
        if not failure.retryable:
            log.error(
                '%s is not recoverable by retrying (a human or config change is needed); exiting.',
                type(failure).__name__,
            )
            return failure.code
        # Retryable: retry after a few seconds (a near-expiry token can't wait a whole
        # interval); once the quick retries are exhausted, give up and exit with the
        # error's code rather than hot-looping or masking a persistent problem.
        quick_retries += 1
        if quick_retries > CONFIG.max_quick_retries:
            log.error(
                'renewal still failing after %d quick retries; giving up and exiting. '
                'Fix the underlying issue and restart the scheduler.',
                CONFIG.max_quick_retries,
            )
            return failure.code
        log.info('retrying in %d s (retry %d/%d)', CONFIG.retry_delay_seconds, quick_retries, CONFIG.max_quick_retries)
        time.sleep(CONFIG.retry_delay_seconds)


#: What each `probe_profile_session` verdict means for the human reading `status`.
_SSO_SESSION_LINES = {
    'LIVE': 'logged in (renewals can run hands-off)',
    'LOGIN_REQUIRED': 'expired -- the next renewal re-establishes it silently (run `setup` only if that fails)',
    'BLOCKED': 'BLOCKED by Conditional Access -- the IdP refuses this browser as non-compliant',
}


def _sso_session_line(
    args: argparse.Namespace,
) -> str:
    """Describe the dedicated profile's SSO session for `status`.

    The directory check only proves a profile EXISTS; this is the line that answers
    whether a renewal would actually work, which is the question `status` is asked.
    It never raises -- `status` reports, it does not fail.

    Read-only on purpose: it reports what IS, and never logs the profile in as a side
    effect of being asked about it. So an expired session here is not the alarm it
    used to be -- the next renewal re-establishes it silently.

    :param args: Parsed CLI namespace (``no_probe``).
    :return: A one-line human-readable verdict.
    """
    if args.no_probe:
        return 'not checked (--no-probe)'
    if not _profile_established():
        return 'not set up yet -- the next `renew` logs in silently, or run `setup`'
    try:
        verdict = probe_profile_session(_derive_start_url(args), headless=True)
    except ApplicationError as e:
        return f'could not check ({e})'
    return _SSO_SESSION_LINES.get(verdict, 'unknown (the probe reached no verdict)')


def cmd_status(
    args: argparse.Namespace,
) -> int:
    """`status` subcommand: print session/token state (read-only, no secrets).

    Prints a section per selected store (all stores by default; see --no-cli / --no-ide).

    :param args: Parsed CLI namespace (``no_probe``, ``no_cli`` / ``no_ide``).
    :return: ``0`` (status is informational; missing rows are not an error).
    """
    for i, store in enumerate(_select_stores(args)):
        if i:
            log.info('')  # blank line between per-store sections
        with log_scope(store.key):
            _status_one(args, store)
    return 0


def _status_one(
    args: argparse.Namespace,
    store: AuthStore,
) -> None:
    """Print one store's session/token state (read-only, no secrets).

    :param args: Parsed CLI namespace (``no_probe``).
    :param store: The store to report on.
    """
    if not _report_presence(store):
        return
    try:
        with store.open(read_only=True) as sess:
            token = sess.read_token()
            reg = sess.read_registration()
            profile = sess.read_profile()
            sess_start_url = sess.read_start_url()
    except StoreError as e:
        log.info('status       : store unavailable (%s)', e)
        return

    log.info('auth store   : %s', store.location)
    log.info(
        'dedicated dir: %s (%s)',
        CONFIG.ded_profile,
        'present' if CONFIG.ded_profile.is_dir() else 'NOT set up -- run `setup`',
    )
    log.info('sso session  : %s', _sso_session_line(args))

    if not token and not reg:
        log.info('status       : NOT logged in (no token/registration rows) -- run `setup` then `renew`.')
        return

    if reg:
        cid = reg.get('client_id', '')
        unusable = _client_unusable(reg, datetime.datetime.now(datetime.UTC))
        log.info(
            'client       : id=...%s  secret_expires_at=%s  oauth_flow=%s%s',
            cid[-8:] if cid else '?',
            reg.get('client_secret_expires_at', '?'),
            reg.get('oauth_flow', '?'),
            '  -- NOT usable: the next `renew` registers a new client' if unusable else '',
        )
    else:
        log.info('client       : (no registration row -- post-logout)')

    if token:
        rt = token.get('refresh_token', '')
        exp = token.get('expires_at')
        remaining = None
        if exp:
            try:
                remaining = (parse_expiry(exp) - datetime.datetime.now(datetime.UTC)).total_seconds() / 60
            except (ValueError, AttributeError, TypeError) as e:
                log.debug('could not parse stored access-token expiry %r: %s', exp, e)
                remaining = None
        log.info(
            'session      : start_url=%s  region=%s',
            token.get('start_url') or sess_start_url or '?',
            token.get('region', '?'),
        )
        log.info(
            'access token : expires_at=%s (%s)',
            exp,
            f'~{int(remaining)} min left' if remaining is not None else 'unparseable',
        )
        log.info('refresh token: sha256[:12]=%s len=%d', sha12(rt) if rt else '-', len(rt))
        r_exp = _tracked_refresh_expiry(rt)
        if r_exp is not None:
            r_rem = (r_exp - datetime.datetime.now(datetime.UTC)).total_seconds() / 60
            log.info(
                'refresh expiry: %s (~%d min left; tracked by this tool, ttl %.1f h)',
                r_exp.isoformat(timespec='seconds'),
                int(r_rem),
                CONFIG.refresh_ttl_hours,
            )
        else:
            log.info(
                'refresh expiry: unknown (token not minted by this tool; next `renew --check-expiry` mints & tracks)'
            )
        log.info('scopes       : %s', ','.join(token.get('scopes', [])) or 'n/a (not recorded by this store)')
        if profile is not None:
            log.info('kiro profile : %s (%s)', profile.get('profile_name', '?'), profile.get('arn'))
        else:
            log.info('kiro profile : NONE stored -- %s chat needs it; a `renew` establishes it', store.app_label)
    else:
        log.info('session      : (no token row)')


COMMANDS = {
    'setup': cmd_setup,
    'renew': cmd_renew,
    'status': cmd_status,
}


def _apply_cli_overrides(
    args: argparse.Namespace,
) -> None:
    """Overlay explicitly-given CLI args onto ``CONFIG`` (CLI > env > defaults).

    ``CONFIG`` already reflects defaults + ``KIRO_*`` env vars (built at import).
    Each env-backed setting has a matching flag; a flag left unset parses to
    ``None`` (renew-scoped flags may be absent entirely for other subcommands), so
    only non-``None`` values override -- an omitted flag never clobbers the env value.

    :param args: The parsed CLI namespace.
    """
    if getattr(args, 'cli_db', None) is not None:
        CONFIG.cli_db = args.cli_db
    if getattr(args, 'state', None) is not None:
        CONFIG.state_file = args.state
    if getattr(args, 'refresh_profile', None) is not None:
        CONFIG.ded_profile = args.refresh_profile
    if getattr(args, 'region', None) is not None:
        CONFIG.region = args.region
    if getattr(args, 'start_url', None) is not None:
        CONFIG.start_url = args.start_url
    if getattr(args, 'ide_token_file', None) is not None:
        CONFIG.ide_token_file = args.ide_token_file
    if getattr(args, 'ide_profile_file', None) is not None:
        CONFIG.ide_profile_file = args.ide_profile_file
    if getattr(args, 'ide_app_dir', None) is not None:
        CONFIG.ide_app_dir = args.ide_app_dir
    if getattr(args, 'wsl_distro', None) is not None:
        CONFIG.wsl_distro = args.wsl_distro
    if getattr(args, 'browser', None) is not None:
        CONFIG.browser_channel = args.browser
    if getattr(args, 'refresh_ttl_hours', None) is not None:
        CONFIG.refresh_ttl_hours = args.refresh_ttl_hours
    if getattr(args, 'profile_arn', None) is not None:
        CONFIG.profile_arn = args.profile_arn


def main() -> int:
    """Entry point: dispatch the subcommand and map failures to exit codes.

    The single place KeyboardInterrupt is handled (Ctrl+C -> 130); expected
    failures (`ApplicationError`) are logged and mapped to their `code`.

    :return: Process exit code (``0`` success, ``130`` interrupted, else the
        failing error's ``code``).
    """
    args = parse_args()
    _apply_cli_overrides(args)  # CLI wins over the KIRO_* env vars (which won over defaults)
    configure_logging(
        args.verbose,
        color=getattr(args, 'color', 'auto'),
        json_output=getattr(args, 'log_json', False),
    )
    # Before anything spawns Playwright: a terminal-injected Node debugger makes the
    # driver hang on exit (see _detach_node_debugger).
    _detach_node_debugger()
    try:
        return COMMANDS[args.command](args)
    except KeyboardInterrupt:
        log.info('interrupted by user')
        return 130
    except ApplicationError as e:
        log_expected_failure('%s', e)
        return e.code


if __name__ == '__main__':
    sys.exit(main())
