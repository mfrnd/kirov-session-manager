"""The renewal pipeline: check-expiry gating, device/PKCE branches, write+verify."""

import argparse
import datetime
import json
import logging
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from botocore.exceptions import ClientError
from conftest import SAMPLE_REG, SAMPLE_TOKEN, write_store

from kirov_session_manager import session, stores
from kirov_session_manager.exceptions import (
    ApprovalTimeoutError,
    DeviceAuthError,
    DeviceComplianceError,
    NoRefreshTokenError,
    ProfileNotReadyError,
    VerificationError,
)
from kirov_session_manager.misc import sha12

UTC = datetime.UTC
ARGS = argparse.Namespace(check_expiry=None, headed=False, schedule=None)
ARGS_GATED = argparse.Namespace(check_expiry=30, headed=False, schedule=None)


@pytest.fixture
def device_flow_ok(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mock the preflight probe + the three device-flow collaborators for a
    successful renewal."""
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LIVE')
    monkeypatch.setattr(
        session,
        'start_device_auth',
        lambda *_a: {'verificationUriComplete': 'https://u', 'deviceCode': 'd', 'interval': 1, 'expiresIn': 600},
    )
    monkeypatch.setattr(session, 'approve_in_dedicated', lambda *_a, **_k: 'APPROVED')
    monkeypatch.setattr(
        session,
        'poll_token',
        lambda *_a: {'accessToken': 'access-B', 'refreshToken': 'refresh-B', 'expiresIn': 3600},
    )


def _stored_token(
    db: Path,
) -> dict[str, Any]:
    token: dict[str, Any] = json.loads(
        dict(sqlite3.connect(db).execute('SELECT key, value FROM auth_kv'))[stores.TOKEN_KEY]
    )
    return token


def test_full_device_renewal_writes_verifies_and_tracks(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
) -> None:
    assert session.run_once(ARGS) == 0
    tok = _stored_token(kiro_env.db)
    assert tok['access_token'] == 'access-B'  # noqa: S105
    assert tok['refresh_token'] == 'refresh-B'  # noqa: S105
    assert '+00:00' in tok['expires_at']
    state = json.loads(kiro_env.state.read_text(encoding='utf-8'))
    assert sha12('refresh-B') in state['tokens']


def test_check_expiry_skips_when_tracked_and_fresh(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
) -> None:
    token = dict(SAMPLE_TOKEN)
    token['expires_at'] = (datetime.datetime.now(UTC) + datetime.timedelta(hours=1)).isoformat()
    write_store(kiro_env.db, token, dict(SAMPLE_REG))
    session._record_refresh_mint('refresh-A', datetime.datetime.now(UTC))
    assert session.run_once(ARGS_GATED) == 0
    assert _stored_token(kiro_env.db)['refresh_token'] == 'refresh-A'  # untouched  # noqa: S105


def test_check_expiry_renews_when_near_expiry(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
) -> None:
    minted = datetime.datetime.now(UTC) - datetime.timedelta(hours=session.CONFIG.refresh_ttl_hours)
    session._record_refresh_mint('refresh-A', minted)
    assert session.run_once(ARGS_GATED) == 0
    assert _stored_token(kiro_env.db)['refresh_token'] == 'refresh-B'  # noqa: S105


def test_check_expiry_mints_on_unknown_expiry(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
) -> None:
    assert session.run_once(ARGS_GATED) == 0  # no state file -> cold start mint
    assert _stored_token(kiro_env.db)['refresh_token'] == 'refresh-B'  # noqa: S105


def test_login_required_maps_to_profile_not_ready(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session, 'approve_in_dedicated', lambda *_a, **_k: 'LOGIN_REQUIRED')
    with pytest.raises(ProfileNotReadyError):
        session.run_once(ARGS)


def test_unconfirmed_approval_caps_poll_and_maps_timeout(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session, 'approve_in_dedicated', lambda *_a, **_k: 'UNKNOWN')
    seen: dict[str, int] = {}

    def fake_poll(
        _r: str,
        _cid: str,
        _cs: str,
        _dc: str,
        _interval: int,
        expires_in: int,
    ) -> dict[str, str]:
        seen['expires_in'] = expires_in
        raise ApprovalTimeoutError('timed out')

    monkeypatch.setattr(session, 'poll_token', fake_poll)
    with pytest.raises(ProfileNotReadyError):
        session.run_once(ARGS)
    assert seen['expires_in'] == session.CONFIG.unconfirmed_poll_cap_seconds


def test_confirmed_approval_keeps_timeout_retryable(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_poll(
        *_a: object,
    ) -> dict[str, str]:
        raise ApprovalTimeoutError('timed out')

    monkeypatch.setattr(session, 'poll_token', fake_poll)
    with pytest.raises(ApprovalTimeoutError):
        session.run_once(ARGS)


def test_missing_refresh_token_in_response(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session, 'poll_token', lambda *_a: {'accessToken': 'a', 'expiresIn': 3600})
    with pytest.raises(NoRefreshTokenError):
        session.run_once(ARGS)


def test_verification_fails_when_refresh_not_rotated(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        session,
        'poll_token',
        lambda *_a: {'accessToken': 'access-B', 'refreshToken': SAMPLE_TOKEN['refresh_token'], 'expiresIn': 3600},
    )
    with pytest.raises(VerificationError):
        session.run_once(ARGS)


def test_pkce_branch_writes_registration_row(
    kiro_env: SimpleNamespace,
    profile_live: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    write_store(kiro_env.db, dict(SAMPLE_TOKEN), None)  # registration wiped (post-logout)
    new_reg = dict(SAMPLE_REG, client_id='client-id-NEW')
    monkeypatch.setattr(
        session,
        'pkce_login',
        lambda *_a, **_k: (new_reg, {'accessToken': 'access-B', 'refreshToken': 'refresh-B', 'expiresIn': 3600}),
    )
    assert session.run_once(ARGS) == 0
    rows = dict(sqlite3.connect(kiro_env.db).execute('SELECT key, value FROM auth_kv'))
    assert json.loads(rows[stores.REG_KEY])['client_id'] == 'client-id-NEW'


def _client_error(
    code: str,
) -> ClientError:
    return ClientError({'Error': {'Code': code, 'Message': 'x'}}, 'StartDeviceAuthorization')


@pytest.fixture
def pkce_ok(
    monkeypatch: pytest.MonkeyPatch,
) -> list[str]:
    """Stub a successful PKCE login (a NEW client); returns the call log."""
    calls: list[str] = []
    new_reg = dict(SAMPLE_REG, client_id='client-id-NEW', client_secret_expires_at='2031-01-01T00:00:00+00:00')  # noqa: S106 -- an expiry date, not a secret

    def fake_pkce(*_a: Any, **_k: Any) -> Any:
        calls.append('pkce')
        return new_reg, {'accessToken': 'access-B', 'refreshToken': 'refresh-B', 'expiresIn': 3600}

    monkeypatch.setattr(session, 'pkce_login', fake_pkce)
    return calls


def _stored_reg(
    db: Path,
) -> dict[str, Any]:
    reg: dict[str, Any] = json.loads(
        dict(sqlite3.connect(db).execute('SELECT key, value FROM auth_kv'))[stores.REG_KEY]
    )
    return reg


def test_expired_client_is_replaced_without_trying_it(
    kiro_env: SimpleNamespace,
    profile_live: None,
    pkce_ok: list[str],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Regression: a store whose client registration had expired failed every renewal
    with InvalidClientException ("Client is expired") instead of registering a new one."""
    write_store(kiro_env.db, None, dict(SAMPLE_REG, client_secret_expires_at='2026-09-22T15:35:55Z'))  # noqa: S106 -- an expiry date, not a secret
    monkeypatch.setattr(session, 'start_device_auth', lambda *_a: pytest.fail('an expired client must not be tried'))
    with caplog.at_level(logging.WARNING):
        assert session.run_once(ARGS) == 0
    assert pkce_ok == ['pkce']
    assert _stored_reg(kiro_env.db)['client_id'] == 'client-id-NEW'
    assert _stored_token(kiro_env.db)['refresh_token'] == 'refresh-B'  # noqa: S105
    assert 'the stored client registration expired at 2026-09-22T15:35:55' in caplog.text


def test_client_rejected_by_identity_center_is_replaced(
    kiro_env: SimpleNamespace,
    profile_live: None,
    pkce_ok: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A client whose recorded expiry is still ahead but that Identity Center refuses
    (revoked) gets the same recovery: the server has the last word."""

    def rejected(*_a: Any) -> Any:
        try:
            raise _client_error('InvalidClientException')
        except ClientError as e:
            raise DeviceAuthError(f'start-device-authorization failed: {e}', retryable=False) from e

    monkeypatch.setattr(session, 'start_device_auth', rejected)
    assert session.run_once(ARGS) == 0
    assert pkce_ok == ['pkce']
    assert _stored_reg(kiro_env.db)['client_id'] == 'client-id-NEW'


def test_other_device_auth_failures_still_fail(
    kiro_env: SimpleNamespace,
    profile_live: None,
    pkce_ok: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def throttled(*_a: Any) -> Any:
        try:
            raise _client_error('ThrottlingException')
        except ClientError as e:
            raise DeviceAuthError(f'start-device-authorization failed: {e}', retryable=True) from e

    monkeypatch.setattr(session, 'start_device_auth', throttled)
    with pytest.raises(DeviceAuthError):
        session.run_once(ARGS)
    assert pkce_ok == []


def test_client_unusable_reasons() -> None:
    now = datetime.datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
    ttl = datetime.timedelta(seconds=session.CONFIG.default_device_code_ttl_seconds)
    assert session._client_unusable({}, now) == 'no client registration found (post-logout?)'
    assert session._client_unusable({'client_id': 'c'}, now) is not None  # no secret
    base = {'client_id': 'c', 'client_secret': 's'}
    assert session._client_unusable(base, now) is None  # expiry unknown: Identity Center decides
    assert session._client_unusable({**base, 'client_secret_expires_at': 'garbage'}, now) is None
    assert session._client_unusable({**base, 'client_secret_expires_at': (now + 2 * ttl).isoformat()}, now) is None
    # Expiring before a device code minted now would: as good as expired.
    soon = {**base, 'client_secret_expires_at': (now + ttl / 2).isoformat()}
    assert 'expired at' in (session._client_unusable(soon, now) or '')


def test_check_expiry_skips_the_refresh_grant_with_an_expired_client(
    kiro_env: SimpleNamespace,
    profile_live: None,
    pkce_ok: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The access-token refresh without the browser needs the client too: with an expired one
    it is not even tried, and the cycle goes straight to a new client."""
    token = dict(SAMPLE_TOKEN, expires_at=(datetime.datetime.now(UTC) - datetime.timedelta(minutes=1)).isoformat())
    write_store(kiro_env.db, token, dict(SAMPLE_REG, client_secret_expires_at='2026-09-22T15:35:55Z'))  # noqa: S106 -- an expiry date, not a secret
    session._record_refresh_mint('refresh-A', datetime.datetime.now(UTC))  # refresh token healthy
    monkeypatch.setattr(session, 'refresh_access_token', lambda *_a: pytest.fail('doomed refresh grant'))
    assert session.run_once(ARGS_GATED) == 0
    assert pkce_ok == ['pkce']


def test_preflight_fails_before_spending_a_device_code(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An SSO session that cannot be restored must be caught BEFORE start_device_auth
    is called -- otherwise every failed cycle leaves an orphaned device code behind."""
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LOGIN_REQUIRED')
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'LOGIN_REQUIRED')
    called = False

    def spy(*_a: object) -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr(session, 'start_device_auth', spy)
    with pytest.raises(ProfileNotReadyError):
        session.run_once(ARGS)
    assert called is False


def test_preflight_heals_a_dead_session_and_renews(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The failure mode this change removes: a lapsed profile session used to stop
    every renewal until a human ran `setup`. Now the device vouches for itself and
    the renewal simply continues."""
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'LOGIN_REQUIRED')
    monkeypatch.setattr(session, 'attempt_silent_login', lambda *_a, **_k: 'LIVE')
    assert session.run_once(ARGS) == 0


def test_preflight_blocked_browser_is_not_reported_as_an_expired_session(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Running `setup` cannot fix Conditional Access, so the error must not say so."""
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'BLOCKED')
    with pytest.raises(DeviceComplianceError):
        session.run_once(ARGS)


def test_inconclusive_preflight_still_renews(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A probe that reaches no verdict must not block a renewal; the consent walker
    has its own grounded detection."""
    monkeypatch.setattr(session, 'probe_profile_session', lambda *_a, **_k: 'UNKNOWN')
    assert session.run_once(ARGS) == 0


def test_check_expiry_skip_costs_no_browser(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The gate runs before the preflight, so a skipped cycle never launches Chrome."""

    def boom(*_a: object, **_k: object) -> str:
        raise AssertionError('the preflight must not run when the gate skips')

    token = dict(SAMPLE_TOKEN)
    token['expires_at'] = (datetime.datetime.now(UTC) + datetime.timedelta(hours=1)).isoformat()
    write_store(kiro_env.db, token, dict(SAMPLE_REG))
    session._record_refresh_mint('refresh-A', datetime.datetime.now(UTC))
    monkeypatch.setattr(session, 'probe_profile_session', boom)
    assert session.run_once(ARGS_GATED) == 0


def test_scheduled_gate_refreshes_access_before_next_cycle(
    kiro_env: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A healthy refresh token must not hide an access token due before the next tick."""
    now = datetime.datetime.now(UTC)
    token = dict(SAMPLE_TOKEN)
    token['expires_at'] = (now + datetime.timedelta(minutes=10)).isoformat()
    write_store(kiro_env.db, token, dict(SAMPLE_REG))
    session._record_refresh_mint('refresh-A', now)
    tracked_before = kiro_env.state.read_text(encoding='utf-8')
    monkeypatch.setattr(
        session,
        'refresh_access_token',
        lambda *_a: {'accessToken': 'access-fast', 'refreshToken': 'refresh-A', 'expiresIn': 2700},
    )
    monkeypatch.setattr(session, 'start_device_auth', lambda *_a: pytest.fail('browser flow must not start'))

    args = argparse.Namespace(check_expiry=60, headed=False, schedule=15)
    assert session.run_once(args) == 0
    stored = _stored_token(kiro_env.db)
    assert stored['access_token'] == 'access-fast'  # noqa: S105
    assert stored['refresh_token'] == 'refresh-A'  # unchanged  # noqa: S105
    assert kiro_env.state.read_text(encoding='utf-8') == tracked_before


def test_rejected_access_refresh_falls_back_to_full_authorization(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.datetime.now(UTC)
    token = dict(SAMPLE_TOKEN)
    token['expires_at'] = (now - datetime.timedelta(minutes=1)).isoformat()
    write_store(kiro_env.db, token, dict(SAMPLE_REG))
    session._record_refresh_mint('refresh-A', now)
    monkeypatch.setattr(session, 'refresh_access_token', lambda *_a: None)

    args = argparse.Namespace(check_expiry=60, headed=False, schedule=15)
    assert session.run_once(args) == 0
    assert _stored_token(kiro_env.db)['refresh_token'] == 'refresh-B'  # noqa: S105


def test_non_extending_access_refresh_falls_back_to_full_authorization(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A grant that hands back the still-valid token (remaining lifetime only) is no refresh."""
    now = datetime.datetime.now(UTC)
    token = dict(SAMPLE_TOKEN)
    token['expires_at'] = (now + datetime.timedelta(minutes=13)).isoformat()
    write_store(kiro_env.db, token, dict(SAMPLE_REG))
    session._record_refresh_mint('refresh-A', now)
    monkeypatch.setattr(
        session,
        'refresh_access_token',
        lambda *_a: {'accessToken': 'access-same', 'refreshToken': 'refresh-A', 'expiresIn': 780},
    )

    args = argparse.Namespace(check_expiry=60, headed=False, schedule=15)
    assert session.run_once(args) == 0
    assert _stored_token(kiro_env.db)['refresh_token'] == 'refresh-B'  # noqa: S105


def test_empty_store_reports_logged_out_not_cold_start(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """len=0 is a logged-out store, not an untracked token -- say which one it is."""
    write_store(kiro_env.db, dict(SAMPLE_TOKEN, refresh_token=''), dict(SAMPLE_REG))
    with caplog.at_level('INFO'):
        assert session.run_once(ARGS_GATED) == 0
    assert 'no refresh token in the auth store' in caplog.text


def test_missing_token_row_recovers_even_with_expiry_gate(
    kiro_env: SimpleNamespace,
    device_flow_ok: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Kiro can remove the token row while leaving its client registration behind."""
    write_store(kiro_env.db, None, dict(SAMPLE_REG))
    with caplog.at_level('INFO'):
        assert session.run_once(ARGS_GATED) == 0
    assert _stored_token(kiro_env.db)['refresh_token'] == 'refresh-B'  # noqa: S105
    assert 'no refresh token in the auth store' in caplog.text
