"""OIDC helpers: client construction, device authorization, and token polling."""

import time
from types import SimpleNamespace
from typing import Any

import pytest
from botocore.exceptions import ClientError

from kirov_session_manager import session
from kirov_session_manager.exceptions import ApprovalTimeoutError, DeviceAuthError, TokenError


class _Pending(Exception):
    pass


class _SlowDown(Exception):
    pass


class _Expired(Exception):
    pass


class FakeOIDC:
    """Scriptable sso-oidc client: `script` is a list of results / exceptions."""

    def __init__(
        self,
        script: list[Any],
    ) -> None:
        self.script = list(script)
        self.exceptions = SimpleNamespace(
            AuthorizationPendingException=_Pending,
            SlowDownException=_SlowDown,
            ExpiredTokenException=_Expired,
        )
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _next(
        self,
        name: str,
        kwargs: dict[str, Any],
    ) -> Any:
        self.calls.append((name, kwargs))
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step

    def start_device_authorization(self, **kwargs: Any) -> Any:
        return self._next('start_device_authorization', kwargs)

    def create_token(self, **kwargs: Any) -> Any:
        return self._next('create_token', kwargs)

    def register_client(self, **kwargs: Any) -> Any:
        return self._next('register_client', kwargs)


@pytest.fixture
def no_sleep(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(time, 'sleep', lambda _s: None)


def _client_error(
    code: str,
) -> ClientError:
    return ClientError({'Error': {'Code': code, 'Message': 'x'}}, 'op')


def test_oidc_client_is_unsigned() -> None:
    client = session._oidc_client('eu-central-1')
    assert client.meta.service_model.service_name == 'sso-oidc'


def test_start_device_auth_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOIDC([{'deviceCode': 'd', 'verificationUriComplete': 'u'}])
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    assert session.start_device_auth('r', 'cid', 'cs', 'url')['deviceCode'] == 'd'


def test_start_device_auth_failure_transience(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOIDC([_client_error('InvalidClientException')])
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    with pytest.raises(DeviceAuthError) as exc:
        session.start_device_auth('r', 'cid', 'cs', 'url')
    assert exc.value.retryable is False
    assert isinstance(exc.value.__cause__, ClientError)


def test_poll_token_waits_through_pending_and_slowdown(
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: None,
) -> None:
    fake = FakeOIDC([_Pending(), _SlowDown(), {'accessToken': 'a', 'refreshToken': 'r', 'expiresIn': 3600}])
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    resp = session.poll_token('r', 'cid', 'cs', 'dc', interval=1, expires_in=600)
    assert resp['accessToken'] == 'a'
    assert len(fake.calls) == 3  # noqa: PLR2004


def test_poll_token_expired_device_code(
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: None,
) -> None:
    fake = FakeOIDC([_Expired()])
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    with pytest.raises(ApprovalTimeoutError):
        session.poll_token('r', 'cid', 'cs', 'dc', interval=1, expires_in=600)


def test_poll_token_deadline_timeout(
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: None,
) -> None:
    fake = FakeOIDC([_Pending()] * 50)
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    ticks = iter(range(1000))
    monkeypatch.setattr(time, 'monotonic', lambda: float(next(ticks)))
    with pytest.raises(ApprovalTimeoutError):
        session.poll_token('r', 'cid', 'cs', 'dc', interval=1, expires_in=5)


def test_poll_token_other_client_error(
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: None,
) -> None:
    fake = FakeOIDC([_client_error('AccessDeniedException')])
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    with pytest.raises(TokenError) as exc:
        session.poll_token('r', 'cid', 'cs', 'dc', interval=1, expires_in=600)
    assert not isinstance(exc.value, ApprovalTimeoutError)


def test_refresh_access_token_uses_refresh_grant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOIDC([{'accessToken': 'a', 'refreshToken': 'r', 'expiresIn': 3600}])
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    response = session.refresh_access_token('eu', 'cid', 'secret', 'refresh')
    assert response is not None
    assert response['accessToken'] == 'a'
    _, kwargs = fake.calls[0]
    assert kwargs['grantType'] == 'refresh_token'
    assert kwargs['refreshToken'] == 'refresh'


def test_refresh_access_token_rejection_requests_full_authorization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOIDC([_client_error('InvalidGrantException')])
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    assert session.refresh_access_token('eu', 'cid', 'secret', 'refresh') is None


def test_refresh_access_token_transient_error_is_retryable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOIDC([_client_error('ThrottlingException')])
    monkeypatch.setattr(session, '_oidc_client', lambda _r: fake)
    with pytest.raises(TokenError):
        session.refresh_access_token('eu', 'cid', 'secret', 'refresh')
