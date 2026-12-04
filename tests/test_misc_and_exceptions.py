"""Coverage for misc.py utilities and the exceptions.py hierarchy."""

import datetime
import io
import logging

import pytest
from botocore.exceptions import BotoCoreError, ClientError

from kirov_session_manager import exceptions, misc, session


def test_sha12_is_short_and_stable() -> None:
    assert misc.sha12('secret') == misc.sha12('secret')
    assert len(misc.sha12('secret')) == 12  # noqa: PLR2004
    assert misc.sha12('a') != misc.sha12('b')


@pytest.mark.parametrize(
    's',
    [
        '2026-07-23T16:08:16Z',  # legacy compact form
        '2026-07-23T16:08:16+00:00',  # our isoformat writes
        '2026-07-23T16:08:16.0412958Z',  # kiro-cli's 7-digit fractions
    ],
)
def test_parse_expiry_accepts_all_known_forms(
    s: str,
) -> None:
    dt = misc.parse_expiry(s)
    assert dt.tzinfo is not None
    assert (dt.year, dt.hour) == (2026, 16)


def test_parse_expiry_assumes_utc_for_naive_input() -> None:
    dt = misc.parse_expiry('2026-07-23T16:08:16')
    assert dt.tzinfo == datetime.UTC


def test_parse_expiry_round_trips_isoformat() -> None:
    d = datetime.datetime(2026, 7, 23, 16, 8, 16, tzinfo=datetime.UTC)
    assert misc.parse_expiry(d.isoformat(timespec='seconds')) == d


def test_free_port_is_bindable_int() -> None:
    port = misc.free_port()
    assert isinstance(port, int)
    assert 0 < port < 65536  # noqa: PLR2004


def _capture(
    level: int,
) -> str:
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    misc.log.handlers = [handler]
    misc.log.propagate = False
    misc.log.setLevel(level)
    try:
        raise exceptions.DbWriteError('DB locked')
    except exceptions.ApplicationError as e:
        misc.log_expected_failure('cycle failed (%s)', e)
    misc.log.handlers = []
    return buf.getvalue()


def test_log_expected_failure_is_clean_at_info_level() -> None:
    out = _capture(logging.INFO)
    assert 'cycle failed (DB locked)' in out
    assert 'Traceback' not in out


def test_log_expected_failure_has_no_traceback_even_in_verbose() -> None:
    # Expected failures are curated messages, not bugs: no stack trace, ever.
    out = _capture(logging.DEBUG)
    assert 'cycle failed (DB locked)' in out
    assert 'Traceback' not in out


def test_configure_logging_sets_debug_level() -> None:
    root = logging.getLogger()
    old_handlers, old_level = root.handlers[:], root.level
    root.handlers = []  # basicConfig is a no-op while handlers exist (pytest adds one)
    try:
        misc.configure_logging(verbose=True)
        assert root.level == logging.DEBUG
        formatter = root.handlers[0].formatter
        assert formatter is not None
        assert formatter.datefmt == '%Y-%m-%dT%H:%M:%S%z'
    finally:
        root.handlers, root.level = old_handlers, old_level


def test_exception_codes_and_retryability() -> None:
    codes = {
        c.__name__: (c.code, c.retryable)
        for c in vars(exceptions).values()
        if isinstance(c, type) and issubclass(c, exceptions.ApplicationError)
    }
    assert len(codes) == 17  # noqa: PLR2004
    assert codes['StoreError'] == (1, False)
    assert codes['ConfigurationError'] == (15, False)
    assert codes['DbWriteError'] == (3, True)
    assert codes['ProfileNotReadyError'] == (8, False)
    assert codes['ProfileWipeError'] == (12, False)
    assert codes['DeviceComplianceError'] == (13, False)
    assert codes['BrowserNotInstalledError'] == (16, False)
    # A closed window is the user's own doing and costs nothing to retry, so unlike
    # the other browser failures it is retryable WITHOUT being human_recoverable.
    assert codes['BrowserClosedError'] == (14, True)
    assert exceptions.BrowserClosedError.human_recoverable is False
    # Exit codes are a public contract (ARCHITECTURE.md §7): no two may collide.
    exit_codes = [code for name, (code, _) in codes.items() if name != 'ApplicationError']
    assert len(set(exit_codes)) == len(exit_codes) - 1  # only ApprovalTimeoutError reuses TokenError's
    # Both say "a human has to act", which is what keeps the scheduler polling
    # rather than exiting -- they differ in WHICH action.
    assert exceptions.DeviceComplianceError.human_recoverable is True
    assert issubclass(exceptions.ApprovalTimeoutError, exceptions.TokenError)
    assert codes['ApprovalTimeoutError'] == (5, True)


def test_per_instance_retryable_override() -> None:
    assert exceptions.StoreError('missing').retryable is False
    assert exceptions.StoreError('locked', retryable=True).retryable is True
    assert exceptions.TokenError('x', retryable=False).retryable is False


def test_is_transient_classification() -> None:
    def client_error(
        code: str,
    ) -> ClientError:
        return ClientError({'Error': {'Code': code, 'Message': 'x'}}, 'op')

    assert session._is_transient(BotoCoreError()) is True
    assert session._is_transient(client_error('ThrottlingException')) is True
    assert session._is_transient(client_error('SlowDownException')) is True
    assert session._is_transient(client_error('InvalidClientException')) is False
    assert session._is_transient(ValueError('x')) is False
    assert session._is_invalid_client(client_error('InvalidClientException')) is True
    assert session._is_invalid_client(client_error('ThrottlingException')) is False
    assert session._is_invalid_client(None) is False
