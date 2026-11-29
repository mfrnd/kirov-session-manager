"""Typed, expected failures for the KiroV Session Manager tool.

Every subclass carries `code` (the process exit code, see ARCHITECTURE.md §7) and
`retryable` (whether the scheduler's quick retries can plausibly succeed). Anything
that is NOT an ApplicationError is treated as a bug and propagates with a traceback.
"""

from __future__ import annotations


class ApplicationError(Exception):
    """Base for expected, user-facing failures.

    Subclasses set `code` (the process exit code the entry point returns) and
    `retryable` (whether the scheduler's quick retries can plausibly succeed, i.e.
    the condition is transient; otherwise a human or config change is required and
    the scheduler exits immediately). Raise sites with mixed causes may override
    the class default per instance via the `retryable=` keyword.

    `human_recoverable` is the third axis: the tool cannot fix the condition, but a
    human can WITHOUT stopping the scheduler (running `setup` in another terminal),
    so the scheduler keeps polling at its normal interval instead of exiting -- the
    next cycle succeeds on its own once the human is done.
    """

    code: int = 1
    retryable: bool = False
    human_recoverable: bool = False

    def __init__(
        self,
        msg: str = '',
        *,
        retryable: bool | None = None,
    ) -> None:
        """
        :param msg: Human-readable failure description (never contains secrets).
        :param retryable: Per-instance override of the class-level `retryable`
            default; ``None`` keeps the class default.
        """
        super().__init__(msg)
        if retryable is not None:
            self.retryable = retryable


class StoreError(ApplicationError):
    """The auth store is missing (non-retryable) or unreadable; the raise site marks
    the read-lock cause retryable."""

    code = 1


class ConfigurationError(ApplicationError):
    """A required tenant-specific setting could not be read from either Kiro's
    auth store, the environment, or the command line."""

    code = 15


class DeviceAuthError(ApplicationError):
    """`start-device-authorization` failed (usually a network blip; the raise site
    downgrades API rejections to non-retryable)."""

    code = 2
    retryable = True


class DbWriteError(ApplicationError):
    """Writing the auth store failed (a running Kiro briefly holds the SQLite lock)."""

    code = 3
    retryable = True


class VerificationError(ApplicationError):
    """Post-write verification failed (may be a concurrent Kiro write)."""

    code = 4
    retryable = True


class TokenError(ApplicationError):
    """`create-token` / browser approval failed or timed out; a fresh cycle restarts
    the whole flow, so even an expired code is worth a retry."""

    code = 5
    retryable = True


class ApprovalTimeoutError(TokenError):
    """Polling ended without the device approval arriving (device code expired or
    the poll deadline passed). Inherits TokenError's code/retryable; when the
    browser ALSO failed to confirm the approval, `_renew_cycle` maps this to
    ProfileNotReadyError (the SSO session has likely expired)."""


class NoRefreshTokenError(ApplicationError):
    """The token response contained no refresh token (scope/policy issue -- the
    server would answer the same on a retry)."""

    code = 6


class ProfileNotReadyError(ApplicationError):
    """The dedicated profile has no usable SSO session and the silent (PRT-backed)
    login could not establish one either, so an interactive `setup` is required --
    which the human can do while the scheduler keeps polling, hence
    `human_recoverable`."""

    code = 8
    human_recoverable = True


class ChromeLaunchError(ApplicationError):
    """The dedicated Chrome profile could not be launched (usually busy: another
    browser -- e.g. the Playwright MCP -- holds the profile lock and will let go)."""

    code = 9
    retryable = True


class BrowserClosedError(ApplicationError):
    """The dedicated browser window disappeared while a flow was still using it --
    almost always a human closing it (the window is visible under ``--headed``).

    Distinct from `ChromeLaunchError`, whose "something else holds the profile lock,
    close it and retry" advice is actively misleading here: nothing is holding the
    profile, the window is simply gone. Retryable because the next attempt gets a
    fresh browser and the flow is idempotent -- the device code is re-minted.
    """

    code = 14
    retryable = True


class BrowserNotInstalledError(ApplicationError):
    """The selected browser channel (``--browser`` / ``KIRO_BROWSER``) is not installed,
    so Playwright cannot launch it.

    Distinct from `ChromeLaunchError` (a busy profile, which is transient) because this
    is not retryable: the user must install that browser or pick another. Fixing it
    needs an install + restart, not a `setup` in another terminal, so it is not
    `human_recoverable` either -- a scheduler exits with this code rather than polling."""

    code = 16


class SetupTimeoutError(ApplicationError):
    """Interactive setup timed out (needs the human)."""

    code = 10


class RegisterClientError(ApplicationError):
    """`register-client` failed (API rejections are persistent; the raise site marks
    network-level causes retryable)."""

    code = 11


class ProfileWipeError(ApplicationError):
    """`setup --reset` could not wipe the dedicated profile (a browser is probably
    still holding files in it; close it and re-run)."""

    code = 12


class DeviceComplianceError(ApplicationError):
    """The IdP refused the browser with its Conditional Access block page ("You
    can't get there from here"), recognized by its AADSTS error code (53000 / 53001),
    not by its wording.

    Distinct from `ProfileNotReadyError` because `setup` is NOT the remedy: the
    sign-in itself succeeds and is then refused because the browser could not
    present the device's Primary Refresh Token. The cause is the Microsoft SSO
    extension missing, disabled or corrupted in the dedicated profile, or the
    device having no PRT (check `dsregcmd /status`). A human can fix it while the
    scheduler keeps polling, hence `human_recoverable`."""

    code = 13
    human_recoverable = True
