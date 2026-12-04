"""Windows-side bridge to the Kiro CLI inside a WSL distro (the ``wsl-cli`` store).

The WSL Kiro CLI keeps its SQLite store inside the distro. Writing it over the
``\\\\wsl.localhost`` share would be unsafe -- that is a 9P network-style file system,
and SQLite's locking is not reliable there -- so the work is done inside the distro by
`kirov_session_manager.wsl_helper`, run through ``wsl.exe --exec python3``. Requests and
replies (tokens included) travel over stdin / stdout only.

**ksm never starts WSL.** Every call into a distro is preceded by a check that the
distro is already running (``wsl.exe -l --running -q``, which only lists). A distro that
is not running is skipped, not booted. The remaining window -- the distro stopping
between that check and the call -- is a few milliseconds wide and documented.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from kirov_session_manager import wsl_helper
from kirov_session_manager.exceptions import StoreError

#: The helper's source, as a ``python3 -c`` program that contains no space or double
#: quote: Windows argument quoting therefore leaves it untouched, and ``--exec`` hands it
#: to python3 without a shell in between.
_LAUNCHER = "exec(__import__('base64').b64decode('{}'))".format(
    base64.b64encode(Path(wsl_helper.__file__).read_bytes()).decode('ascii')
)
#: Registry key under which WSL records the distros and the default one.
_LXSS_KEY = r'Software\Microsoft\Windows\CurrentVersion\Lxss'


def wsl_exe() -> str | None:
    """:return: The path of ``wsl.exe``, or ``None`` when WSL is not available (also off Windows)."""
    if sys.platform != 'win32':
        return None
    return shutil.which('wsl.exe')


def _decode(
    raw: bytes,
) -> str:
    """Decode ``wsl.exe`` output: UTF-16LE when redirected (unless ``WSL_UTF8=1``), else UTF-8."""
    text = raw.decode('utf-16-le', errors='replace') if b'\x00' in raw else raw.decode('utf-8', errors='replace')
    return text.lstrip('\ufeff')  # cspell:ignore ufeff


def running_distros(
    exe: str,
    timeout: float,
) -> set[str]:
    """The names of the WSL distros that are running right now.

    ``wsl.exe -l --running -q`` only lists; it never starts a distro or the WSL VM.

    :param exe: The path of ``wsl.exe``.
    :param timeout: Seconds to wait for ``wsl.exe``.
    :return: The running distros (empty if none, or if ``wsl.exe`` fails).
    """
    try:
        proc = subprocess.run(  # noqa: S603 -- fixed argv, no shell
            [exe, '-l', '--running', '-q'], capture_output=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return set()
    if proc.returncode != 0:
        return set()
    return {line.strip() for line in _decode(proc.stdout).splitlines() if line.strip()}


def default_distro() -> str:
    """The user's default WSL distro, read from the registry (no subprocess, no boot).

    :return: The distro name, or ``''`` if there is none (or off Windows).
    """
    if sys.platform != 'win32':
        return ''
    import winreg  # noqa: PLC0415 -- Windows-only

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _LXSS_KEY) as key:
            guid = winreg.QueryValueEx(key, 'DefaultDistribution')[0]
            with winreg.OpenKey(key, str(guid)) as distro_key:
                name = winreg.QueryValueEx(distro_key, 'DistributionName')[0]
    except OSError:
        return ''
    return name if isinstance(name, str) else ''


def run_helper(
    exe: str,
    distro: str,
    request: dict[str, Any],
    timeout: float,
) -> dict[str, Any]:
    """Run `wsl_helper` inside `distro`: `request` on stdin, the reply from stdout.

    Refuses to run unless `distro` is running -- this is the "never start WSL" guarantee,
    re-checked right before every call.

    :param exe: The path of ``wsl.exe``.
    :param distro: The WSL distro to run in.
    :param request: The helper request (see `wsl_helper`).
    :param timeout: Seconds to wait for the helper.
    :return: The helper's reply (``ok`` is ``True`` or ``False``).
    :raises StoreError: The distro is not running (never started for this), the call
        timed out (retryable), or no usable reply came back (e.g. no ``python3``).
    """
    if distro not in running_distros(exe, timeout):
        raise StoreError(f'WSL distro {distro!r} is not running (ksm never starts WSL)')
    cmd = [exe, '-d', distro, '--exec', 'python3', '-c', _LAUNCHER]
    try:
        proc = subprocess.run(  # noqa: S603 -- fixed argv, no shell; secrets go over stdin
            cmd, input=json.dumps(request).encode('utf-8'), capture_output=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as e:
        raise StoreError(f'the WSL bridge to {distro!r} timed out after {timeout:g}s', retryable=True) from e
    except OSError as e:
        raise StoreError(f'could not run wsl.exe: {e}') from e
    try:
        reply = json.loads(proc.stdout.decode('utf-8'))
    except ValueError:
        reply = None
    if not isinstance(reply, dict):
        detail = _decode(proc.stderr).strip()[:300] or 'no output'
        raise StoreError(
            f'the WSL bridge to {distro!r} gave no usable reply (exit {proc.returncode}: {detail}). '
            f'Is python3 installed in that distro?'
        )
    return reply
