# KiroV Session Manager

Keep a **Kiro CLI** IAM Identity Center (SSO-OIDC) session alive by minting a fresh
refresh token hands-off, approving the browser consent through a dedicated Chrome
profile.

Kiro's refresh token does **not** rotate, so a running session dies once that token
hits the org's IdC session ceiling. This tool performs a fresh authorization
(unattended, in a dedicated Chrome profile that keeps its own SSO login) and writes
the new token straight into Kiro's auth store, so the session keeps going. See
[ARCHITECTURE.md](ARCHITECTURE.md) for the full design.

## Requirements

- **Windows** — the tool reads Kiro's auth store under `%LOCALAPPDATA%\Kiro-Cli\`.
- **Python 3.12 or newer** (installed below).
- **[uv](https://docs.astral.sh/uv/)** — the Python/dependency manager this project
  uses. It can also install Python.
- **Google Chrome** — the consent is driven through the installed Chrome
  (`channel="chrome"`); no separate browser download is needed.
- **Kiro CLI** — the thing whose session is being kept alive.

## Installation

### 1. Install uv

In PowerShell:

```powershell
winget install --id=astral-sh.uv -e
```

or, without winget:

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

Close and reopen the terminal afterward so `uv` is on `PATH`. Verify with `uv --version`.

### 2. Install Python 3.12+

The simplest way is to let uv manage it (it reads the pinned version from
`.python-version`):

```powershell
uv python install 3.12
```

Alternatively install it system-wide (`winget install Python.Python.3.12`, or the
installer from [python.org](https://www.python.org/downloads/) — tick "Add
python.exe to PATH").

### 3. Get the code

Clone or copy this repository, then change into the project directory (the one
containing `pyproject.toml`):

```powershell
cd path\to\kirov-session-manager
```

### 4. Install the dependencies

```powershell
uv sync
```

This creates a local virtual environment (`.venv`) and installs the exact pinned
dependencies from `uv.lock` (boto3, Playwright, and the dev tools). Because the tool
uses the installed Google Chrome, `playwright install` is **not** needed.

Verify the install:

```powershell
uv run kirov-session-manager --help
```

### 5. Configure the Identity Center instance

KiroV Session Manager intentionally has no tenant-specific public defaults. If Kiro's
auth store already contains a session, the region and start URL are read from it.
Otherwise provide them through environment variables:

```powershell
$env:KIRO_REGION = 'eu-central-1'
$env:KIRO_START_URL = 'https://your-alias.awsapps.com/start/'
```

or as global flags before the subcommand:

```powershell
uv run kirov-session-manager --region eu-central-1 `
  --start-url https://your-alias.awsapps.com/start/ renew
```

## First-time setup — usually none

On a managed, Entra-joined machine there is usually **nothing to do**: the tool logs
its dedicated Chrome profile in by itself. The Microsoft SSO extension hands Chrome
the device's Primary Refresh Token, and Identity Center completes the sign-in from
that alone — no credentials typed, no MFA prompt, no window to close.

So the first command to run is just the real one:

```powershell
uv run kirov-session-manager renew
```

`renew` establishes the session itself when it needs to (it probes the profile first,
and logs in silently if the session is gone), and it says so plainly if a human is
genuinely required. **`setup` is the fallback for that case, not a prerequisite** —
you do not need to run it first, and on this machine you may never need it at all.

When you do run it:

```powershell
uv run kirov-session-manager setup
```

prints `Setup complete -- no interaction was needed.` after a few seconds, even on a
profile that has never been used — it takes the same silent path `renew` does.

It pauses for a few seconds first, logging that it waits for Chrome to install **and
enable** the Microsoft SSO extension in the profile. That wait is the whole trick —
the extension's files appear on disk seconds before Chrome has verified and enabled
them, and only an *enabled* extension can present the device PRT. Navigating sooner
is what sends the login to a sign-in form instead.

**If a human is needed anyway**, `setup` falls back to a real browser window: complete
the SSO login and close it. Closing is the "I'm done" signal; the command exits a
second or so later and prints `Session saved to the dedicated profile.` That happens
when the device cannot vouch for itself — no PRT (check `dsregcmd /status`), the
machine is unmanaged, or a Conditional Access policy insists on interactive sign-in.
This is the one thing `renew` cannot do for you: it is unattended and headless, so it
stops with `ProfileNotReadyError` (exit code `8`) and points here.

- `setup --manual` skips the silent attempt and goes straight to the window — for
  picking a different account, or re-authenticating against such a policy.
- `setup --reset` wipes the profile and starts from scratch (`renew` never destroys
  profile state, so this too is `setup`-only).

If the browser window is closed while any of these is working, the tool says so and
exits `14` without touching your saved tokens — just re-run it.

If a login ever ends on the Conditional Access block page
<!-- cspell:disable -->
*"You can't get there from here"* / *"Der Wechsel von hier nach dort ist nicht möglich"*
<!-- cspell:enable -->
(error `AADSTS53000` or `AADSTS53001`, which is how the tool recognizes it in any display
language), the device-compliance
check is refusing the browser: the tool reports that distinctly (exit code `13`)
rather than pointing at `setup`, because `setup` is not the remedy. Check that
the SSO extension is enabled in the dedicated profile and that the device still has a
PRT (details in `ARCHITECTURE.md` §3.3).

## Usage

Run these with the **Kiro CLI closed** so it does not hold a lock on the SQLite auth
store.

```powershell
uv run kirov-session-manager renew                                  # hands-off refresh (headless)
uv run kirov-session-manager renew --headed                         # same, but show the browser
uv run kirov-session-manager renew --check-expiry 30                # browser renewal only if <30 min refresh-token life remains
uv run kirov-session-manager renew --schedule 15 --check-expiry 60  # daemon: poll every 15 min, renew when <60 min TTL
uv run kirov-session-manager status                                 # session/token status + is the profile still logged in?
uv run kirov-session-manager status --no-probe                      # same, but skip the (few-second) browser liveness check
uv run kirov-session-manager -v renew                               # DEBUG logging for auth debugging -- the output contains secrets
```

`status` answers the question that actually matters before a renewal is due: besides the
stored token it opens the dedicated profile and reports whether its SSO session is still
alive. A profile directory can sit there looking healthy for hours after its cookies have
died — `--no-probe` skips the check when only the stored-token summary is wanted. An
expired session is no longer an alarm, and `status` says so: the next renewal
re-establishes it silently.

`renew --schedule` keeps running and renews on a cadence — leave it in a terminal or
run it under Windows Task Scheduler. Press Ctrl+C to stop it. Exit codes are `0` for
success and non-zero on failure (`130` for Ctrl+C); the full taxonomy is in
[ARCHITECTURE.md](ARCHITECTURE.md#7-safety--correctness-properties).
The expiry gate protects both clocks: a healthy refresh token avoids an expensive
browser authorization, while an access token that will expire before the next cycle
is refreshed directly with the refresh-token grant. If Kiro removed its token row,
the next cycle performs a full recovery.

Before it announces its loop, the scheduler checks the dedicated profile once — and logs
it in if its session has lapsed, so a daemon that used to be dead on arrival now starts
working. It only reports a problem when the device cannot vouch for itself, and then
starts anyway and **keeps polling**: run `uv run kirov-session-manager setup` in another terminal
and the next cycle picks up by itself, no restart needed. Every renewal re-checks the
profile before spending any request on Identity Center, so a scheduler waiting on a human
costs almost nothing per cycle.

Keep the `--schedule` interval **shorter** than `--check-expiry`. The poll itself is
cheap — it only reads the tracked expiry and does nothing until the token is within
the window, so a browser renewal still happens at most once per refresh-token
lifetime. But if the interval is longer than the window, a poll can find the token
just above the threshold, skip it, and the next poll lands after it has already
expired — missing the window entirely. A shorter interval guarantees at least one
poll falls inside it (e.g. poll every 15 min for a 60-min window).

## Configuration

Settings use built-in defaults where a public default is safe, overridable by a
`KIRO_*` environment variable and then by a CLI flag — **precedence is CLI flag >
env var > default**. The tenant-specific region and start URL have no public default.
Global flags (data locations and the SSO instance) precede the subcommand; two
renew-only flags sit on `renew`:

```powershell
uv run kirov-session-manager --cli-db D:\alt\data.sqlite3 --region eu-central-1 status
uv run kirov-session-manager renew --profile-arn arn:aws:codewhisperer:eu-central-1:123:profile/ABC
```

OAuth scopes are not configurable: the Kiro CLI registers a fixed set, and the tool
uses it whenever it has to register a client itself. Malformed values are rejected up
front rather than failing mid-run: a bad flag (a non-positive `--schedule` or TTL)
exits `2` with a usage error, and a bad `KIRO_*` value exits `15`.

**Logging and secrets.** At the default level no secret is ever logged, only
fingerprints. `-v` is meant for debugging authentication problems and deliberately
logs the full OIDC requests and responses, including tokens and client secrets.
Treat that output as a secret and do not leave `-v` on a scheduled run. The JSON files
this tool writes are owner-only (`0600`) and written atomically. A diagnostic
screenshot of an unconfirmed approval goes to the tool's data folder
(`%LOCALAPPDATA%\kirov-session-manager\renew_approve_debug.png`), not the current
directory.

The full list of variables, flags, and defaults is in
[ARCHITECTURE.md](ARCHITECTURE.md#51-configuration-env-vars--cli-overrides).

## Migrating from the monorepo version

The executable is now `kirov-session-manager` and the Python package is
`kirov_session_manager`. The standalone tool stores its Chrome profile and refresh
sidecar under `%LOCALAPPDATA%\kirov-session-manager\`; an existing profile under the
old tool directory is not picked up automatically. Point `KIRO_REFRESH_PROFILE` and
`KIRO_STATE` at the old locations, or run `setup` once to create a new profile.

The Kiro CLI auth database path and schema are unchanged.

## Development

The project ships with its quality gates configured. Run them via uv:

```powershell
uv run ruff format .   # format
uv run ruff check .    # lint
uv run mypy            # strict type-check (src + tests)
uv run pytest          # tests + coverage (fails under 80%)
```

Spell-checking uses cspell via Node (no install needed beyond Node/npx):

```powershell
npx -y cspell --no-progress .
```

## License

No license is included yet. Add an organization-approved open-source license before
publishing; without one, the repository is source-available but not open source.

## More

[ARCHITECTURE.md](ARCHITECTURE.md) documents the full design: the two auth flows, the
auth-store data model, the Q Developer profile handling, the configuration matrix, and
the exception / exit-code taxonomy.
