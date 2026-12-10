# KiroV Session Manager

Keep a **Kiro** IAM Identity Center (SSO-OIDC) session alive by minting a fresh
refresh token hands-off, approving the browser consent through a dedicated Chrome
profile. Works for the **Kiro CLI** and the **Kiro IDE** — and, on Windows, for the
**Kiro CLI inside a running WSL distro** — by default it renews whichever of them is
installed; exclude any with `--no-cli` / `--no-ide` / `--no-wsl-cli` (see
[Targets](#targets)).

Kiro's refresh token does **not** rotate, so a running session dies once that token
hits the org's IdC session ceiling. This tool performs a fresh authorization
(unattended, in a dedicated Chrome profile that keeps its own SSO login) and writes
the new token straight into Kiro's auth store, so the session keeps going. See
[ARCHITECTURE.md](ARCHITECTURE.md) for the full design.

## Targets

The tool renews one or more **auth stores**. By default it acts on **all** known
stores and simply skips whichever tool is not installed (logging one line per tool).
Narrow it with the global `--no-<store>` flags (any combination, as long as one store
is left):

| Store (`key`) | What it renews | Where it reads/writes |
| -- | -- | -- |
| `cli` | the **Kiro CLI** session | `%LOCALAPPDATA%\Kiro-Cli\data.sqlite3` (Windows) / `~/.local/share/kiro-cli/data.sqlite3` (Linux) — SQLite `auth_kv` / `state` |
| `ide` | the **Kiro IDE** session | `~/.aws/sso/cache/kiro-auth-token.json` (+ its `<clientIdHash>.json` registration) and the kiroAgent `profile.json` |
| `wsl-cli` | the **Kiro CLI inside WSL** (Windows only) | `~/.local/share/kiro-cli/data.sqlite3` inside the distro (`--wsl-distro` / `KIRO_WSL_DISTRO`, default: your default distro) — written from inside the distro, via `wsl.exe` |

"Installed" is detected from each tool's user directory (the CLI store's dir; the IDE's
userData dir, `%APPDATA%\Kiro` / `~/.config/Kiro`; for `wsl-cli`, the CLI's data dir
inside the distro). A `renew` or `status` without `--no-*` flags reports every tool and
acts only on the ones present:

```powershell
uv run ksm renew                         # renew every installed store
uv run ksm --no-ide --no-wsl-cli renew   # Windows CLI only
uv run ksm --no-cli renew                # everything but the Windows CLI
uv run ksm --wsl-distro Debian status    # the WSL store of another distro
```

The `ide` store renews an existing IDE login and can also establish one from scratch:
given a start URL (`KIRO_START_URL` / `--start-url`) it registers a client the IDE's
own way and writes the token, registration, and connection descriptor the IDE reads.
Run renewals with the relevant Kiro app idle so it is not mid-refresh; it picks up the
fresh token on its next access-token refresh (verified against a live IDE).

> **Kiro IDE: a "Reconnect?" popup can be closed.** When `ksm` refreshes the IDE's
> token in the background, the IDE may still show a **"Reconnect?"** popup for the
> session it considered lapsed. Once `ksm` has written the fresh token, simply close the
> popup — there is no need to reconnect or sign in again; the IDE continues with the
> renewed session.

All stores share one IdC SSO session: they federate to the same Identity Center
instance, so the single login held in the dedicated Chrome profile serves them all —
each just performs its own OIDC client authorization on top of it (no second browser
login). Each keeps its **own** refresh token (different clients, and different
scopes — the IDE registers a wider set), tracked independently. Multi-store runs are
sequential, so the stores never contend for the browser.

### The `wsl-cli` store (Windows only)

A Kiro CLI installed **inside WSL** is a separate login with its own store in the
distro. On Windows, `ksm` renews it too — with the same dedicated Chrome profile — so a
WSL distro needs neither its own browser nor its own SSO setup (which is what makes a
renewal *inside* WSL hard, see [SSO on Linux / WSL](#sso-on-linux--wsl)).

- **ksm never starts WSL.** The store is only acted on while its distro is already
  running (checked with `wsl.exe -l --running -q`, which only lists); a stopped distro
  is skipped with a log line. So a scheduled `renew` never boots the WSL VM behind your
  back — it renews the WSL CLI whenever you are using WSL anyway.
- **It needs `python3` in the distro** (any 3.8+, standard in Ubuntu images): the store
  is read and written by a small helper `ksm` runs there (`wsl.exe --exec python3`),
  so SQLite's own locking applies. Tokens pass over the helper's stdin/stdout only —
  never on a command line, never through the `\\wsl.localhost` share.
- **Its own client and refresh token**, like the `ide` store: it renews independently
  of the Windows CLI (which may be excluded, logged out or not installed at all). The
  one cost is one more headless consent per renewal of its refresh token.
- The store exists only on Windows: inside WSL, `ksm` reaches the same CLI store as
  `cli`, so `--no-wsl-cli` / `--wsl-distro` are not offered there.
- Verified against a live distro: detection, skipping a stopped distro without starting
  it, `status` through the bridge, and a renewal through it, after which `kiro-cli
  whoami` in the distro reports the renewed session. The tests also cover a renewal end
  to end (the real helper, with a stand-in for `wsl.exe`).

## Requirements

- **Windows** (the only tested platform) — or Linux/WSL, with caveats. Store locations
  are resolved per-OS (Kiro CLI under `%LOCALAPPDATA%\Kiro-Cli\` / `~/.local/share/kiro-cli/`,
  Kiro IDE SSO token cache under `~/.aws/sso/cache/` on both), and the code runs on
  Linux, but a live renewal there is **untested and expected to fail** — see
  [SSO on Linux / WSL](#sso-on-linux--wsl).
- **Python 3.12 or newer** (installed below).
- **[uv](https://docs.astral.sh/uv/)** — the Python/dependency manager this project
  uses. It can also install Python.
- **A supported browser** — the consent is driven through an installed browser via
  Playwright (`--browser` / `KIRO_BROWSER`, default `chrome`). No separate browser
  download is needed. On a managed Windows device Chrome carries the device's
  compliance token via the Microsoft SSO extension; on Linux that role falls to
  **Microsoft Edge** (`--browser msedge`) — see [SSO on Linux / WSL](#sso-on-linux--wsl).
  If the chosen browser is not installed the tool says so and names the remedy.
- **Kiro CLI** and/or **Kiro IDE** — the app whose session is being kept alive. For the
  `wsl-cli` store, the Kiro CLI and `python3` inside the WSL distro.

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

Verify the install (`ksm` is a short alias for `kirov-session-manager`; either works):

```powershell
uv run ksm --help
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
uv run ksm --region eu-central-1 `
  --start-url https://your-alias.awsapps.com/start/ renew
```

## First-time setup — usually none

On a managed, Entra-joined machine there is usually **nothing to do**: the tool logs
its dedicated Chrome profile in by itself. The Microsoft SSO extension hands Chrome
the device's Primary Refresh Token, and Identity Center completes the sign-in from
that alone — no credentials typed, no MFA prompt, no window to close.

So the first command to run is just the real one:

```powershell
uv run ksm renew
```

`renew` establishes the session itself when it needs to (it probes the profile first,
and logs in silently if the session is gone), and it says so plainly if a human is
genuinely required. **`setup` is the fallback for that case, not a prerequisite** —
you do not need to run it first, and on this machine you may never need it at all.

When you do run it:

```powershell
uv run ksm setup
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

Run these with the relevant Kiro app **idle** (and, for the CLI, **closed** so it does
not hold a lock on the SQLite auth store). `ksm` is a short alias for
`kirov-session-manager`.

```powershell
uv run ksm renew                           # hands-off refresh of every installed store (headless)
uv run ksm --no-ide --no-wsl-cli renew     # the Kiro CLI only
uv run ksm --no-cli --no-wsl-cli renew     # the Kiro IDE only
uv run ksm renew --headed                  # same, but show the browser
uv run ksm renew --check-expiry 30         # browser renewal only if <30 min refresh-token life remains
uv run ksm renew --schedule 15 --check-expiry 60  # daemon: poll every 15 min, renew when <60 min TTL
uv run ksm status                          # per-store session/token status + profile SSO liveness
uv run ksm status --no-probe               # same, but skip the (few-second) browser liveness check
uv run ksm -v renew                        # DEBUG logging for auth debugging -- the output contains secrets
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
is refreshed directly with the refresh-token grant. If that grant does not extend the
access token past the next cycle, the same cycle falls back to a full authorization.
If Kiro removed its token row, the next cycle performs a full recovery.

Before it announces its loop, the scheduler checks the dedicated profile once — and logs
it in if its session has lapsed, so a daemon that used to be dead on arrival now starts
working. It only reports a problem when the device cannot vouch for itself, and then
starts anyway and **keeps polling**: run `uv run ksm setup` in another terminal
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
uv run ksm --cli-db D:\alt\data.sqlite3 --region eu-central-1 status
uv run ksm renew --profile-arn arn:aws:codewhisperer:eu-central-1:123:profile/ABC
```

Which stores to act on is chosen with the global `--no-cli` / `--no-ide` /
`--no-wsl-cli` flags (default: all installed stores). The CLI store is one file, `--cli-db` /
`KIRO_CLI_DB` (`data.sqlite3`). Its IDE counterpart is `--ide-token-file` /
`KIRO_IDE_TOKEN_FILE` (`kiro-auth-token.json`). The IDE's client registration
(`<clientIdHash>.json`) and `kiro-connection.json` are read and written next to that file
and need no setting of their own. The IDE keeps its profile elsewhere
(`--ide-profile-file` / `KIRO_IDE_PROFILE_FILE`, the kiroAgent `profile.json`), and its
userData dir is only used to detect that it is installed (`--ide-app-dir` /
`KIRO_IDE_APP_DIR`). On Windows, the `wsl-cli` store's distro is `--wsl-distro` /
`KIRO_WSL_DISTRO` (default: your default WSL distro). OAuth scopes are not configurable: each Kiro app registers a fixed
set (the IDE's is wider), and the tool uses that app's set whenever it has to register
a client itself. The browser used for consent is set with `--browser` / `KIRO_BROWSER`
(default `chrome`; `msedge` for Entra Conditional Access on Linux). Both accept the same
channel list. Malformed values are rejected up front rather than failing mid-run: a bad
flag (a non-positive `--schedule` or TTL, an unknown channel) exits `2` with a usage
error, and a bad `KIRO_*` value exits `15`. An existing IDE login needs no
`--start-url`: the start URL is read from the IDE's `kiro-connection.json`.

**Logging and secrets.** At the default level no secret is ever logged, only
fingerprints. `-v` is meant for debugging authentication problems and deliberately
logs the full OIDC requests and responses, including tokens and client secrets.
Treat that output as a secret and do not leave `-v` on a scheduled run. The JSON files
this tool writes are owner-only (`0600`) and written atomically. A diagnostic
screenshot of an unconfirmed approval goes to the tool's data folder
(`%LOCALAPPDATA%\kirov-session-manager\renew_approve_debug.png`), not the current
directory.

**Reading the log.** Every line carries a scope tag right after the level, so it is
obvious which path produced it:

```text
2026-12-03T22:10:01+0100 INFO    [ksm] scheduler started: renewing every 15 min
2026-12-03T22:10:01+0100 INFO    [cli] Kiro CLI: installed; store at ...\Kiro-Cli\data.sqlite3
2026-12-03T22:10:02+0100 INFO    [cli] [1/3] starting device authorization (reusing existing client)...
2026-12-03T22:10:09+0100 INFO    [ide] Kiro IDE: installed; store at ...\.aws\sso\cache\kiro-auth-token.json
2026-12-03T22:10:12+0100 DEBUG   [botocore] Making request for OperationModel(name=CreateToken) ...
```

`[cli]` / `[ide]` / `[wsl-cli]` mark everything done for that store — including the shared device,
PKCE and browser flows it runs — `[ksm]` marks the shared engine (scheduler, `setup`,
the dedicated profile's preflight), and a library name such as `[botocore]` marks
third-party output (only seen with `-v`).

On an interactive terminal the level and the tag are colored, using only bright
colors that stay readable on the black background of the default Windows consoles:
`[cli]` bright cyan, `[ide]` bright magenta, `[wsl-cli]` bright blue, `[ksm]` bright green, warnings yellow,
errors red; library tags and DEBUG lines keep the terminal's default color. Pipes,
files and log collectors get plain text. `--color=auto|always|never` controls it
(default `auto`); `always` forces color, e.g. for `ksm renew --color=always | less -R`.
The standard [`NO_COLOR`](https://no-color.org) environment variable turns `auto` off.

For log shippers or `jq`, `--log-json` writes one JSON object per line instead — the
same information, machine-readable, and never colored:

```json
{"ts": "2026-12-03T22:10:02.114+01:00", "level": "INFO", "scope": "cli", "logger": "kirov_session_manager.session", "msg": "[1/3] starting device authorization (reusing existing client)..."}
```

An `exc` key carries the traceback when a record has one. JSON is never colored,
whatever `--color` says. Like `-v`, both `--color` and `--log-json` work before or
after the subcommand.

The full list of variables, flags, and defaults is in
[ARCHITECTURE.md](ARCHITECTURE.md#51-configuration-env-vars--cli-overrides).

## Migrating from the monorepo version

The executable is now `kirov-session-manager` and the Python package is
`kirov_session_manager`. The standalone tool stores its Chrome profile and refresh
sidecar under `%LOCALAPPDATA%\kirov-session-manager\`; an existing profile under the
old tool directory is not picked up automatically. Point `KIRO_REFRESH_PROFILE` and
`KIRO_STATE` at the old locations, or run `setup` once to create a new profile.

The Kiro CLI auth database path and schema are unchanged.

## SSO on Linux / WSL

> **⚠️ Not tested — expected to fail.** Only **Windows** is verified end to end. The
> tool is cross-platform *in code* (the test suite passes under WSL), but a real
> renewal on Linux or WSL has **not** been tested and will most likely fail for the
> reasons below. Treat Linux/WSL support as best-effort and unproven.

The tool itself is cross-platform: it resolves the per-OS store locations, reads and
writes them, and makes the SSO-OIDC calls the same way on Linux as on Windows (the
full test suite passes under WSL). What is **not** portable is the hands-off browser
consent:

- The dedicated profile needs a real browser in that environment (`--browser`, default
  `chrome`). A stock WSL distro has none, so a renewal there stops with `the selected
  browser 'chrome' is not installed` (exit `16`).
- More fundamentally, the silent login relies on the device presenting its **Primary
  Refresh Token** to Entra, which on Windows comes from the Microsoft SSO browser
  extension on the *managed Windows device*. A browser running **inside WSL** is a
  separate Linux environment that cannot present the Windows host's PRT, so an
  interactive attempt there typically ends on the Conditional Access "compliant
  device" block page (AADSTS 53000 / 53001), which the tool reports as `BLOCKED`.

So renewals that need a fresh browser authorization belong on the managed **Windows**
host (or a Linux box that is itself Entra-joined and compliant). On such a Linux
device the PRT is held by the **Microsoft Identity Broker** (a D-Bus service installed
with Intune/Edge enrollment), and the browser that presents it is **Microsoft Edge** —
so point the tool at it with `--browser msedge` (Chrome on Linux has no broker
integration out of the box). From WSL, only the no-browser refresh-token grant can
work, and only when a valid refresh token already exists in that store. Note that the
WSL and Windows CLI stores are **separate** (`~/.local/share/kiro-cli` vs
`%LOCALAPPDATA%\Kiro-Cli`), so a renewal on one does not refresh the other.

**The way to keep a WSL Kiro CLI alive is therefore from Windows:** run `ksm` on the
Windows host and its [`wsl-cli` store](#the-wsl-cli-store-windows-only) renews the CLI
inside the distro with the Windows browser and PRT — whenever that distro is running
(ksm never starts it).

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

Released under the [MIT License](LICENSE) — © 2026 mfrnd.

## More

[ARCHITECTURE.md](ARCHITECTURE.md) documents the full design: the two auth flows, the
auth-store data model, the Q Developer profile handling, the configuration matrix, and
the exception / exit-code taxonomy.
