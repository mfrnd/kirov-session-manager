# KiroV Session Manager — Architecture

A small tool that keeps a **Kiro** IAM Identity Center (SSO‑OIDC) session alive by
minting a **fresh refresh token** and writing it into Kiro's local auth store,
approving the required browser consent **hands‑off** through a dedicated Chrome
profile.

It renews one or more **auth stores** (default: every installed store; each
`--no-<store>` flag drops one): the **Kiro CLI** store (`cli`) and
the **Kiro IDE** store (`ide`). Both hold the same kind of IAM Identity Center session
against the same IdP; only the on‑disk layout differs, so a single renewal engine
drives them through an `AuthStore` abstraction (see §4.2). The renewal flows, the
dedicated Chrome profile and the consent automation are identical for every store.

Store locations are resolved **per‑OS** (Windows and Linux/WSL); see §2 and §4.2.

The code is split across `src/kirov_session_manager/`: `session.py` (the renewal
engine, flows, CLI), `stores.py` (the `AuthStore` backends), `config.py`, `misc.py`
and `exceptions.py`.

### Architecture at a glance

High level: one renewal engine drives the shared browser/OIDC machinery and writes
through an `AuthStore`, of which there are three backends (details in §4.2).

```mermaid
flowchart TD
    cli["CLI — main / parse_args<br/>(--no-cli / --no-ide / --no-wsl-cli)"] --> engine["renewal engine<br/>run_once → _renew_cycle (session.py)"]
    engine --> browser["dedicated Chrome profile<br/>+ consent automation (Playwright)"]
    engine --> oidc["SSO‑OIDC bootstrap calls<br/>(boto3, unsigned)"]
    engine --> store["AuthStore / StoreSession<br/>(stores.py)"]
    store --> cliStore["KiroCliStore"]
    store --> ideStore["KiroIdeStore"]
    store --> wslStore["KiroWslCliStore<br/>(Windows only)"]
    cliStore --> cliDisk[("Kiro CLI<br/>SQLite auth_kv / state")]
    ideStore --> ideDisk[("Kiro IDE<br/>AWS SSO token cache JSON")]
    wslStore -->|"wsl.exe --exec python3<br/>(wsl.py → wsl_helper.py)"| wslDisk[("Kiro CLI in a running WSL distro<br/>SQLite auth_kv / state")]
    browser --> idp["IAM Identity Center → Entra IdP"]
    oidc --> idp
```

The dedicated Chrome profile and its SSO login are **shared** across stores, so only
the storage layer differs between them.

---

## 1. Problem & motivation

Kiro CLI authenticates via **AWS IAM Identity Center OIDC**. It holds two secrets:

| Token | Lifetime | Who refreshes it |
| -- | -- | -- |
| **access token** | ~1 hour | Kiro auto‑refreshes it using the refresh token |
| **refresh token** | fixed max (the IdC "maximum session duration") | nobody — it does **not** rotate |

The critical finding that motivates this tool:

> **The `refresh_token` grant does NOT rotate the refresh token.** Calling
> `sso-oidc create-token --grant-type refresh_token` returns a new access token but
> the **same** refresh token (verified: identical SHA‑256). So a refresh can only
> keep the access token alive *within* the refresh token's fixed window. Once the
> refresh token hits its ceiling, the session dies and re‑authentication is required.

Extending a session **beyond** that ceiling requires a **fresh
authorization** (device or authorization‑code flow), which mints a brand‑new refresh
token. This tool automates that fresh authorization so it can run unattended.

### 1.1 Token process flow

Each renewal cycle makes one decision from the two token clocks. The cheap paths avoid
the browser entirely; only an exhausted (or untracked) refresh token triggers a fresh
authorization, which is the only thing that mints a **new** refresh token:

```mermaid
flowchart TD
    start(["renew cycle (per selected store)"]) --> gate{"--check-expiry set and<br/>refresh token still outside the window?"}
    gate -->|"no gate / refresh token near its ceiling / untracked / logged out"| browser
    gate -->|"yes, refresh token healthy"| acc{"access token survives<br/>to the next cycle?"}
    acc -->|yes| skip(["skip — nothing minted"])
    acc -->|no| grant["refresh_token grant (no browser)"]
    grant --> same["new access token,<br/>SAME refresh token (does not rotate)"]
    same --> extended{"new access token survives<br/>to the next cycle?"}
    extended -->|"no (the still-valid token came back)"| browser
    extended -->|yes| writeA["write token + verify"] --> ensureA["ensure Q Developer profile"] --> doneA(["done"])

    browser["fresh browser authorization in the dedicated Chrome profile"] --> which{"usable client registration?"}
    which -->|yes| dev["device‑authorization flow<br/>(reuse the existing client)"]
    which -->|"no (logged out / fresh / expired / rejected)"| pkce["PKCE authorization‑code flow<br/>(register a new client the store's way)"]
    dev --> mint["mint a BRAND‑NEW refresh + access token"]
    pkce --> mint
    mint --> writeB["write token (+ registration) + verify"] --> track["track this token's refresh expiry (sidecar, keyed by fingerprint)"] --> ensureB["ensure Q Developer profile"] --> doneB(["done"])
```

The two write paths are identical across stores: the engine writes through the
store's `StoreSession` and re‑reads to verify (§4.2).

### 1.2 Renewal sequence (message sequence chart)

The same renewal, as the messages exchanged between the actors and the tokens that
move. The **Kiro store** lane is deliberately one abstract participant standing in for
*either* the CLI or the IDE store — the sequence is identical for both; only the
on‑disk shape behind that lane differs (§2, §4.2):

```mermaid
sequenceDiagram
    autonumber
    participant S as ksm engine
    participant K as Kiro store (CLI or IDE)
    participant B as Dedicated Chrome profile (shared SSO session)
    participant O as AWS SSO-OIDC / Entra IdP

    Note over S,K: for each selected store, only if that app is installed
    S->>K: read token + registration + profile
    K-->>S: refresh token, access token, client_id/secret (or none)

    alt refresh token healthy and access token outlives the window
        S-->>S: skip — nothing minted
    else only the access token is near expiry
        S->>O: create-token (refresh_token grant: client + refresh token)
        O-->>S: new access token (SAME refresh token — it never rotates)
        S->>K: write token, then re-read to verify
    else refresh token exhausted / untracked / logged out
        Note over S,B: ensure the shared SSO session (silent, device PRT) once
        alt usable client registration
            S->>O: start device authorization
            O-->>S: device code + verification URL
            S->>B: open URL, click consent
            B->>O: SSO cookies authorize the device
            S->>O: poll create-token (device_code grant)
        else no registration (fresh login)
            S->>O: register public PKCE client
            O-->>S: client_id + client_secret
            S->>B: open /authorize, click consent
            B-->>S: authorization code (loopback)
            S->>O: create-token (authorization_code grant)
        end
        O-->>S: BRAND-NEW refresh token + access token
        S->>K: write registration + token, then re-read to verify
        S->>S: track this token's refresh expiry (sidecar, keyed by fingerprint)
    end

    S->>O: ListAvailableProfiles (bearer)
    O-->>S: entitled Q Developer profiles
    S->>K: ensure profileArn is stored (so chat works)
```

---

## 2. Where Kiro stores auth (data model)

Kiro keeps auth in a SQLite DB (verified as the real source of truth — corrupting it
logs Kiro out):

```text
# Windows:  %LOCALAPPDATA%\Kiro-Cli\data.sqlite3
# Linux:    ~/.local/share/kiro-cli/data.sqlite3   (XDG data home; note the casing)
#   →  table  auth_kv(key TEXT PRIMARY KEY, value TEXT)
#   →  table  state(key TEXT PRIMARY KEY, value)
```

Two `auth_kv` rows matter (note the upstream `odic` typo):

- `kirocli:odic:device-registration` — the OIDC **client**:

  ```json
  { "client_id": "...", "client_secret": "...", "client_secret_expires_at": "ISO8601Z",
    "oauth_flow": "Pkce", "region": "eu-central-1", "scopes": ["codewhisperer:completions", ...] }
  ```

- `kirocli:odic:token` — the **session tokens**:

  ```json
  { "access_token": "...", "refresh_token": "...", "expires_at": "ISO8601 Z",
    "oauth_flow": "Pkce", "region": "...", "scopes": [...], "start_url": "https://<org>.awsapps.com/start/" }
  ```

  On `expires_at`, kiro-cli's own writer uses 7‑digit‑fraction `...Z`, but its
  **parser is RFC3339‑tolerant** (verified twice: past values in both the
  fraction‑less `...Z` and the `+00:00` offset forms were parsed, triggered a
  refresh, and were rewritten normally — the registration row's date parses the
  same way). So this tool uses the **stdlib with no custom format strings at all**:
  writes via `datetime.isoformat(timespec='seconds')`, reads via
  `datetime.fromisoformat` (which also truncates kiro's 7th fraction digit).

One `state` row matters — the selected **Q Developer profile**, which kiro-cli
attaches as `profileArn` to every chat request:

- `api.codewhisperer.profile` (JSON, snake_case per kiro-cli's `AuthProfile` struct):

  ```json
  { "arn": "arn:aws:codewhisperer:<region>:<account>:profile/<id>", "profile_name": "..." }
  ```

  kiro-cli establishes this at `login` by calling
  `AmazonCodeWhispererService.ListAvailableProfiles`; without it a chat request is
  rejected with `ValidationException: profileArn is required for this request`. A
  PKCE renewal mints a working token but leaves this row missing after a prior
  `logout`, so `_ensure_profile` restores it (see §4) — otherwise chat stays broken
  even though `status` shows a valid session.

`kiro-cli logout` **deletes both `auth_kv` rows and the profile `state` row** (the
tables/DB remain).

**Verified runtime behavior:** a **running** Kiro process re‑reads the token row from
`data.sqlite3` when it refreshes the access token. If a fresh refresh token is written
to disk, the live session picks it up on its next refresh — no restart needed. (Proven
by forcing an in‑session refresh while the process's in‑memory refresh token was
garbage; the refresh still succeeded and Kiro wrote a refreshed token back to disk.)

### 2.1 Where the Kiro IDE stores auth (`--no-cli`)

The Kiro IDE (a VS Code / Electron fork) does **not** use the CLI's SQLite store. It
keeps the same kind of IdC session in the **standard AWS SSO token cache** — plaintext
JSON, *not* Electron `safeStorage` — laid out exactly as the AWS SDK/CLI do:

```text
%USERPROFILE%\.aws\sso\cache\kiro-auth-token.json      →  the session token
%USERPROFILE%\.aws\sso\cache\<clientIdHash>.json       →  the client registration
%APPDATA%\Kiro\User\globalStorage\kiro.kiroagent\profile.json  →  the Q Developer profile
```

The token file uses camelCase and names its registration by hash:

```json
{ "accessToken": "...", "refreshToken": "...", "expiresAt": "2026-12-03T17:43:52.725Z",
  "clientIdHash": "869acc41…", "authMethod": "IdC", "provider": "Enterprise", "region": "eu-central-1" }
```

and `<clientIdHash>.json` holds `clientId` / `clientSecret` / `expiresAt`. Unlike the
CLI token it carries **no `startUrl` and no `scopes`** — the device‑flow renewal does
not need them (it reuses the existing client), and a from‑scratch login takes the start
URL from `kiro-connection.json` or `KIRO_START_URL` / `--start-url`, and registers the
IDE's fixed scope set `IDE_SCOPES` (wider than the CLI's — see §4.2). The profile is
stored as `{arn, name}` rather than the CLI's `{arn, profile_name}`.

**Verified runtime behavior (live IDE):** the IDE reads this cache and rewrites
`kiro-auth-token.json` on every access‑token refresh (the new `accessToken` is written
with `expiresAt` set to the write moment), and its **refresh token does not rotate** —
identical to the CLI. So a freshly minted token written while the IDE is idle is picked
up on its next refresh; renew with the IDE not mid‑refresh. When the token is
refreshed in the background this way, the IDE can still show a **"Reconnect?"** popup for
the session it considered lapsed; it can simply be closed — no reconnect or sign‑in is
needed, because the fresh token is already in place. A from‑scratch login is
reproducible too: the registration filename is a deterministic
`sha1(JSON.stringify({startUrl}))` (verified against the live file), so the tool writes
the registration, token, and `kiro-connection.json` descriptor the IDE expects.

### 2.2 The Kiro CLI inside WSL (`wsl-cli`, Windows only)

A Kiro CLI installed in a WSL distro is the same app with the same SQLite layout (§2),
under the distro's `~/.local/share/kiro-cli/data.sqlite3` (`$XDG_DATA_HOME` aware). It
is a **separate login**: its own client registration, its own refresh token. Renewing it
*inside* WSL fails at the browser consent (no managed‑device PRT there; see the README's
"SSO on Linux / WSL"), so the Windows host renews it through the `wsl-cli` store, with
the Windows browser and PRT. The store only exists on Windows; inside WSL the same file
is simply the `cli` store.

Reading and writing that file from Windows over `\\wsl.localhost\<distro>\…` was
rejected: that share is a 9P network file system on which SQLite's locking is not
reliable (a concurrent Kiro CLI in the distro could corrupt the store), and touching it
boots a stopped WSL VM. Instead the SQLite work happens **inside** the distro (§4.2).

---

## 3. High‑level design

```mermaid
flowchart TD
    entry["kirov-session-manager (kirov_session_manager/session.py)"]
    entry -->|"read region / start_url / scopes<br/>(from the store, else flag/env;<br/>scopes else the app's fixed set)"| branch{usable registration?}

    branch -->|yes| dev["DEVICE AUTHORIZATION FLOW<br/>(reuse Kiro's existing client)"]
    branch -->|"no (post-logout / expired / rejected)"| pkce["PKCE AUTHORIZATION-CODE FLOW<br/>(self-register like kiro-cli)"]

    dev --> sda["start-device-authorization<br/>→ verificationUriComplete"]
    sda --> approve["approve in DEDICATED Chrome profile<br/>(click consent buttons)"]
    approve --> poll["poll create-token<br/>(device_code grant)"]

    pkce --> reg["register-client (public,<br/>authorization_code + refresh_token,<br/>redirect_uris, issuer_url, scopes)"]
    reg --> authz["open /authorize in DEDICATED profile,<br/>capture ?code= on localhost server"]
    authz --> ct["create-token<br/>(authorization_code grant)"]

    approve <-. shared dedicated profile .-> authz

    poll --> write["write fresh token row (INSERT OR REPLACE)<br/>[+ registration row for PKCE]"]
    ct --> write
    write --> verify["verify: refresh rotated &<br/>access expiry in the future"]
```

### 3.1 Two flows, one goal

- **Device Authorization flow** (a usable registration — the normal case). The device
  flow needs no redirect URI, so Kiro's **already‑registered client is reused as‑is**;
  only the **token row** is rewritten. Least disruptive.
- **PKCE authorization‑code flow** (no usable registration — after `kiro-cli logout`,
  on a first login, or when the client has expired or Identity Center rejects it).
  A client registration expires too (`client_secret_expires_at`, months after it was
  made), and an expired one cannot be renewed in place, only replaced. So
  `_client_unusable` does not even try a client that expires before a device code
  minted now would (the device-code lifetime, 10 min), and an `InvalidClientException`
  from start-device-authorization (`_is_invalid_client`) leads here as well.
  The tool **re‑registers a public client the same way kiro-cli does**
  (`authorization_code` + `refresh_token` grants, a loopback `redirect_uri`, the
  `issuer_url`, and the same scopes), drives the `/authorize` consent, and captures
  the code on a localhost callback. Both the **registration row and token row** are
  written.

> **Verified:** a self‑registered public client with the codewhisperer scopes and **no
> `entitledApplicationArn`** mints tokens the Kiro backend accepts (tested end‑to‑end
> against `kiro-cli profile`). An earlier attempt that registered a *device‑code* client
> did **not** work; replicating kiro-cli's **PKCE** registration is what matters.

### 3.2 The dedicated Chrome profile — why

Approval happens in a **dedicated Chrome profile** (`%LOCALAPPDATA%\kirov-session-manager\chrome-profile`,
its own `--user-data-dir`, driven via Playwright with `channel="chrome"`). This was
chosen after ruling out the alternatives on modern Windows/Chrome:

| Approach | Why it was rejected |
| -- | -- |
| Extract cookies from the main Chrome profile | Chrome holds an exclusive lock while running; **App‑Bound Encryption** (v20 cookies) makes them undecryptable outside Chrome. |
| Attach to the running Chrome via CDP | Chrome ≥136 **ignores `--remote-debugging-port` on the Default profile**. |
| Bind Playwright to the **Default** profile | Profile lock — can't run while the user's Chrome is open. |
| **Dedicated profile (chosen)** | Separate `--user-data-dir` → no lock conflict; Chrome decrypts its own cookies; headless‑capable; SSO session persists between runs. |

The profile's *persisted* session is an optimization, not a precondition. On an
Entra‑joined machine the tool logs the profile in on demand — silently, from the
device's Primary Refresh Token (§3.3) — so a fresh or lapsed profile is a valid
starting point for every flow rather than an error. Measured against the real org: a
brand‑new profile reaches the portal in ~11–13 s (headless and headed), and a full
PKCE authorization including the consent click takes ~15–17 s.

That removes the one failure mode no renewal could survive. `setup` is now a
formality that normally asks nobody anything, and `renew` heals a lapsed session
itself instead of stopping until a human runs `setup`.

### 3.3 Enterprise SSO: why Playwright's default switches must be withheld

The IdC start URL federates to the corporate IdP (Entra ID), whose **Conditional
Access** policy requires a *compliant device*. On Windows, Chrome proves that by
presenting the device's **Primary Refresh Token**, which it obtains through the
policy‑force‑installed **Microsoft "Single Sign On" extension**
(`ppnbnpeolgkicgegkbkbjmhlideopiji`, see `ExtensionInstallForcelist`).

Playwright's default switch list is tuned for hermetic test browsers and disables
exactly that machinery, so an otherwise‑correct login dead‑ends on the Conditional
<!-- cspell:disable -->
Access block page — *"You can't get there from here"* / *"Der Wechsel von hier nach
dort ist nicht möglich"*
<!-- cspell:enable -->
(AADSTS `53000` / `53001`: sign‑in succeeds, then access is refused). The same login
works in `kiro-cli login` only because that uses the **normal** Chrome profile, where the
extension is live.

`_launch` therefore passes these to `ignore_default_args` (`SSO_BLOCKING_DEFAULT_ARGS`):

| Withheld switch | What it would break |
| -- | -- |
| `--disable-extensions` | Disables **all** extensions, force‑installed ones included → no PRT. |
| `--disable-component-extensions-with-background-pages` | Same, for Chrome's bundled identity/signin component extensions. |
| `--disable-background-networking` | Stops Chrome's extension **updater**, so on a *fresh* profile the extension is never downloaded in the first place. |
| `--disable-component-update` | Blocks the component updater the extension install path leans on. |

Because Chrome force‑installs asynchronously (moments *after* the browser is
usable), navigating straight to the start URL on a fresh profile is a race against
the install. `_await_sso_extension` closes it, bounded by
`Config.sso_extension_timeout_seconds`, and it is never fatal — a missing extension
only downgrades to a warning that names this exact failure mode.

**Readiness is Chrome's `ENABLED` verdict, not the presence of a directory.** This
distinction is the difference between a silent login and a manual one:

- `Extensions/<id>/` appears several seconds *before* the extension is usable, so a
  directory check returns "ready" while the extension cannot yet carry the PRT. The
  IdP then falls back to its own sign‑in form — a login that looks like an expired
  session and sends the human to `setup` for no reason.
- Chrome can flag the extension `DISABLE_CORRUPTED` (content verification). The
  directory then exists **forever** while the extension never loads: Chrome
  re‑downloads it on every launch and re‑flags it, piling up copies (`1.0.11_0` …
  `1.0.11_14` were observed in one profile). Nothing recovers this in place.

`_sso_extension_state` therefore reads `chrome://extensions-internals/`, which
renders Chrome's extension registry as JSON — `registry_status` plus the
`disable_reasons`, i.e. the authoritative answer. `attempt_silent_login` handles the
corrupted case the only way that works: wipe the profile and retry once.

### 3.4 Why `setup` used to hang after the window was closed

VS Code's **JavaScript "auto attach"** exports `NODE_OPTIONS=--require …/ms-vscode.js-debug/bootloader.js`
and `VSCODE_INSPECTOR_OPTIONS` into every integrated‑terminal process. Playwright's
driver *is* a Node process, so it inherited them and started with a debugger attached —
and a debugged Node process does not exit when its work is done: it prints
`Waiting for the debugger to disconnect...` and blocks.

The stall landed exactly where the user had just been told the command was finished
("close the browser window"), so it read as a hang in this tool. `_detach_node_debugger`
(called once from `main`) drops those variables before anything spawns Playwright,
stripping only the js‑debug `--require` from `NODE_OPTIONS` so unrelated flags survive.
Nothing here is ever debugged from the JavaScript side.

Two supporting changes make the remaining (genuine, sub‑second) teardown legible:
`do_setup` now logs **"Browser closed — saving the session…"** the instant the close is
detected and closes the context explicitly, so Chrome's profile flush happens between
two log lines instead of in silence; and the login prompt states that closing the window
is the finish signal and that the command exits a moment later.

---

## 4. Component map (functions)

The package is split into five modules under `kirov_session_manager`:
**`session.py`** (the app: the renewal engine, flows, state tracking, CLI — all boto and
playwright specifics), **`stores.py`** (the `AuthStore` backends, §4.2), **`config.py`** (the `Config` dataclass: every env-backed setting,
defaults → `KIRO_*` env vars via `Config.from_env`, plus the timing settings
(no env mappings as of now); `session.CONFIG` is the
process-wide instance — CLI args have no env counterparts today, and if one ever
does, `main()` sets the field directly), **`misc.py`** (pure-stdlib utilities: `configure_logging`,
`log_scope`, `log_expected_failure`, `sha12`, `parse_expiry`, `free_port`), and
**`exceptions.py`** (the `ApplicationError` hierarchy, §7).

Rather than catalog every function (the docstrings in `session.py` do that), this
groups them by concern and records only the design rationale that isn't obvious from
a signature:

**Auth store & expiry tracking.** The renewal engine reads and writes through a
`StoreSession` obtained from an `AuthStore` (§4.2), so it is backend‑agnostic; the
write is verified by reading it back through the same handle. For the CLI backend,
`open_store()` remains a thin compatibility wrapper that yields the legacy
`(con, rows)` pair (a context manager over `data.sqlite3` that always closes the
connection — hand‑rolled because sqlite3's connection‑as‑CM only commits/rolls back, it
does **not** close — and tolerates missing rows post‑logout); `load_rows()` is its
read‑only snapshot.
`_tracked_refresh_expiry` / `_record_refresh_mint` maintain the sidecar state file
(`KIRO_STATE`): neither the auth store nor the create‑token response reveals when the
**refresh** token expires, so each mint records a fingerprint + derived expiry
(`Config.refresh_ttl_hours`), read back only for a matching fingerprint (a token minted
elsewhere, e.g. `kiro-cli login`, reads as "unknown"). The file is a
`{fingerprint: entry}` map so each selected store's token is tracked independently
(the legacy single‑record shape is migrated on read; expired entries are pruned). The
record write is non‑fatal — a failure just costs one extra mint on the next cold start.

**Browser / consent flow (Playwright).** `attempt_silent_login` is the hands‑off
login: launch the dedicated profile, wait for the SSO extension to be *enabled*
(§3.3), open the start URL, and read a verdict. `_ensure_logged_in` composes it with
the probe — probe first (a live session is the common case and the cheaper question),
and attempt a login only on a genuine `LOGIN_REQUIRED`, since `BLOCKED` would be
refused again and `UNKNOWN` means the real flow should just try. `do_setup` tries it
first and only falls back to the **headed** interactive login (`manual=True` forces
that; `reset=True` wipes the profile first), where it waits for the **window to close**
rather than on `input()`, sidestepping the fragile sync‑Playwright + stdin interaction
on Windows. `_ensure_profile_dir` replaced the old "is the profile established?" guard:
a fresh profile is now valid everywhere, so the directory is simply created.
`_profile_established` survives only to tell the human whether this is a first run.

Every page verdict is a **positive sighting of markup** (`_login_verdict`): the
portal's own test ids → `LIVE`; a **visible** email/password input
(`_sign_in_form_visible`) → `LOGIN_REQUIRED`; Entra's device‑compliance error code on
its refusal page (`_device_compliance_refused`, §4.1) → `BLOCKED`. Sign‑in *URLs* are
deliberately not a signal — SSO re‑auth redirects
transiently through them without ever painting a form, while a genuine logout does
paint one, so the visible input needs no stability timer. `probe_profile_session`
opens the start URL and returns `LIVE` / `LOGIN_REQUIRED` / `BLOCKED` / `UNKNOWN`,
bounded by `Config.session_probe_timeout_seconds`; it spends no device‑authorization
request and approves nothing, so `renew` (via `_preflight_profile`), the scheduler's
`_scheduler_preflight`, and `status` (via `_sso_session_line`) can all ask "would a
renewal work right now?" cheaply. Seeing none of the three is reported as `UNKNOWN`,
never inferred to be `LIVE` — that inference reads an error page, an app landing page
and a blank tab all as success. `status` is the one caller that only probes: it
reports what *is*, and never logs the profile in as a side effect of being asked.

`approve_in_dedicated` walks the device‑flow consent pages (`APPROVED` /
`LOGIN_REQUIRED` / `UNKNOWN`) via `_approve_control` / `_consent_succeeded` (§4.1).
`pkce_login` is the post‑logout recovery (register client + `/authorize` + loopback
capture + `create-token`) and walks its consent page the same way; `_launch` and
`free_port` are its Playwright / callback‑port helpers. `_launch` also withholds the
Playwright default switches that would break enterprise SSO (§3.3), and
`_detach_node_debugger` (from `main`) keeps VS Code's Node auto‑attach from making the
driver block on exit (§3.4). `_dismiss_cookie_banner` runs before **every** consent
click, not once per profile: the AWS banner returns on the next page, on a reload and
in the next launch even though its `awsccc` cookies are already set, and on the portal
landing page its Accept button is not rendered at all — leaving the overlay‑removal
branch as the only one that works there.

Every flow enters through `_launch_profile`, which is the only place that turns a
launch failure into a typed error. That matters because the two failures look alike
and want opposite advice: a profile someone **else** holds (`ChromeLaunchError` —
"close the other browser and retry") versus a window that simply **went away**
(`BrowserClosedError` — "nothing is wrong, re‑run"). Under `--headed` the window is
visible and closing it is a thing people do, so a closed target is an *expected*
outcome, not a bug: `_browser_closed` recognizes it and `approve_in_dedicated`,
`pkce_login` and `do_setup` all report it as such rather than letting a raw
`TargetClosedError` escape as a traceback or, worse, blaming a lock nobody holds.
Playwright exports that class only from a private module, so it is matched by class
**name** (its public, user‑visible surface) with the message as a fallback. The
advisory flows — `probe_profile_session` and `_silent_login_attempt` — keep degrading
to `UNKNOWN` instead: a closed browser must never be the reason a renewal does not
happen.

**OIDC calls (boto3).** `_oidc_client` builds the shared `sso-oidc` client
`UNSIGNED` (bootstrap calls are unauthenticated, so no AWS credentials resolve).
`start_device_auth` and `poll_token` wrap `start-device-authorization` / `create-token`;
`poll_token` handles `AuthorizationPending` / `SlowDown` / `ExpiredToken` and reports
progress. On timeout it raises `ApprovalTimeoutError`, but when the browser also never
confirmed the approval `_renew_cycle` caps the poll to `unconfirmed_poll_cap_seconds`
and remaps it to `ProfileNotReadyError` (expired SSO session → exit 8, "re-run setup").

**Q Developer profile resolution.** `_ensure_profile` runs after each mint to restore
the profile kiro-cli attaches as `profileArn` to every chat request (a `kiro-cli logout`
wipes it, so a PKCE renewal must restore it or chat fails with `profileArn is required`).
It does nothing when the stored profile is fine. It acts when **no** profile is stored,
or when a `--profile-arn` / `KIRO_PROFILE_ARN` pin (an ARN **or** a profile name,
interpreted in one place, `_profile_matches_pin`) names a different one. It then lists
the entitled profiles (`_list_available_profiles` — bearer‑authed `ListAvailableProfiles`,
paginated, in the token's own region), picks one (`_select_profile` — the pin, else the
sole profile, else the first with a warning), and writes it in the store's own shape.
The pin wins over an existing selection in **every** selected store. A pin that
matches none of the available profiles never replaces a stored profile with an
arbitrary default. Replacing a stored profile logs **one warning per store**, naming
the app (`StoreSession.app_label`, "Kiro CLI" / "Kiro IDE"), the old and the new
profile, and that a running CLI or IDE may need to be **restarted** for the change to
take effect, because both read the profile at startup. The check also runs on cycles
the `--check-expiry` gate skips (using the still‑valid stored access token), so a
changed pin takes effect on the next poll rather than at the next renewal. Best‑effort:
any HTTP/parse failure logs a warning and never
fails the renewal.

**Errors & retryability.** `ApplicationError` (+ subclasses) is the base for expected
failures; each sets a `code` (exit code), `retryable`, and `human_recoverable` (§7).
`_is_transient` classifies a boto failure for `retryable=`: network‑level (`BotoCoreError`)
and throttling are transient, other API rejections answer the same on every retry.

**CLI & scheduling.** `parse_args` builds the `setup` / `renew` / `status` subcommands
(`-v` before or after; global config flags before the subcommand, §5.1), and
`_apply_cli_overrides` overlays those flags onto `CONFIG` (CLI > env > default). `_renew_cycle` is the renewal body (check‑expiry gate on the
refresh token → device vs PKCE branch → write → verify → record), run against a
`StoreSession`; `run_once` opens each selected store (via `_select_stores`, §4.2) and
runs `_renew_cycle` for each. `cmd_setup` / `cmd_renew` / `cmd_status` are the handlers —
`cmd_renew` optionally loops every `--schedule` minutes, quick‑retrying *retryable*
failures (a near‑expiry token can't wait a whole interval) up to `max_quick_retries`
before exiting with the error's `code`; it probes the profile once via
`_scheduler_preflight` before announcing the loop, and keeps polling rather than exiting
on a *human‑recoverable* failure. `main` dispatches and hosts the **single**
`KeyboardInterrupt` handler (exit `130`; context managers still close the browser on the
way up). `configure_logging` and `log_expected_failure` keep logging uniform — the latter
emits one clean ERROR line (traceback only in verbose mode), keeping `log.error` out of
`except` blocks (ruff TRY400).

**Log scopes.** Every console line carries a `[scope]` tag between the level and the
message: `[cli]` / `[ide]` / `[wsl-cli]` for everything emitted during that store's pass, `[ksm]`
for the shared engine, and the top‑level package name (e.g. `[botocore]`) for
third‑party loggers. The scope lives in a context variable (`misc.log_scope`, set per
store by `run_once`, `cmd_status` and start‑URL discovery) and is stamped onto each
record by `misc.ScopeFilter` on the root handler. A logger per store was rejected: the
device/PKCE/browser flows are shared code, so only a context variable tags *their*
lines with the store they run for, and none of the call sites had to change. Context
variables do not flow into plain threads; the one worker thread (the PKCE loopback
server) does not log, and a future one that does must start via
`contextvars.copy_context().run`.

**Color.** On an interactive terminal `misc.ColorFormatter` colors the level and the
scope tag (the message stays plain so it reads and copies cleanly); it pads before
adding escape codes, so colored and plain lines align identically. The palette uses
only the bright foregrounds (SGR 90–97): the default Windows consoles have a black
background, on which the normal blue / magenta and "dim" are close to unreadable, and
lines that need no emphasis (DEBUG, third‑party tags) keep the default foreground
instead of being dimmed. A test pins that rule. `[wsl-cli]` is bright blue, a sibling
of the Windows CLI's cyan (bright white would barely stand out from the text, and
bright yellow is taken by warnings).
`misc.use_color` applies the `--color` mode: `never` is off, `always` is on whatever
the stream (an explicit request wins over `NO_COLOR`, as in git and ripgrep), and
`auto` — the default — asks `misc.stream_supports_color`: only a TTY qualifies — never
a pipe, file or log collector — and `NO_COLOR` (any non‑empty value, per no‑color.org)
or `TERM=dumb` switch it off. On Windows it enables the console's
`ENABLE_VIRTUAL_TERMINAL_PROCESSING` first; a console that refuses gets plain text
rather than raw escape codes.

**JSON lines.** `--log-json` swaps the formatter for `misc.JsonFormatter`: one object
per record with `ts` (ISO 8601, milliseconds, local offset), `level`, `scope` (the same
value as the `[scope]` tag — `ScopeFilter` still runs), `logger` and `msg`, plus `exc` /
`stack` when present. It always disables color, whatever the terminal and even with
`--color=always`: escape codes in
machine‑readable output would corrupt the values a log shipper or `jq` reads. The
choice is made once in `configure_logging` (JSON → plain text → color), so no call
site knows about the output format.

### 4.1 Grounded consent selectors

The IdC pages are **localized** — this instance renders **German** inside a
`lang="en"` document — so matching the rendered labels would mean guessing the SSO
user's display language. Every view is served by the same Cloudscape (awsui) sign‑in
app on the **same route**, `<region>.signin.aws/platform/<directory>/login`, so
neither the host nor the path tells the views apart; their own test ids do, and those
are identical in every language. Dumped from the live pages (labels shown only to
recognize a screenshot — nothing matches them):

<!-- cspell:disable -->
| View (flow) | Control | Markup | Observed label |
| -- | -- | -- | -- |
| device code (device flow) | container | `[data-testid="query-param-user-code"]` | *"Autorisierungsanforderung"* |
| device code | **confirm** | `[data-testid="test-primary-button"]`, inside the container | *"Bestätigen und fortfahren"* |
| device code | cancel | `[data-testid="test-cancel-button"]` | *"Abbrechen"* |
| consent (PKCE flow) | **allow** | `[data-testid="allow-access-button"]` | *"Zugriff zulassen"* |
| consent | deny | `[data-testid="deny-access-button"]` | *"Zugriff verweigern"* |
| consent | details — the trap | `[data-testid="scope-expandable-link"]` | *"Details einblenden"* |
| success | — | `[data-testid="consent-success-component"]` | *"Anforderung genehmigt"* |
| portal (logged in) | — | `[data-testid="portal-header"]`, `accounts`, `applications` | — |
<!-- cspell:enable -->

The code names each approve control for what it **does**, because the ids are AWS's
and do not say it themselves:

| Constant | Selector | Logged as |
| -- | -- | -- |
| `CONFIRM_USER_CODE_SELECTOR` | `[data-testid="query-param-user-code"] [data-testid="test-primary-button"]` | `confirm the user code` |
| `ALLOW_ACCESS_SELECTOR` | `[data-testid="allow-access-button"]` | `allow access` |

`APPROVE_SELECTORS` pairs them as `(intent, selector)`; `_approve_control` returns the
intent, so a log line reads `clicked the approve control: confirm the user code` rather
than naming an attribute. `test-primary-button` is the sign‑in app's **generic** id for
a view's primary action — it says "primary", not "confirm the user code" — which is
why it is only ever looked up **inside** the device‑code view's own container: a
primary button on any other view (a sign‑in step, an error view) cannot match.
`allow-access-button` already names exactly one control, and the consent view's
container carries no test id to scope it by. Both flows share the walker, so a device
flow that is followed by the consent view gets its *allow* clicked as well.
`approve_in_dedicated` still rules out a visible **sign‑in form first**, in both its
wait loop and its click loop, as a second line of defense.

`SUCCESS_SELECTOR` / `PORTAL_MARKER_SELECTOR` complete the set, and the sign‑in form is
`input[type=email], input[type=password]` — all markup, none of it locale‑bound. There
is deliberately **no label‑matching fallback behind them**, and no ids of a retired UI
kept "just in case" (an id that is no longer served can only ever match something it
was not written for): a tool that quietly falls back to guessing is worse than one that
stops, because a mis‑click on a consent page is a *denied* authorization or an
expanded accordion, and either way the renewal fails later and less clearly. If AWS
renames these attributes the walker stops finding its controls, reports `UNKNOWN` with
a diagnostic screenshot, and the constants above are what needs updating — loudly,
once, in one place. (That is exactly what happened when AWS moved to the
`signin.aws/platform` UI: the old approve ids stopped matching, the walker reported
`UNKNOWN` with a screenshot, and the fix was these constants.)

The IdP's **Conditional Access refusal** is not matched by its wording either. Microsoft
Entra renders its error pages from an inline `window.$Config` object whose `iErrorCode`
is the page's AADSTS code as a number — the same in every language (checked on a live
Entra error page rendered in de‑DE and en‑US). `_device_compliance_refused` reads it
(`_ENTRA_ERROR_CODE_JS`) and reports `BLOCKED` only for the codes that mean Conditional
Access refused the **device** (`DEVICE_COMPLIANCE_ERROR_CODES`):

| AADSTS | Meaning (Microsoft's error‑code reference) |
| -- | -- |
| `53000` | DeviceNotCompliant — the policy requires a compliant device |
| `53001` | DeviceNotDomainJoined — the policy requires a domain‑joined device |

Any other Entra error (e.g. `53003`, a policy block that is not about the device) stays
a generic failure, because the SSO‑extension / PRT advice of `DeviceComplianceError`
would not apply to it. The refusal page itself cannot be produced on demand, so the
codes are grounded in Microsoft's documentation and the `$Config` shape in a live
Entra error page; a refusal that rendered differently would still fail, just as a
generic error instead of exit code `13`.

---

### 4.2 The `AuthStore` abstraction (`stores.py`)

The renewal engine does not know where a session is stored. It talks to an
`AuthStore` (one per store), which yields a writable `StoreSession` exposing the
three records the engine cares about — the session **token**, the client
**registration**, and the Q Developer **profile** — in one canonical model. That
model is the Kiro CLI's own snake_case JSON shape (`access_token`, `refresh_token`,
`expires_at`, `client_id`, `client_secret`, `profile_name`, …); each backend
translates to and from it, and the engine verifies a write by reading it back through
the same handle, so the verification is identical for every backend.

Three backends implement it:

- **`KiroCliStore` / `KiroCliSession`** — the CLI's SQLite `auth_kv` / `state` tables.
  The CLI's on‑disk shape *is* the canonical model, so there is no mapping. `open()`
  owns and closes the connection (and still backs `open_store()`).
- **`KiroIdeStore` / `KiroIdeSession`** — the IDE's AWS SSO token cache (§2.1). It maps
  camelCase ↔ snake_case, resolves the registration via the token's `clientIdHash`,
  maps the profile `{arn, name}` ↔ `{arn, profile_name}`, and writes atomically while
  **preserving the IDE‑only token fields** (`clientIdHash` / `authMethod` / `provider`)
  so the file stays one the IDE accepts.
- **`KiroWslCliStore` / `KiroWslCliSession`** — the CLI's store inside a WSL distro
  (§2.2), Windows only. Same rows and model as `KiroCliSession` (the row parsing is
  shared: `_parse_kv_value` / `_parse_profile_value`), but every access is a request to
  **`wsl_helper.py`**, run in the distro by **`wsl.py`** as
  `wsl.exe -d <distro> --exec python3 -c <launcher>`. The launcher is the helper's
  source, base64‑encoded into an `exec(…)` one‑liner with no space or double quote, so
  Windows argument quoting cannot alter it, and `--exec` runs it without a shell.
  Requests and replies are JSON on stdin / stdout, so **tokens never appear on a command
  line** (visible to other processes) or on the Windows file system. The helper is
  stdlib‑only and Python 3.8+, opens the database with `mode=ro` for read‑only callers,
  only writes the token / registration / profile rows, and writes each request in one
  transaction (`write_login` sends both rows in one). Its replies classify failures
  (`missing` / `locked` / `corrupt` / `usage` / `error`), which the session maps like
  the CLI backend: only `locked` is retryable. One `read` request snapshots all three
  records; every write drops the snapshot, so the engine's read‑back verification
  really reads the store again.

  **ksm never starts WSL.** `skip_reason` checks, in order and without booting
  anything: `wsl.exe` exists, a distro is configured (`--wsl-distro` /
  `KIRO_WSL_DISTRO`) or set as the default (read from the registry,
  `HKCU\…\Lxss\DefaultDistribution`, not via `wsl.exe`), the name is valid, the distro
  is **already running** (`wsl.exe -l --running -q`, which only lists), the helper
  answers (`python3` exists), and the CLI's data dir exists there. `wsl.run_helper`
  repeats the running check right before every call. What remains is a window of a few
  milliseconds between that check and the call: a distro stopped exactly then would be
  started again by the call. That window is accepted.

  Separate client and refresh token rather than a copy of the Windows CLI's: a copy
  would couple the stores (nothing to copy with `--no-cli` or no Windows CLI, a shared
  fate on revocation or logout, a client shared by two installs, ordering logic in the
  engine). The cost is one extra headless consent per refresh‑token lifetime.

A logged‑out store has no client registration to reuse, so **every backend can mint a
session from scratch** via the PKCE flow (register a public client, authorize in the
dedicated profile, create‑token). The CLI self‑registers the way `kiro-cli` does
(verified: the backend accepts such tokens). The IDE does the same and then writes the
files its login consists of: the registration under the deterministic filename the IDE
derives, `_ide_client_id_hash` = `sha1(JSON.stringify({startUrl}))` (verified against a
live install), the token with its `clientIdHash` pointing at it, and the
`kiro-connection.json` descriptor that records the start URL and provider the token
file omits. A from‑scratch IDE login therefore needs a start URL (`KIRO_START_URL` /
`--start-url`), since no file supplies one yet; `KiroIdeSession` raises a
`ConfigurationError` if it is missing. Each backend registers its own **fixed** scope
set (`default_scopes`: `CLI_SCOPES` for the CLI, the wider `IDE_SCOPES` for the IDE),
because scopes are a property of the app's client registration, not of the org, the
user or the token (see §5.1).

`session._select_stores` builds the stores to act on (default all, in
`_STORE_FACTORIES` order; each `--no-<store>` flag — generated from that table, so a new
store gets one automatically — drops one, and excluding every store is a usage error).
`run_once` and `status` first ask each
store's `skip_reason()` (by default: is it `installed()` — the CLI's store dir; the IDE's
userData dir `ide_app_dir`, since its token under `~/.aws` is shared with the AWS CLI;
the `wsl-cli` store's checks above) and log one line per tool,
skipping those that cannot be acted on — so the default "all" is safe on a machine with only some
of them. The dedicated Chrome profile and SSO login are shared, so `setup` is
store‑neutral.

**Cross‑platform.** `config.py` resolves every default from `sys.platform`: the CLI
store under `%LOCALAPPDATA%\Kiro-Cli` (Windows) or `~/.local/share/kiro-cli` (Linux),
the IDE userData under `%APPDATA%\Kiro` or `~/.config/Kiro`, this tool's own data under
`%LOCALAPPDATA%\…` or `$XDG_DATA_HOME/…`; the IDE SSO token stays under `~/.aws` on
both. The Windows‑only paths (the `winreg` force‑install and default‑distro lookups,
the `wsl-cli` store, which `_STORE_FACTORIES` only registers on Windows) are guarded by
`sys.platform` so they are absent or a no‑op — and type‑check — off Windows. The full gate suite
passes on Windows and under WSL (Ubuntu). **Only Windows is tested end to end**,
though: a live renewal on Linux/WSL is **untested and expected to fail**, because the
browser consent is not portable to WSL (no managed‑device PRT there) — see the
README's "SSO on Linux / WSL".

**Browser exclusion.** Multi‑store runs are **sequential** — `run_once`'s loop opens
the dedicated profile, runs one store's flow, and tears the context down before the
next store starts, so only one browser is ever live and the stores cannot collide
(the second simply reuses the SSO cookies the first left behind). A failing store
does not stop the next one (see §6). Across *processes*
(a second run, or the Playwright MCP) the profile's single `--user-data-dir` is locked
by Chrome; a losing launch is caught in `_launch_profile` and reported as a retryable
`ChromeLaunchError` rather than corrupting the profile, so no explicit mutex is needed.

---

## 5. External dependencies

- **`boto3` / `botocore`** (declared in `pyproject.toml`, run via `uv`) — all OIDC calls
  (`register-client`, `start-device-authorization`, `create-token`) go through a `boto3`
  `sso-oidc` client. The client is built with `Config(signature_version=UNSIGNED)`
  because these OIDC bootstrap calls are **unauthenticated** (no SigV4, no AWS
  credentials), so credential resolution is skipped entirely. See `_oidc_client()`.
- **Playwright** (declared in `pyproject.toml`, run via `uv`), using the **system
  Chrome** (`channel="chrome"`) — no bundled browser download needed.
- **AWS SSO‑OIDC endpoints**: `sso-oidc` API + the browser `https://oidc.<region>.amazonaws.com/authorize`.

Run with `uv` so the venv/deps resolve automatically:

```console
uv run ksm renew                     # hands-off refresh of every installed store (headless) -- the normal entry point
uv run ksm --no-ide --no-wsl-cli renew   # the Kiro CLI only (any combination of --no-<store>)
uv run ksm renew --headed            # watch the browser
uv run ksm renew --check-expiry 30   # browser renewal only if <30 min REFRESH-token life remains
uv run ksm renew --schedule 15 --check-expiry 60   # daemon: poll every 15 min (< the 60-min window; see 8)
uv run ksm setup                     # ONLY when renew says a human is needed (it bootstraps itself otherwise)
uv run ksm setup --manual            # force the window: different account, or a policy the PRT can't satisfy
uv run ksm setup --reset             # wipe the dedicated profile first, set up from scratch
uv run ksm status                    # per-store session/token status (read-only)
uv run ksm -v renew                  # DEBUG logging for auth debugging -- logs secrets (see 7)
uv run ksm --cli-db D:\alt.sqlite3 status  # global override precedes the subcommand (see 5.1)
```

(`ksm` is a short alias for `kirov-session-manager`; either name works.)

`setup` is **not a prerequisite for `renew`**, and the split is deliberate rather than
historical. `renew` bootstraps its own session — `_preflight_profile` →
`_ensure_logged_in` probes the profile and, on `LOGIN_REQUIRED`, attempts the silent
PRT‑backed login — so on a managed device it never needs `setup` at all. What it
cannot do is anything requiring a **person** or **destroying state**, because it runs
unattended and headless: an IdP that insists on interactive sign‑in, choosing a
different account (`--manual`), or wiping a corrupted profile (`--reset`). Those three
are exactly what `setup` exists for, and they are also what `ProfileNotReadyError`
(exit `8`) points at. Folding them into `renew` would mean an unattended daemon
opening a window and waiting for a human, which is the one thing it must never do.

### 5.1 Configuration (env vars + CLI overrides)

Precedence is **CLI arg > `KIRO_*` env var > built‑in default**. `Config.from_env`
builds the defaults + env layer at import; `session.main()` then applies the CLI
layer via `_apply_cli_overrides` (only flags actually given win — an omitted flag
never clobbers the env value). Every env var has a matching flag.

The flags fall into two scopes. **Global** flags identify the system the tool
operates on — data locations, the SSO instance, and which store(s) to act on
(`--no-cli` / `--no-ide` / `--no-wsl-cli`) — and are honored by every
subcommand, so they **precede the subcommand**: `ksm --cli-db PATH renew`.
The remaining two only affect a renewal (nothing else reads them), so they are
**`renew`‑scoped**, alongside `--headed` / `--check-expiry` / `--schedule`:
`kirov-session-manager renew --profile-arn ARN`.

| Env var | CLI flag (scope) | Meaning | Default |
| -- | -- | -- | -- |
| — | `--no-cli` / `--no-ide` / `--no-wsl-cli` (global; the last on Windows only) | Which stores to act on; default is every installed store, each flag drops one (any combination except all of them) | all |
| `KIRO_CLI_DB` | `--cli-db` (global) | Path to the Kiro **CLI**'s SQLite data store (`data.sqlite3`: the session token, the client registration and the Q Developer profile). Named for the store it belongs to, like `--no-cli` | `%LOCALAPPDATA%\Kiro-Cli\data.sqlite3` (Win) / `~/.local/share/kiro-cli/data.sqlite3` (Linux) |
| `KIRO_IDE_TOKEN_FILE` | `--ide-token-file` (global) | Kiro **IDE** session token in the AWS SSO cache, the IDE counterpart of `--cli-db`. The client registration (`<clientIdHash>.json`) and `kiro-connection.json` are read and written next to it | `~/.aws/sso/cache/kiro-auth-token.json` |
| `KIRO_IDE_PROFILE_FILE` | `--ide-profile-file` (global) | Kiro **IDE** Q Developer profile (kiroAgent `profile.json`) | `%APPDATA%\Kiro\…` (Win) / `~/.config/Kiro/…` (Linux) |
| `KIRO_IDE_APP_DIR` | `--ide-app-dir` (global) | Kiro **IDE** userData dir, used only to detect the IDE is installed | `%APPDATA%\Kiro` (Win) / `~/.config/Kiro` (Linux) |
| `KIRO_WSL_DISTRO` | `--wsl-distro` (global; Windows only) | WSL distro of the `wsl-cli` store (§2.2); validated as a distro name. Only acted on while running — never started | the default WSL distro |
| `KIRO_STATE` | `--state` (global) | Sidecar file tracking the refresh token's expiry (fingerprint + mint time + TTL) | `%LOCALAPPDATA%\kirov-session-manager\refresh-state.json` |
| `KIRO_REFRESH_PROFILE` | `--refresh-profile` (global) | Dedicated Chrome profile dir | `%LOCALAPPDATA%\kirov-session-manager\chrome-profile` |
| `KIRO_REGION` | `--region` (global) | Region (self‑heal fallback) | *(required when absent from the store)* |
| `KIRO_START_URL` | `--start-url` (global) | IdC start URL (self‑heal fallback) | *(required when absent from the store)* |
| `KIRO_BROWSER` | `--browser` (global) | Playwright browser channel for the dedicated profile (chrome / msedge / …); msedge is the PRT‑capable browser on Linux | `chrome` |
| `NO_COLOR` | `--color=auto\|always\|never` (global or after the subcommand) | Color the log. `auto` colors only an interactive terminal and is turned off by `NO_COLOR` (any non‑empty value, per no‑color.org); `always` forces color and wins over `NO_COLOR`; `never` disables it | `auto` |
| — | `--log-json` (global or after the subcommand) | Log one JSON object per line (`ts`, `level`, `scope`, `logger`, `msg`, `exc`); never colored, whatever `--color` says | text |
| `KIRO_REFRESH_TTL_HOURS` | `--refresh-ttl-hours` (renew) | The org's IdC session duration — the refresh token's lifetime from mint | `8` |
| `KIRO_PROFILE_ARN` | `--profile-arn` (renew) | Pin the Q Developer profile by ARN or profile name. It wins in every selected store: a store holding a different profile is switched (one warning per store: restart a running CLI/IDE). Applied on every cycle, including skipped ones. Empty → keep a stored profile, else the sole one, or the first with a warning | *(empty)* |

The store's own values are always preferred for region and start URL; those two
settings (env or flag) matter only when the store was wiped (post‑logout) or never
existed.

**OAuth scopes are deliberately not configurable.** They are a property of each Kiro
*app*, not of the org or the user: the app's backend expects exactly the set its own
client registers. The tool needs them only when it registers a client itself (a
from‑scratch PKCE login after a logout, or a first IDE login). A renewal reuses the
app's existing client and never sends them. They are therefore constants of the store
backends: `stores.CLI_SCOPES` (`codewhisperer:completions`, `analysis`, `conversations`)
and `stores.IDE_SCOPES` (the same plus `transformations` and `taskassist`, which back
the IDE's extra features). Scopes a store already records always win over these.
Making them configurable would only add a way to mint a client Kiro cannot fully use.

---

## 6. Control flow

`main()` parses args, configures logging, and dispatches on the subcommand
(`COMMANDS[args.command]`), converting any raised `ApplicationError` into a logged
message + exit code. It is also the **single** place `KeyboardInterrupt` is handled
(exit `130`); nested code never swallows Ctrl+C — cleanup happens via `finally`/context
managers on the way up.

- **`setup`** → `do_setup()` — tries the silent, PRT‑backed login first and returns
  without opening anything when it works, which is the normal outcome on a managed
  machine. Only an IdP that insists on a person falls back to the **headed** browser
  (and `--manual` goes straight there); `--reset` wipes the profile first. The start
  URL falls back to the env default when the auth store doesn't exist yet (a machine
  that never ran `kiro-cli login`).
- **`status`** → for each selected store, read it (never written) and print login state, client,
  access-token expiry (+ minutes left), refresh-token SHA/length, scopes, whether the
  dedicated profile exists **and whether its SSO session is still live**
  (`_sso_session_line` → `probe_profile_session`, a few seconds of headless Chrome;
  `--no-probe` skips it). The directory check alone only proves a profile exists — it
  reports "present" for a profile whose cookies died hours ago, which is precisely the
  state that makes every renewal fail, so `status` has to answer the liveness question
  too. The probe never fails the command: an unlaunchable profile is *reported*.
- **`renew`** → `run_once()` once (renewing each selected store in turn), or (with
  `--schedule M`) loop it every `M` minutes.
  The loop consults the error's `retryable` flag:
  - **Retryable** (transient — DB lock, browser hiccup, approval timeout, throttling):
    retry after `Config.retry_delay_seconds` — a near-expiry token can't wait a whole interval —
    for up to `Config.max_quick_retries` attempts, then **exit with the error's `code`** rather
    than hot-looping (each retry can launch a browser) or masking a persistent problem.
  - **Human-recoverable** (`ProfileNotReadyError` — the silent login could not get a
    session, so the profile needs `setup`; or `DeviceComplianceError` — the device
    cannot vouch for itself): the tool cannot fix it, but the human can **without
    stopping the daemon**, so the loop
    re-states the remedy and **keeps polling at the normal interval**; the next cycle
    succeeds by itself once `setup` has been run in another terminal. Exiting here would
    throw away a scheduler that was about to heal. These cycles are cheap — the
    preflight fails them before a device code is spent.
  - **Non-retryable** (needs a config change — e.g. `NoRefreshTokenError`):
    **exit with the error's `code` immediately**; retrying cannot succeed.
  - **Anything else is a bug**: expected failure modes are all wrapped as
    `ApplicationError` (escaped Playwright errors are boundary-wrapped into a retryable
    `TokenError` in `approve_in_dedicated`/`pkce_login`), so an unexpected exception
    propagates — traceback, non-zero exit.

  Each `run_once` cycle (`_renew_cycle`):
  1. Read `token` / `reg` rows (either may be absent) and derive `region` / `start_url`
     (store → env/flag) and `scopes` (store → the backend's fixed set).
  2. If `--check-expiry N` (`_check_expiry_gate`): consult the sidecar state for the
     **refresh token's** tracked expiry. Unknown expiry (cold start, or the stored
     token's fingerprint doesn't match a mint of ours) → renew immediately to establish
     tracking. A refresh token within N min → full renewal. Otherwise the **access
     token** decides: if it outlives the next cycle (`--schedule`, plus a minute) the
     cycle is skipped. If not, it is refreshed with the refresh‑token grant (no browser),
     because Kiro may drop an already‑expired token row at startup. Only a rejected
     refresh grant, a grant that does not carry the access token past the next cycle
     (IAM Identity Center can hand back the still-valid token with only its remaining
     lifetime), or a missing client/refresh token falls through to a full renewal.
  3. **Preflight** the dedicated profile (`_preflight_profile` → `probe_profile_session`):
     an expired SSO session is the one precondition no retry can fix, and checking it
     here — *after* the gate, so a skipped cycle stays free, and *before*
     `start_device_auth` — fails in seconds without stranding an orphaned device code at
     Identity Center. An inconclusive probe does not block the renewal; the consent
     walker has its own grounded detection.
  4. Branch (`_start_with_stored_client`):
     - **Usable registration** → `start_device_auth` → approve (`approve_in_dedicated`)
       → `poll_token`.
     - **None, expired, or rejected** (`InvalidClientException`) → `pkce_login` (new
       client + token).
  5. Build the new token row and write it, together with the new registration in the
     PKCE case (`write_login`, one transaction for the CLI). Writes are upserts, so a
     missing row is recreated.
  6. **Verify**: re-read and assert the refresh token changed and the access expiry is in
     the future; else raise `VerificationError`. The DB connection is always closed by
     the store's `open()` context manager, however the cycle exits.

  Across stores, `run_once` gives **every** installed store its turn. A failure in
  one is remembered, the next store still runs, and the first failure is raised at the
  end, so a locked CLI database cannot starve the IDE. The exception is a
  *human‑recoverable* failure: the dedicated profile is shared, so the other stores
  would fail identically, and the run stops at once. A run that could act on **no**
  store (none installed, or every one unusable) exits `1` instead of reporting success.
  A scheduler logs that and waits for the next interval.

---

## 7. Safety & correctness properties

- **Secrets are never logged at the default level** — only SHA‑256 prefixes and lengths.
  `-v` is the deliberate exception: it is a **debugging switch for authentication
  problems**, and at DEBUG botocore logs complete request parameters and response
  bodies — client secrets, authorization codes, device codes and access/refresh tokens.
  That is intentional, because those bodies are exactly what diagnosing an auth failure
  needs. Treat verbose output as a secret: do not paste it into tickets or chats, and
  do not leave `-v` on a scheduled run.
- **Secret files are owner‑only and written atomically.** Every JSON file this tool
  writes (the IDE token, registration, connection descriptor and profile, and the
  refresh‑state sidecar) goes through `misc.atomic_write_json`. It writes to a uniquely
  named `0600` temp file in the same directory, `fsync`s it, and `os.replace`s it into
  place, deleting the temp file on any failure. A secret is therefore never briefly
  world‑readable or half‑written, a failed write leaves no copy of it behind, and a file
  an earlier version left looser is tightened to `0600`. New directories are `0700`.
  (On Windows the mode bits are advisory; the per‑user profile ACLs apply.)
- **Untrusted values are validated before use.** The region is checked against an
  AWS‑region pattern before it goes into a URL this tool builds (the Q Developer
  endpoint, the OIDC authorize URL). The start URL and the device verification URL must
  be `https` before the browser is sent there and clicks through. The bearer‑authed
  `ListAvailableProfiles` call follows no redirects (`urllib` would carry the
  `Authorization` header to another host) and caps the reply size.
- **The PKCE callback accepts only the real redirect.** `_loopback_callback` binds to an
  OS‑assigned loopback port *before* the redirect URI is built, so there is no
  port‑reuse race. It accepts only `GET /oauth/callback` with the expected `state`
  (compared in constant time); strays and forgeries get a 404 and cannot consume the
  redirect. It is always shut down and its socket closed, so a scheduler never leaks
  ports or threads.
- **The profile wipe is guarded.** `_wipe_profile` (`setup --reset`, and the
  automatic wipe of a corrupted‑extension profile) refuses a filesystem root, the home
  directory, a symlink, or a non‑empty directory that does not look like a Chrome
  profile. `--refresh-profile` / `KIRO_REFRESH_PROFILE` is user input, and a typo there
  must not become a recursive delete.
- **Read‑only means read‑only.** `status` and start‑URL discovery open the SQLite store
  with `mode=ro`, so "never writes the auth store" is enforced by the code.
- **Upsert semantics** (`INSERT OR REPLACE`) recreate missing rows rather than silently
  no‑op'ing. A from‑scratch (PKCE) login writes the new registration **and** its token
  through `StoreSession.write_login`. For the CLI that is one SQLite transaction, so a
  failure can never leave a new client paired with the old token.
- **Post‑write verification** guards against partial/incorrect writes.
- **Fresh‑authorization requirement** is explicit: because the refresh grant doesn't
  rotate, every run performs a full authorization.
- **DB‑lock awareness**: run with the Kiro CLI closed; SQLite writes fail cleanly with
  guidance if the DB is locked.
- **Expired‑session detection**: with no valid SSO session (expired or cookies wiped),
  the sign‑in page is detected via a **visible** form input (never the sign‑in URL, which
  also appears on transient re‑auth redirects) and maps to `ProfileNotReadyError`
  (exit 8, "re-run setup") within seconds. `renew` asks this question **up front**
  (§6 step 3) so the failure costs no device‑authorization request, and `status` asks it
  on demand, so a dead profile is visible before the next renewal is due rather than
  after it fails. Even when the page
  goes unrecognized, an unconfirmed approval caps polling at
  `Config.unconfirmed_poll_cap_seconds` and the timeout maps to the same non‑retryable error —
  never a long retryable `TokenError` loop. In the PKCE flow, "no consent button ever
  found and no code arrived" maps the same way.
- **Profile‑lock awareness**: the dedicated profile and the Playwright MCP (if bound to
  it) can't both drive the profile at once — a `TargetClosedError` is reported clearly.

### Exit codes & retryability (exception classes)

Failures raise an `ApplicationError` subclass whose `code` class attribute is the
process exit code and whose `retryable` class attribute drives the scheduler (quick
retries for transient conditions). A third attribute, `human_recoverable`, separates
"give up" from "wait": the tool cannot fix the condition, but a human can while the
scheduler keeps running, so the loop polls on instead of exiting. Mixed-cause sites
override `retryable` per instance (marked *per-cause* below):

| Code | Exception | Retryable | Meaning |
| -- | -- | -- | -- |
| `0` | — | — | success |
| `1` | `StoreError` | per-cause | auth store missing (no) / read-locked (yes) / corrupt row (no); also returned when **no** selected store could be acted on |
| `2` | `DeviceAuthError` | per-cause | `start-device-authorization` failed — network/throttling (yes) vs API rejection (no) |
| `3` | `DbWriteError` | yes | sqlite write failed (Kiro briefly holds the lock) |
| `4` | `VerificationError` | yes | post-write verification failed (possible concurrent write) |
| `5` | `TokenError` | yes | `create-token` / approval / browser failed or timed out — a fresh cycle restarts the flow |
| `6` | `NoRefreshTokenError` | no | token response had no refresh token (scope/policy) |
| `8` | `ProfileNotReadyError` | no† | dedicated profile not set up / SSO expired — needs `setup` |
| `9` | `ChromeLaunchError` | yes | dedicated browser failed to launch (profile busy, e.g. the Playwright MCP) |
| `10` | `SetupTimeoutError` | no | interactive setup timed out |
| `11` | `RegisterClientError` | per-cause | `register-client` failed — network/throttling (yes) vs API rejection (no) |
| `12` | `ProfileWipeError` | no | `setup --reset` could not wipe the profile (close the browser using it) |
| `13` | `DeviceComplianceError` | no† | the IdP refused the browser as non‑compliant — the SSO extension or the device PRT, **not** `setup` |
| `14` | `BrowserClosedError` | yes | the dedicated window disappeared mid‑flow (a human closed it) — nothing was changed, just re‑run |
| `15` | `ConfigurationError` | no | a required tenant setting (region / start URL) was not available from store, env, or flag |
| `16` | `BrowserNotInstalledError` | no | the `--browser` channel is not installed — install it or choose another |
| `130` | — (`KeyboardInterrupt`) | — | interrupted by the user (Ctrl+C), handled only in `main()` |

† `ProfileNotReadyError` and `DeviceComplianceError` are not retryable *by the tool*,
but both are `human_recoverable`:
a one-shot `renew` exits 8, while `--schedule` keeps polling and picks up on its own
once `setup` has been run.

---

## 8. Keeping a session alive (operational model)

1. **Schedule** `kirov-session-manager` so it runs comfortably **before** the current
   refresh token's max lifetime. Two ways:
   - **Built-in daemon:** `--schedule MINUTES` keeps the process running and performs a
     renewal cycle every `MINUTES` (one cycle immediately, then loops; Ctrl+C to stop).
     Before announcing the loop it probes the dedicated profile once, so "this daemon
     cannot renew anything" is stated at second 1 rather than discovered hours later.
     A cycle that fails with a *retryable* error retries after a few seconds
     (`Config.retry_delay_seconds`) for up to `Config.max_quick_retries` attempts — so a near-expiry
     token isn't left waiting a whole interval — then exits with that error's code; a
     *non-retryable* error exits immediately. A profile that needs `setup` is neither:
     the loop keeps polling and heals itself once `setup` has run in another terminal.
     Pairing it with a supervisor (Task Scheduler / a service manager) gets it
     restarted after an exit — the specific exit code tells the supervisor why.
   - **External scheduler:** a one-shot invocation from Windows Task Scheduler / cron.

   Either way, pass **`--check-expiry MINUTES`** to make frequent ticks cheap. A full
   browser authorization only runs when the **refresh token** (the IdC session ceiling)
   expires within `MINUTES` per the sidecar. Independently, scheduled mode directly
   refreshes the short-lived **access token** when it cannot survive until the next
   cycle; that uses the refresh-token grant and no browser. On a cold start, or after
   the refresh token was minted elsewhere (`kiro-cli login`), its expiry is unknown
   and a fresh authorization establishes tracking. Without the flag, every cycle
   performs a full authorization.

   When combining the two, keep the **`--schedule` interval shorter than
   `--check-expiry`**. The window has width `--check-expiry`; polls spaced further
   apart than that can straddle it — one poll finds the token just above the
   threshold and skips, the next lands after it has already expired — so the window
   is never observed and the session lapses. A shorter interval guarantees at least
   one poll falls inside the window (e.g. `--schedule 15 --check-expiry 60`). The
   extra polls are cheap: outside the refresh-token window they do no browser work,
   and only refresh the access token when needed.
2. Each run writes a fresh refresh token to `data.sqlite3`.
3. **New** `kiro-cli` invocations read it at startup; a **running** session picks it up
   at its next access‑token refresh (verified). Result: the session stays alive
   indefinitely without manual `kiro-cli login`.
4. The one hard boundary: the **dedicated profile's own SSO session**. When *that*
   expires, `setup` must be run once (interactive login) — everything after is
   hands‑off again.

---

## 9. Known limitations / future work

- **Silent login depends on the device PRT** — off‑domain, on an unmanaged machine,
  or with the PRT gone (`dsregcmd /status`), `setup` falls back to the manual window.
  A Conditional Access policy demanding interactive sign‑in does the same.
- **The refusal page is grounded indirectly** — the Conditional Access refusal is
  recognized by Entra's AADSTS code (`53000` / `53001`), which is language‑independent,
  but that page cannot be produced on demand: the codes come from Microsoft's error‑code
  reference and the `$Config` shape from a live Entra error page. It only sharpens a
  diagnostic and never gates a flow (§4.1).
- **Windows-specific integration** — the default auth-store path, Chrome policy
  discovery, and device-PRT flow target Windows. Other platforms need adapters.
