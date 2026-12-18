# Real-server verification (`docker/`)

`verify.py` drives a packaged `authme-<version>.soul` on a real Soulshale 0.1.0-beta.34
(Minecraft 26.4, commit 1f4a9ef) server with `loadbot` as headless players. It runs the same
pattern as the local `_verify-soulshale` harness: data folder with `plugins/authme/`, server log
and bot logs, SQLite/TOML checks after the scenario.

The script never invents results. Every check is a real assertion against server output, bot
chat or plugin files, and a missing prerequisite (package, server binary, Docker, loadbot) fails
with a clear message. Invoking `verify.py` with no arguments prints help and exits 0, and
`verify.py --help` works without a server or Docker.

## Prerequisites

- A packaged plugin: `python scripts/package.py --built` (or `--allow-missing-targets`) for local
  testing, or the full `dist/authme-<version>.soul`. Default path is
  `dist/authme-<version>.soul`, with the version read from `plugin.toml`.
- `loadbot` built from the matching Soulshale commit. Pass `--loadbot PATH`; the default is
  sibling `_verify-soulshale/loadbot-target/release/loadbot.exe` (or `loadbot` on Unix).
- One server runtime:
  - Docker mode: the `docker` CLI and image `thoenehannes/soulshale:0.1.0-beta.34-mc26.4`
    (override with `--image`). The scenario data folder is mounted at `/data`.
  - Local mode: a Soulshale server binary via `--server-binary PATH` (file or folder containing
    `soulshale.exe` / `soulshale`). The server is started as `<binary> --dir <data>`. The default
    is the Windows beta.34 binary under `_verify-soulshale/server/` when present.
- Offline servers: the first start normally downloads the Vanilla server jar into `cache/`.
  `verify.py` copies the sibling `_verify-soulshale/dockerrun/cache` into each scenario data
  folder when it exists (override with `--offline-cache PATH`, or pass an empty string to let
  the server download).

Both modes use the same environment as the local harness: `SOULSHALE_EULA=true`,
`SOULSHALE_UPDATES__CHECK=false`, `SOULSHALE_PROFILE=vanilla`, `SOULSHALE_COLOR=never`,
`SOULSHALE_SERVER_PORT=<port>`, `SOULSHALE_ONLINE_MODE=false`. Offline-mode bot names are
`Bot00000`, `sha00000`, `md500000`, `bcry00000`.

## Usage

```sh
python docker/verify.py --help
python docker/verify.py fresh                       # auto mode, default package/port 25566
python docker/verify.py all --mode local --server-binary "C:/path/to/soulshale.exe"
python docker/verify.py migration --mode docker --package dist/authme-1.0.0.soul \
    --loadbot "C:/projects/soulplugins/_verify-soulshale/loadbot-target/release/loadbot.exe"
python docker/verify.py fresh --work-dir C:/tmp/authme-verify --port 25567 --keep
```

Options:

| Option | Meaning |
| --- | --- |
| `scenario` | `fresh`, `restart`, `migration`, `admin`, `reload`, `all`; omit to print help |
| `--mode docker\|local` | Runtime; default is `local` when the default Windows binary exists, otherwise `docker` |
| `--server-binary PATH` | Local server executable or its folder |
| `--loadbot PATH` | loadbot executable |
| `--package PATH` | `.soul` package to install into `plugins/` |
| `--work-dir PATH` | Root for per-scenario server data (default `docker/work/<scenario>`) |
| `--log-dir PATH` | Server and bot logs (default `<work root>/logs`) |
| `--port N` | Server port (default 25566) |
| `--image NAME` | Docker image (default `thoenehannes/soulshale:0.1.0-beta.34-mc26.4`) |
| `--offline-cache PATH` | `cache/` folder copied into fresh scenario data |
| `--keep` | Reuse an existing scenario data folder instead of deleting it first |

Each scenario starts with a clean data folder (unless `--keep`) so results do not leak between
runs. Server data and logs stay under `docker/work/` for inspection; delete them freely.

## Scenarios

- **fresh**: installs the package, checks `Loading plugin authme 1.0.0`,
  `Enabled plugin authme 1.0.0` and generated `plugins/authme/config.toml`. Joins a new player,
  checks the register prompt, that an early disallowed command is blocked by the quick-command
  window or protection, that commands are blocked after the grace period, registers (auto-login),
  logs out, checks chat protection, checks wrong password, logs in correctly. Then enables
  `[sessions] enabled = true`, restarts, logs in and quits, rejoins with the session resumed
  (`Logged-in due to Session Reconnection.`) and logs out.
- **restart**: generates default config, enables sessions and `save_quit_location`, registers a
  player, sets spawn and first spawn through `/authme setspawn` and `/authme setfirstspawn` as
  op, quits, stops, checks the DB has the quit location and session flag, restarts and checks
  that the session resumes and `spawn.yml` survived.
- **migration**: copies `tests/fixtures/legacy/AuthMe/` to `plugins/AuthMe/` before first start
  and seeds three bot-name rows in the copied legacy DB using fixture hashes (a copy of the
  fixture SHA256 row, an MD5 vector for `password`, and a BCRYPT vector for `password`; loadbot
  appends `00000` to the prefix). Checks `plugins/authme/config.toml`, `MIGRATION-REPORT.txt`,
  copied `authme.db`, `spawn.yml`, `welcome.txt`, `messages/messages_en.yml`, mapped settings,
  login for SHA256/MD5/BCRYPT accounts, MD5 rehash to configured `$SHA$` (SHA256), and that
  `plugins/AuthMe/` is untouched (file hashes before/after).
- **admin**: checks unauthenticated command denial, non-op `/authme reload` denial, op
  `/authme version`, `accounts`, `setspawn`, `reload` and `lastlogin`, and that console
  `/login` reports the player-only message.
- **reload**: logs in, logs out, verifies chat is blocked; edits `config.toml`
  (`allow_chat = true`, `kick_on_wrong_password = false`) and `messages/messages_en.yml`
  ("Wrong password!" -> "Custom wrong password!"); reloads via console; checks chat is allowed
  and the edited message is used; writes a malformed config, checks the reload reports an error
  and previous settings still apply.

## Coverage notes

The script relies on `loadbot` chat commands and server logs. It does not simulate a graphical
client or raw dialog input: post-join dialog payloads, `PLAYER_CUSTOM_CLICK` handling and the
chat fallback stay covered by unit tests unless the integration owner extends the bot. Protection
spot checks cover chat, commands and movement/teleport only at a high level; the full event
matrix, message component rendering, hash fixtures and config mapping edge cases are unit-tested
(see `VERIFICATION.md`).

Results from a real run (environment, exact archive SHA-256 and pass/fail notes) belong in
`VERIFICATION.md`, not in this file.
