# AuthMeReloaded for Soulshale

A native Rust rewrite of [AuthMeReloaded](https://github.com/AuthMe/AuthMeReloaded) core
authentication for the [Soulshale](https://github.com/hthoene/soulshale) server. It keeps AuthMe's
SQLite schema, password hash formats, message and help files, so an existing AuthMe SQLite setup
can move over without resetting players' passwords.

- Plugin id: `authme`
- Data folder: `plugins/authme/`
- Package: `authme-<version>.soul` (native libraries for Linux x86_64/aarch64, Windows x86_64,
  macOS x86_64/aarch64)
- Current version: `1.0.0`, targeting Soulshale 0.1.0-beta.34 (Minecraft 26.4), plugin API 1.3
- License: GPL-3.0-or-later (see [License](#license-and-attribution))

## Install

1. Place `authme-<version>.soul` in the server's `plugins/` directory.
2. Start or restart Soulshale. The plugin creates `plugins/authme/config.toml` and, on first
   start, migrates an existing `plugins/AuthMe/` folder if one is present.
3. Edit `plugins/authme/config.toml` (all keys are documented in the shipped defaults), then run
   `/authme reload` or restart. Database path or backend changes require a restart.
4. Join with a Minecraft client. New players register with `/register <password> <confirm>`;
   returning players log in with `/login <password>`. A post-join dialog is shown when
   `registration.post_join_dialog = true`; if the server rejects the dialog payload, the plugin
   falls back to the normal chat prompts.

## Supported in 1.0

| Area | What is included |
| --- | --- |
| Accounts | `/login` (`l`, `log`), `/logout`, `/register` (`reg`), `/unregister` (`unreg`), `/changepassword` (`changepass`, `cp`); password policy; SHA256 default hash plus AuthMe legacy hash formats with rehash on login; registration auto-login; nickname and case checks |
| Join flow | Pre-login validation (name length/characters, restricted names, `kick_non_registered`, case check, single session), IP limits, optional registration (`registration.force = false`), force survival mode, quick-command protection |
| Limbo | Original location, flight and speed capture/restore; flight and movement disabled while unauthenticated; login/register timeout kick; repeating prompt; optional blindness; no damage; crash-safe limbo persistence in `limbo.json` |
| Protection | Central `should_cancel` predicate and the default AuthMe protection event set: chat, commands, movement, teleport, interactions, inventory, item use, blocks, combat, food/heal/air, respawn; whitelisted inventories and commands |
| Sessions | AuthMe `isLogged`/`hasSession` semantics: IP and timeout check, resume without password, logout revokes the session, session restored only when the event is not cancelled |
| Teleport and spawn | Unauthenticated spawn teleport, first spawn, post-login teleport to quit location or join location, `no_teleport`, `/authme spawn`, `setspawn`, `firstspawn`, `setfirstspawn`; AuthMe `spawn.yml` format |
| Messages | AuthMe `messages_*.yml` and `help_*.yml` for 61 locales, per-player locale, `%placeholder%` substitution, `&` and `&#rrggbb` colors, `welcome.txt`, join/leave message editing, custom messages in `plugins/authme/messages/` |
| Commands | Player commands above plus `/authme register`, `unregister`, `forcelogin`, `password`, `lastlogin`, `accounts`, `getip`, `spawn`, `setspawn`, `firstspawn`, `setfirstspawn`, `purge`, `purgeplayer`, `resetpos`, `reload`, `version`/`about`, `help` (also `help`, `hlp`, `h`, `sos`, `?`) |
| Persistence | Exact AuthMe `authme` SQLite table, SHA256 default and legacy hashes, sessions, quit location, `spawn.yml`, `limbo.json`, tempban counters |
| Config and migration | Native `config.toml` with all core settings; one-time migration from `plugins/AuthMe/` (`config.yml`, `authme.db`, `spawn.yml`, `welcome.txt`, `messages/*.yml`); `MIGRATION-REPORT.txt`; `/authme reload` |
| Hooks | `[hooks]` entries for `on_join`, `on_login`, `on_session_login`, `on_first_login`, `on_register`, `on_unregister`, `on_logout` with player/console executor, delay and account-count conditions |
| Chat UI | Post-join login/register dialog through Soulshale `show_dialog` and `PLAYER_CUSTOM_CLICK`, with chat prompt fallback when dialogs fail |

## Deferred and not in 1.0

These features are intentionally left out. Settings that refer to them are accepted, reported in
`MIGRATION-REPORT.txt`, and ignored or rejected with a clear log message.

| Deferred feature | Behaviour in 1.0 |
| --- | --- |
| Email verification, email recovery, SMTP, `/email` and related admin commands | Not implemented; settings are ignored |
| TOTP / 2FA, `/totp`, `/2fa` | Not implemented; existing `totp` column is preserved untouched |
| Captcha, anti-bot, GeoIP country checks, `switchantibot` | Not implemented; settings are ignored |
| Premium and freemium commands, Mojang session handshake, proxy premium flow | `enable_premium = true` logs a startup warning and stays disabled; `premiumUUID` column is preserved untouched |
| Pre-join dialog | Not possible in Soulshale (no play-state player before entry); post-join dialog is used |
| MySQL, MariaDB, PostgreSQL, converters, backups, `purgebannedplayers`, `debug`, update-messages, `recent` | Only SQLite is supported. A non-SQLITE backend fails to enable with a clear error instead of creating an empty SQLite database |
| Permission group providers, scoreboard/chat hooks, MySQL board columns, `nonActivedUserGroup` | Not implemented |
| `protectInventoryBeforeLogin`, `denyTabCompleteBeforeLogin` | Accepted and ignored |
| `hideChat` | Accepted; `true` logs a warning because the chat event exposes no recipient list to filter |
| Ender pearl and vehicle limbo recovery across quit/crash; old AuthMe limbo files | Not imported and not restored |
| `CUSTOM` hash algorithm class, `TWO_FACTOR` legacy hash login | Rejected as configured hash or warned and skipped as legacy hash |

See [`VERIFICATION.md`](VERIFICATION.md) for what was verified on a real Soulshale server and
what is covered only by unit tests.

## Platform differences and intentional fixes

Known Soulshale platform limits (not bugs to fix in 1.0):

- **Temporary OP removal:** Soulshale has no API to change a player's OP level, so AuthMe's
  temporary OP removal cannot be done. Protection still cancels all restricted actions and
  commands for unauthenticated operators. Admin-only difference.
- **`hideChat` and inventory blanking:** Recipient filtering and client-side inventory blanking
  need packet interception; deferred as described above.
- **Spawn priority:** `spawn_priority` is accepted; only the AuthMe spawn and the world default
  exist in native Soulshale, so no third-party spawn plugin is queried.
- **Dialog fallback:** If `show_dialog` or custom click payload parsing fails on a server build,
  the plugin logs once and uses the normal chat login/register prompts.
- **Windows folder names:** On case-insensitive filesystems (Windows), `plugins/AuthMe/` and
  `plugins/authme/` are the same directory. The first start still maps `config.yml` to
  `config.toml` and writes `MIGRATION-REPORT.txt`, but those files land beside the legacy files
  and the existing `authme.db` is used in place (logins and hash rehashes update it directly).
  The legacy `config.yml`, `commands.yml`, `spawn.yml`, `welcome.txt` and message files are not
  modified. On Linux/macOS the two folders are distinct, files are copied, and `plugins/AuthMe/`
  is left completely untouched.

Deliberate behaviour fixes relative to Java AuthMe:

1. Session validation is side-effect free; the session is consumed only after timeout/IP checks
   pass and the restore event is not cancelled.
2. `maxRegPerIp` counts the registration IP (`regip`) when present, falling back to `ip` for
   legacy rows instead of only using `lastIp`.
3. Quick-command protection applies only to unauthenticated protected players, never to already
   authenticated players.
4. `forceKickAfterRegister` never races an auto-login with the kick.
5. Failed logins do not write `lastLogin`, `lastIp` or `realName` before knowing the player is
   still online.
6. Username lookups are case-insensitive everywhere (`COLLATE NOCASE`), and new writes store the
   lowercase username plus the original `realName`.
7. Password hash comparisons use constant-time comparison; bcrypt and Argon2 use their own
   constant-time verifiers.
8. Limbo restores original flight/speed values exactly, including an intentional `0.0`.
9. Placeholder substitution is single-pass, so a player name containing `%ip%` cannot expand
   recursively.

## Commands and permissions

Aliases are separate command roots sharing one handler. Permission nodes and defaults match AuthMe's
`plugin.yml`; denials send `error.no_permission` as colored text, and player-only commands invoked
from console send `command.player_only` (or `player_only_alternative` where AuthMe does).

| Command | Purpose | Permission (default) |
| --- | --- | --- |
| `/login <password>` (`l`, `log`) | Log in | `authme.player.login` (everyone) |
| `/logout` | Log out and revoke session | `authme.player.logout` (everyone) |
| `/register <password> [confirm]` (`reg`) | Register a new account | `authme.player.register` (everyone) |
| `/unregister <password>` (`unreg`) | Delete own account | `authme.player.unregister` (everyone) |
| `/changepassword <old> <new>` (`changepass`, `cp`) | Change own password | `authme.player.changepassword` (everyone) |
| `/authme help [query]` (`help`, `hlp`, `h`, `sos`, `?`) | Command help and help files | `authme.player.*` / admin nodes |
| `/authme version` / `about` (aliases `ver`, `v`, `info`) | Show plugin version | none (built-in command, as in AuthMe) |
| `/authme reload` | Reload config, messages and spawns without unloading | `authme.admin.reload` (op) |
| `/authme register`, `unregister`, `password`, `forcelogin` | Account management | `authme.admin.register`, `unregister`, `changepassword`, `forcelogin` (op) |
| `/authme accounts`, `getip`, `lastlogin` | Account queries | `authme.admin.accounts`, `getip`, `lastlogin`, `seeotheraccounts` (op) |
| `/authme spawn`, `setspawn`, `firstspawn`, `setfirstspawn` | Spawn management and teleport | `authme.admin.spawn`, `setspawn`, `firstspawn`, `setfirstspawn` (op) |
| `/authme purge`, `purgeplayer`, `resetpos` | Data cleanup | `authme.admin.purge`, `purgeplayer`, `purgelastpos` (op) |

Other permissions used: `authme.allowchatbeforelogin` (false), `authme.allowmultipleaccounts`
(op), `authme.bypassforcesurvival` (op), `authme.player.seeownaccounts` (true),
`authme.player.protection.quickcommandsprotection` (true). Unknown or deferred subcommands are not
registered.

## Configuration

The shipped [`config.toml`](config.toml) is the complete reference with comments and defaults, which
match AuthMe. Summary by section:

| Section | Main keys and defaults |
| --- | --- |
| `[database]` | `path = "authme.db"` (inside `plugins/authme/`); `caching` accepted and ignored |
| `[restrictions]` | `allow_chat=false`, `hide_chat=false`, `allow_commands=[/login, /log, /l, /register, /reg, /email, /captcha, /2fa, /totp]`, `max_reg_per_ip=1`, `min_nickname_length=3`, `max_nickname_length=16`, `force_single_session=true`, `force_spawn_on_join=false`, `force_spawn_worlds=[world, world_nether, world_the_end]`, `save_quit_location=false`, `allow_restricted_user=false`, `allowed_restricted_users=[]`, `ban_unsafed_ip=false`, `kick_non_registered=false`, `kick_on_wrong_password=true`, `teleport_unauthed_to_spawn=false`, `allow_movement=false`, `login_timeout=30`, `register_timeout=30`, `allowed_nickname_characters="[a-zA-Z0-9_]*"`, `allowed_movement_radius=100`, `protect_inventory_before_login=true` (ignored), `deny_tab_complete_before_login=false` (ignored), `display_other_accounts=true`, `spawn_priority="authme,essentials,cmi,multiverse,default"`, `max_login_per_ip=0`, `max_join_per_ip=0`, `no_teleport=false`, `allowed_password_characters="[!-~]*"`, `force_survival_mode=false`, `unrestricted_names=[]`, `unrestricted_inventories=[]` |
| `[registration]` | `enabled=true`, `message_interval=5`, `force=true`, `type="PASSWORD"` (`EMAIL`/`TWO_FACTOR` warn and disable registration), `second_arg="CONFIRMATION"` (`NONE` supported, `EMAIL` warns), `force_kick_after_register=false`, `force_login_after_register=false`, `use_welcome_message=true`, `broadcast_welcome_message=false`, `delay_join_message=false`, `custom_join_message=""`, `remove_join_message=false`, `remove_leave_message=false`, `remove_unlogged_leave_message=false`, `apply_blind_effect=false`, `prevent_other_case=true`, `post_join_dialog=true`, `dialog_show_body=true`, `dialog_stack_buttons_vertically=false` |
| `[limbo]` | `persistence=true`, `restore_allow_flight="RESTORE"`, `restore_fly_speed="RESTORE_NO_ZERO"`, `restore_walk_speed="RESTORE_NO_ZERO"`, `recreate_ender_pearls=true` (accepted, ignored) |
| `[sessions]` | `enabled=false`, `timeout_minutes=10` |
| `[security]` | `password_hash="SHA256"`, `legacy_hashes=[...]` (AuthMe defaults), `min_password_length=5`, `max_password_length=30`, `unsafe_passwords=[...]`, `pbkdf2_rounds=10000`, `double_md5_salt_length=8`, `bcrypt_log2_rounds=12` |
| `[security.tempban]` | `enable=false`, `max_login_tries=10`, `tempban_length_minutes=480`, `minutes_before_counter_reset=480`, `custom_command=""` |
| `[messages]` | `language="en"`, `per_player_locale=true` |
| `[protection.quick_commands]` | `deny_before_ms=1000` |
| `[hooks]` | `use_essentials_motd=false` (accepted), `on_join=[]`, `on_login=[]`, `on_session_login=[]`, `on_first_login=[]`, `on_register=[]`, `on_unregister=[]`, `on_logout=[]`; entries are `{ command, executor = "PLAYER" \| "CONSOLE", delay = 0, if_accounts_at_least, if_accounts_less_than }` or a bare command string |
| `[deferred]` | `backend="SQLITE"` (anything else fails enable), `enable_premium=false` (`true` warns and is ignored), plus deferred tables `[deferred.email]`, `[deferred.totp]`, `[deferred.captcha]`, `[deferred.antibot]`, `[deferred.geoip]` preserved for reporting |

Messages: `plugins/authme/messages/messages_<locale>.yml` and `help_<locale>.yml` override the
embedded AuthMe files. Missing files are written lazily so admins can customize them. Lookup order:
the player's locale file (data folder then embedded), the server `messages.language` file, then
embedded English. `%nl%` splits chat lines; `%placeholder%` tags follow AuthMe.

`/authme reload` re-reads `config.toml`, messages and `spawn.yml`; an invalid file keeps the old
settings and reports an error without unloading the plugin. Database path and backend changes
require a restart (the old database stays open).

## Migrating from Java AuthMeReloaded

1. Stop the server.
2. Back up `plugins/AuthMe/`.
3. Put `authme-<version>.soul` in `plugins/` and keep the old `plugins/AuthMe/` folder in place
   alongside `plugins/authme/` (the plugin searches the sibling `plugins/AuthMe/`).
4. Start the server once with no `plugins/authme/config.toml`. On first load the plugin:
   - parses `plugins/AuthMe/config.yml` with the AuthMe key paths and writes
     `plugins/authme/config.toml`;
   - writes `plugins/authme/MIGRATION-REPORT.txt` listing unmapped keys and enabled deferred
     features (premium, email, captcha, TOTP, anti-bot, GeoIP, unsupported backends);
   - copies the SQLite database named after `DataSource.mySQLDatabase` (default `authme.db`),
     `spawn.yml`, `welcome.txt` and `messages/*.yml` into `plugins/authme/` when the destination
     does not already exist;
   - never modifies or deletes anything under `plugins/AuthMe/`.
5. Check `MIGRATION-REPORT.txt` and review `plugins/authme/config.toml`. Existing accounts keep
   working with their stored hashes: the configured hash and the listed `legacy_hashes` are
   verified in order, and a legacy hash match is rewritten with the configured algorithm after a
   successful login.
6. Start playing, then remove `plugins/AuthMe/` when you are satisfied. Once
   `plugins/authme/config.toml` exists, the old folder is ignored on later starts.

Notes:

- If `config.yml` selects MySQL, MariaDB or PostgreSQL (`DataSource.backend`), the plugin fails
  to enable with a clear error and does not create an empty SQLite database. Switch the legacy
  backend to SQLite or migrate the data separately before moving over.
- `config.yml` key mapping examples: `settings.restrictions.maxRegPerIp` ->
  `restrictions.max_reg_per_ip`, `settings.registration.type` -> `registration.type`,
  `limbo.persistence.type` -> `limbo.persistence` (boolean), `settings.sessions.timeout` ->
  `sessions.timeout_minutes`, `settings.security.passwordHash` -> `security.password_hash`,
  `Protection.quickCommands.denyCommandsBeforeMilliseconds` ->
  `protection.quick_commands.deny_before_ms`, `settings.enablePremium` ->
  `deferred.enable_premium`.
- The SQLite table schema (`authme`) and columns are kept exactly; missing newer columns are
  added to the copied database on open.
- Email, TOTP, captcha, anti-bot, GeoIP and premium settings are reported in
  `MIGRATION-REPORT.txt` and are not active in 1.0. The `totp` and `premiumUUID` columns are
  preserved untouched.
- Old AuthMe limbo files are not imported.
- On Windows, `plugins/AuthMe/` and `plugins/authme/` resolve to the same folder: migration
  writes `config.toml` and `MIGRATION-REPORT.txt` beside the legacy files and continues using the
  legacy `authme.db` in place. Keep a backup (`plugins/AuthMe/` step 2) before starting;
  the legacy configuration, message and spawn files themselves are not modified.

## Build and package

Requires Rust 1.99.0 (see `rust-toolchain.toml`).

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny check
```

Release targets and packaged library names:

| Target | Library |
| --- | --- |
| `x86_64-unknown-linux-gnu` (glibc 2.28 via cargo-zigbuild) | `libsoulshale_authmereloaded.so` |
| `aarch64-unknown-linux-gnu` (glibc 2.28 via cargo-zigbuild) | `libsoulshale_authmereloaded.so` |
| `x86_64-pc-windows-msvc` (static CRT) | `soulshale_authmereloaded.dll` |
| `x86_64-apple-darwin` | `libsoulshale_authmereloaded.dylib` |
| `aarch64-apple-darwin` | `libsoulshale_authmereloaded.dylib` |

Package with the Python 3 standard library only:

```sh
python scripts/package.py                 # all five targets from target/<triple>/release
python scripts/package.py --built         # current host target only (local build)
python scripts/package.py --native-dir <dir> --allow-missing-targets   # partial local package
python scripts/package.py --dry-run       # validate inputs, write nothing
python scripts/package.py --help
```

`scripts/package.py` reads the version from `plugin.toml` (fail if `--version` disagrees), writes
the deterministically ordered archive `dist/authme-<version>.soul` containing `plugin.toml`,
`LICENSE`, `NOTICE` and `native/<triple>/<library>`, checks zip integrity, required entries and
the archived version, and prints the output path, size and SHA-256. Missing targets fail unless
`--allow-missing-targets` or `--built` is passed; a package with no native library is never built.

Pushing a `v<version>` tag runs `.github/workflows/release.yml`: checks the crate, builds all
five targets (bundled SQLite included), assembles `authme-<version>.soul`, and publishes it with
`SHA256SUMS`. The tag must match the version in `plugin.toml`.

## Verification

- `VERIFICATION.md` records the gates, environment and real-server scenario results, and lists
  which behaviours are unit-tested only. Real-server checks are marked "pending final integration
  run" until the integration owner runs them.
- `docker/verify.py` runs the real-server scenarios (fresh server, restart persistence, legacy
  migration, admin commands/permissions, reload) against a packaged `.soul` using either Docker
  or a local server binary and loadbot. See [`docker/README.md`](docker/README.md).

## License and attribution

GPL-3.0-or-later. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

This project is an independent rewrite of AuthMeReloaded
(https://github.com/AuthMe/AuthMeReloaded) and reuses its message and help resources
(`assets/messages/`), `welcome.txt` and `spawn.yml`, which remain under GPLv3. Soulshale is
Copyright 2026 Hannes Thöne, licensed under Apache-2.0. Minecraft is a trademark of Mojang AB;
this project is not an official Minecraft product and is not affiliated with or endorsed by
Mojang or Microsoft.
