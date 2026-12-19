# Verification record: soulshale-AuthMeReloaded 1.0.0

Integration gates and real-server verification for the 1.0.0 plugin, run on the merged `main`
branch after all slices (Wave 1: storage/hash, config/messages, auth core; Wave 2: runtime/events,
commands, verification assets).

## Environment

- Host: Windows 11 x64 (10.0.22631), Python 3.12 (`tomllib` available, standard library only),
  Rust 1.99.0 toolchain, MSVC linker 14.40.
- Target server: Soulshale `0.1.0-beta.34`, Minecraft 26.4, commit `1f4a9ef`, offline test mode
  (`SOULSHALE_PROFILE=vanilla`, `SOULSHALE_ONLINE_MODE=false`), local Windows binary
  `_verify-soulshale/server/soulshale-0.1.0-beta.34-mc26.4-windows-x86_64/soulshale.exe`.
- Headless client: `_verify-soulshale/loadbot-target/release/loadbot.exe`.
- Plugin manifest: id `authme`, version `1.0.0`, library `soulshale_authmereloaded`, plugin API
  `1.3` (server ABI minor 3; `show_dialog` requires 1.2, `PLAYER_CUSTOM_CLICK` requires 1.1),
  `threading = "concurrent"`, `sleep-safe = true`.
- Docker daemon was not running on this host, so real-server scenarios were run in `local` mode
  (`docker/verify.py ... --mode local`). The Docker mode of the same script uses the same harness
  against `thoenehannes/soulshale:0.1.0-beta.34-mc26.4` and was not executed here.
- Legacy fixtures: `tests/fixtures/legacy/AuthMe/` (`config.yml`, `authme.db`, `spawn.yml`,
  `spawn-firstspawn.yml`, `welcome.txt`, `messages/messages_en.yml`, `commands.yml`) and
  `tests/fixtures/hashes.json` (33 algorithms; SHA256/BCRYPT/MD5 vectors for `password`).

## Static gates (final run after last edit)

| Gate | Command | Result |
| --- | --- | --- |
| Formatting | `cargo fmt --check` | passed |
| Lints | `cargo clippy --locked --all-targets -- -D warnings` | passed |
| Unit and fixture tests | `cargo test --locked` | passed: 106 tests, 0 failed (32 + 49 + 4 + 15 + 6 across 5 test binaries) |
| Dependency policy (bans, licenses, sources) | `cargo deny check bans licenses sources` | passed (`bans ok, licenses ok, sources ok`; duplicate-version warnings only) |
| Dependency policy (advisories) | `cargo deny --config <temp copy with db-path> check advisories` | passed (`advisories ok`) against the local RustSec clone after upgrading `rusqlite` 0.32.1 -> 0.41.1 / `libsqlite3-sys` 0.30.1 -> 0.39.1 (fixed RUSTSEC-2026-0459, bundled SQLite < 3.54.0). Plain `cargo deny check` could not fetch the remote advisory DB from this host (`Recv failure: Connection was reset`), so advisories were checked offline against the cached DB. |
| Release build (local host) | `cargo build --release --locked --target x86_64-pc-windows-msvc` | passed |
| Package (local host target) | `python scripts/package.py --built` | passed; `dist/authme-1.0.0.soul` (Windows target only; the five-target release archive is built by CI and was not built locally) |

## Packaging and verification-asset checks

| Check | Command | Result |
| --- | --- | --- |
| Python syntax | `python -m py_compile scripts/package.py docker/verify.py` | passed |
| Package help / verify help | `python scripts/package.py --help`; `python docker/verify.py --help` | passed |
| Package determinism (2C scratch artifacts) | `python scripts/package.py --native-dir .pkgtest/native --allow-missing-targets --output-dir .pkgtest/out` twice | passed; identical SHA-256, fixed timestamps, `testzip` clean |
| Package failure modes (2C) | missing target / version mismatch / empty package | all exited non-zero with clear errors |
| Final archive integrity | `zipfile.ZipFile('dist/authme-1.0.0.soul').testzip()` | `None` (clean) |

Final release archive record (local Windows target build):

- Archive path: `dist/authme-1.0.0.soul`
- Size: 2,416,763 bytes
- SHA-256: `7b18e9f10865159f8d4c0fffca62d59d82452306e0a5012c3cf9e028acc59f34`
- Contents: `plugin.toml` (355 B), `LICENSE` (35,149 B), `NOTICE` (855 B),
  `native/x86_64-pc-windows-msvc/soulshale_authmereloaded.dll` (5,823,488 B)
- Zip integrity: `testzip()` returned `None`
- Server log (`docker/work/logs/fresh-1-server.log`): `[09:20:34] Loading plugin authme 1.0.0`,
  `[09:20:35] Enabled plugin authme 1.0.0`, `[09:21:34] Disabling plugin authme`

## Real-server scenarios (final package)

Command: `python docker/verify.py all --mode local --package dist/authme-1.0.0.soul`
Logs: `docker/work/logs/`. Total run time: 251 s. Result: **84 checks passed, 0 failed**.

| Scenario | What it covered | Checks | Result |
| --- | --- | --- | --- |
| Fresh server | plugin loads/enables, default config generated, quick-command window kick, new-player register prompt without dialog fallback warning, command/chat protection, registration auto-login, logout, wrong-password rejection, login, session resume after restart, logout revokes session | 18 | passed |
| Restart persistence | accounts, sessions, quit location, spawn/first spawn (`spawn.yml`) survive stop/start, spawn command accepted | 15 | passed |
| Legacy migration | fixture DB SHA256/BCRYPT/MD5 rows for `password`, plugin loads migrated data, `config.toml` + `MIGRATION-REPORT.txt` written, DB/spawn/welcome/messages copied, mapped sessions/restrictions/registration/security/messages/quick-commands, SHA256/MD5/BCRYPT logins, MD5/BCRYPT rehashed to `$SHA$` (SHA256) | 29 | passed |
| Admin commands and permissions | unauthenticated and non-op denials, op `version`/`accounts`/`setspawn`/`reload`/`lastlogin`, single console player-only message, `spawn.yml` creation | 12 | passed |
| Reload | `config.toml` and edited message file take effect after console reload, malformed reload reports an error and keeps previous settings | 10 | passed |

Migration note: on this Windows host `plugins/AuthMe` and `plugins/authme` are the same directory
(case-insensitive filesystem). The scenario verifies the legacy `config.yml`, `commands.yml`,
`spawn.yml`, `welcome.txt` and message files are unchanged, while the plugin writes
`config.toml`/`MIGRATION-REPORT.txt` beside them and operates on the legacy `authme.db` in place.
On Linux/macOS the folders are distinct; the scenario then asserts the whole legacy folder is
byte-identical after migration. This platform difference is documented in `README.md`.

## Unit-tested only vs real-server tested

`docker/verify.py` drives players through loadbot chat commands and assertions on server logs,
bot system chat and plugin files. It does not click dialog buttons, open inventories or exercise
every protection event. Coverage is:

| Area | Coverage | Real-server status |
| --- | --- | --- |
| Post-join `show_dialog` SNBT | `dialog.rs` unit tests cover payload parsing/escaping, `dialog_show_body` omitting the body, `dialog_stack_buttons_vertically` -> `columns:1/2`, localized `dialog.login.*`/`dialog.register.*` titles, labels and button text, and input max lengths; `show_dialog` returned no error and no fallback warning appeared in any scenario log (fallback chat prompt is also sent by the limbo repeating-prompt task) | `show_dialog` call accepted; dialog rendering and button clicks not driven by loadbot |
| `PLAYER_CUSTOM_CLICK` payload parsing and login/register handling | Unit tests in `dialog.rs` (escaped quotes, single quotes, numbers, nested values, malformed SNBT) | not driven end to end |
| Chat prompt fallback when `show_dialog` fails | Fallback branch in `dialog.rs`/`events.rs`; warning path unit-observable only | chat prompts observed on real server; failure-injection fallback not triggered |
| Full protection event matrix (block, inventory, item, combat, food/air, teleport causes, respawn) | Unit tests plus targeted checks | chat/command/movement spot checks only in fresh scenario |
| Message catalog fallback, locales, legacy colors, single-pass placeholders, plain-text console output, help files | Unit tests on rendered components and plain text | edited-message reload checked; console replies observed as plain text; component rendering not asserted in bot scenario |
| All 33 hash algorithms and corrupted-hash negatives | `tests/hash_compat.rs` with `tests/fixtures/hashes.json` | SHA256, MD5, BCRYPT exercised in migration scenario |
| Config mapping edge cases, invalid config/reload errors, tempban counters, hook conditions | Unit tests (`tests/config_messages.rs`, `tests/auth_core.rs`) | one valid and one malformed reload checked |
| Rejected hashes (`CUSTOM`, `TWO_FACTOR`), non-SQLITE backend refusal | Unit tests (`tests/hash_compat.rs`, `tests/config_messages.rs`, `src/settings.rs`) | not triggered on real server |
| Limbo persistence create/restore/delete and crash recovery | Unit tests | join/logout limbo behavior exercised; `limbo.json` contents not asserted |
| Spawn priority and teleport policy edge cases | Unit tests | spawn/setspawn/firstspawn persistence and `/authme spawn` checked |
| Helper commands (`purge`, `purgeplayer`, `resetpos`, admin `register`, `unregister`, `password`, `forcelogin`, `getip`, `help`) | Unit tests in `tests/commands.rs` | admin scenario checks `version`, `accounts`, `setspawn`, `reload`, `lastlogin`; remaining helpers unit-tested only |
| Other release targets (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`) | `.github/workflows/release.yml` matrix | not built locally |

## Known limits and not run

- Docker daemon unavailable on the verification host; scenarios ran with the local Windows server
  binary. Docker mode of `docker/verify.py` and the Docker image were not executed here.
- Only the Windows x86_64 release library was built and packaged locally; the full five-target
  `.soul` archive and GitHub release jobs were not run.
- Remote RustSec advisory fetch was blocked by network; advisories were checked offline against
  the cached DB (`advisories ok`), and bans/licenses/sources passed normally.
- Java AuthMe / Paper side-by-side parity, a real GUI Minecraft client, and `soulshale plugin
  reload authme` hot reload are outside the 1.0 gates and were not run.
- MySQL/MariaDB/PostgreSQL backends, email, TOTP, captcha, premium and other deferred features
  are intentionally absent; see `README.md` and `MIGRATION-REPORT.txt`.
