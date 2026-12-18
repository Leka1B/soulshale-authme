# Verification record: soulshale-AuthMeReloaded 1.0.0

This file records the integration gates and real-server verification for the plugin. Slice 2C
owns the verification assets and this record; the integration owner runs the final gates after
the runtime and command slices merge and fills in the result rows below.

## Environment

- Worktree: `C:/projects/soulplugins/.authme-worktrees/2c`, branch `slice/verification-assets`,
  base commit `6be3349` (Wave 0 foundation).
- Host: Windows 11 x64 (10.0.22631), Python 3.12.6 (`tomllib` available, standard library only).
- Target server: Soulshale `0.1.0-beta.34`, Minecraft 26.4, commit `1f4a9ef`, offline
  test mode (`SOULSHALE_PROFILE=vanilla`, `SOULSHALE_ONLINE_MODE=false`).
- Plugin manifest: id `authme`, version `1.0.0`, library `soulshale_authmereloaded`, plugin API
  `1.3` (server ABI minor 3; `show_dialog` requires 1.2, `PLAYER_CUSTOM_CLICK` requires 1.1),
  `threading = "concurrent"`, `sleep-safe = true`.
- Docker reference: image `thoenehannes/soulshale:0.1.0-beta.34-mc26.4`; local reference
  binary `_verify-soulshale/server/soulshale-0.1.0-beta.34-mc26.4-windows-x86_64/soulshale.exe`;
  headless client `_verify-soulshale/loadbot-target/release/loadbot.exe`.
- Legacy fixtures: `tests/fixtures/legacy/AuthMe/` (`config.yml`, `authme.db`, `spawn.yml`,
  `spawn-firstspawn.yml`, `welcome.txt`, `messages/messages_en.yml`, `commands.yml`),
  `tests/fixtures/authme_legacy.db`, `tests/fixtures/authme_schema.sql` and
  `tests/fixtures/hashes.json` (33 algorithms; SHA256/BCRYPT/MD5 vectors for `password`).

## Static gates

Run after all slices merge into the integration branch. Statuses are honest: nothing in this
table was run in slice 2C because the runtime and command slices are not in this worktree.

| Gate | Command | Status |
| --- | --- | --- |
| Formatting | `cargo fmt --check` | pending final integration run |
| Lints | `cargo clippy --locked --all-targets -- -D warnings` | pending final integration run |
| Unit and fixture tests | `cargo test --locked` | pending final integration run |
| Dependency policy | `cargo deny --locked --all-features check` | pending final integration run |
| Release build (local host) | `cargo build --release --locked --target x86_64-pc-windows-msvc` | pending final integration run |
| Package | `python scripts/package.py --built` (or full five-target package) | pending final integration run |

## Packaging and verification-asset checks run in slice 2C

These were run against the scripts in this worktree on 2026-12-19:

| Check | Command | Result |
| --- | --- | --- |
| Python syntax | `python -m py_compile scripts/package.py docker/verify.py` | passed |
| Package help | `python scripts/package.py --help` | passed |
| Verify script help / no-args | `python docker/verify.py --help`; `python docker/verify.py` | passed (prints help, exits 0) |
| Package dry run with fake native artifact | `python scripts/package.py --native-dir .pkgtest/native --allow-missing-targets --dry-run` | passed (listed entries, wrote nothing) |
| Package build with fake native artifact | `python scripts/package.py --native-dir .pkgtest/native --allow-missing-targets --output-dir .pkgtest/out` (then again to `out2`) | passed; archive contained `plugin.toml`, `LICENSE`, `NOTICE`, `native/x86_64-unknown-linux-gnu/libsoulshale_authmereloaded.so`; `testzip` clean; deterministic entries `(1980, 1, 1, 0, 0, 0)`, mode `0644`; identical SHA-256 `71f2c0270d04511113f1f202f3d082c44a8aadbd81e9b6c97a48d8ab0328c9b5` across runs |
| Missing target fails by default | `python scripts/package.py --native-dir .pkgtest/native --output-dir .pkgtest/out3` | exited 1 listing missing targets |
| Version mismatch fails | `python scripts/package.py --version 9.9.9 --dry-run --native-dir .pkgtest/native --allow-missing-targets` | exited 1 (`9.9.9` != `1.0.0`) |
| Empty package refused | `--built` with no host artifact | exited 1 (`no native libraries found`) |

The fake native artifact was a 7-byte scratch file in a temporary directory removed after the
test; no real `.soul` package was built or loaded into a server in this slice. The
`authme-1.0.0.soul` SHA-256 and size for the real release belong in the final integration run
section below.

## Real-server scenarios

Run against the final packaged `.soul` using `docker/verify.py` (see `docker/README.md`). All
rows are pending until the integration owner runs them. Fill in the exact archive SHA-256,
server log references and pass/fail notes.

| Scenario | What it covers | Command | Status |
| --- | --- | --- | --- |
| Fresh server | plugin loads/enables, default config generated, new-player register prompt, quick-command window, command/chat protection, registration auto-login, logout, wrong password, login, session resume after restart, logout revokes session | `python docker/verify.py fresh` | pending final integration run |
| Restart persistence | accounts, sessions, quit location, spawn and first spawn (`spawn.yml`) survive stop/start | `python docker/verify.py restart` | pending final integration run |
| Legacy migration | copy `tests/fixtures/legacy/AuthMe/`, migration report, mapped config values, copied DB/spawn/welcome/messages, SHA256/BCRYPT/MD5 accounts log in, MD5 rehashed to configured SHA256, legacy folder untouched | `python docker/verify.py migration` | pending final integration run |
| Admin commands and permissions | unauthenticated and non-op denials, op `version`/`accounts`/`setspawn`/`reload`/`lastlogin`, console player-only message | `python docker/verify.py admin` | pending final integration run |
| Reload | edits to `config.toml` and `messages_en.yml` take effect via console reload, malformed reload keeps old settings and reports an error | `python docker/verify.py reload` | pending final integration run |
| Release archive | full five-target `authme-1.0.0.soul` accepted by the target server | `python scripts/package.py` | pending final integration run |

Final release archive record (to fill in):

- Archive path:
- Size:
- SHA-256:
- Zip integrity:
- Server log: `Loading plugin authme 1.0.0` / `Enabled plugin authme 1.0.0` / stop line:

## Unit-tested only vs real-server tested

The following are expected to be covered by unit/fixture tests and are not driven end to end by
`docker/verify.py` (loadbot sends chat commands and reads system/chat text, not raw client
inventory or dialog clicks):

| Area | Expected coverage | Real-server status |
| --- | --- | --- |
| Post-join dialog payload (`show_dialog` SNBT) and `PLAYER_CUSTOM_CLICK` parsing | Unit tests around build/parse plus fake host | pending final integration run (check server log for fallback warnings) |
| Chat prompt fallback when `show_dialog` fails | Unit tests | pending final integration run |
| Full protection event matrix (block, inventory, item, combat, food/air, teleport causes, respawn) | Unit tests with fake host plus targeted checks | only chat/command protection spot checked by `verify.py` |
| Message catalog fallback, locales, legacy colors, single-pass placeholders, help files | Unit tests on rendered components plus migration copy check | component rendering not asserted in bot scenario |
| All 33 hash algorithms and corrupted hash negatives | `tests/hash_compat.rs` with `tests/fixtures/hashes.json` | only SHA256, MD5 and BCRYPT accounts exercised in migration scenario |
| Config mapping edge cases, invalid config/reload errors, tempban counters, hook conditions | Unit tests | one reload edit and malformed reload checked in reload scenario |
| Limbo persistence file create/restore/delete and crash recovery | Unit tests | join/logout limbo behavior exercised indirectly; `limbo.json` contents not asserted |
| Spawn priority and teleport policy edge cases (sentinel quit location, same-position skip, dead player) | Unit tests | basic spawn/setspawn/firstspawn persistence checked |
| `CUSTOM` / `TWO_FACTOR` rejection and deferred feature warnings | Unit tests and startup log checks | pending final integration run |
| Hot plugin reload (`soulshale plugin reload authme`) | Not part of the 1.0 gates | not run |
| Other release targets (`aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`) | CI release workflow matrix | not built locally |

## Known limits and not run

- Java AuthMe / Paper side-by-side parity was not run; intentional differences are documented in
  `README.md` (temporary OP removal not possible, `hideChat` and inventory blanking deferred,
  single-pass placeholders, side-effect-free session validation, `regip` accounting, and others).
- Real GUI Minecraft client checks (dialog rendering, inventory blanking, visual colors) are not
  part of the scripted verification.
- The three non-host release targets and the GitHub `package`/`publish` jobs were not run
  locally; `.github/workflows/release.yml` builds all five targets and requires all five before
  publishing.
- MySQL/MariaDB/PostgreSQL backends are deferred; a non-SQLITE config is expected to fail
  enable with a clear error, checked by unit/config tests (real-server refusal pending final
  integration run).
