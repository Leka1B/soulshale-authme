# AuthMeReloaded for Soulshale

A native Rust rewrite of [AuthMeReloaded](https://github.com/AuthMe/AuthMeReloaded) core
authentication for the Soulshale server, keeping AuthMe's SQLite schema, password hash formats and
message files.

Status: under construction (Wave 0 foundation). This README is finalized with the full
supported/deferred table, migration instructions and verification pointers when the rewrite lands.

## Build

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    python scripts/package.py

## Licensing

GPL-3.0-or-later; see LICENSE and NOTICE. Message/help resources and `welcome.txt`/`spawn.yml`
come from AuthMeReloaded (GPLv3).
