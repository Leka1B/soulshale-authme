#![allow(
    clippy::unnecessary_wraps,
    reason = "command handlers share the SDK Result<i32> signature"
)]

use soulshale_plugin::prelude::*;
use soulshale_plugin::{ArgType, Invocation};
use std::sync::Arc;

use crate::model::{StoredLocation, now_ms, perm};
use crate::runtime::{self, Shared};
use crate::store;

use super::{permission_usage, usage_handler};
use crate::commands::{
    Cmd, arg, literal, name_of, require_any_permission, require_permission, respond, respond_plain,
    run_async, sender_player, suggest_players, with_shared,
};

// ---------------------------------------------------------------------------
// purge / purgeplayer / resetpos

pub(super) fn purge_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        permission_usage(shared, inv, "authme.purge", perm::ADMIN_PURGE)
    });
    let days = with_shared(arg("days", ArgType::Word), shared, |shared, inv| {
        handle_purge(shared, inv)
    });
    root.then(days)
}

fn handle_purge(shared: &Arc<Shared>, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if !require_permission(shared, sender, perm::ADMIN_PURGE) {
        return Ok(0);
    }
    let Some(days_text) = inv.string("days").map(str::trim) else {
        usage_handler(shared, sender, "authme.purge");
        return Ok(0);
    };
    let Ok(days) = days_text.parse::<i64>() else {
        runtime::reply(shared, sender, "command.failed_to_parse", &[]);
        return Ok(0);
    };
    let threshold = now_ms().saturating_sub(days.max(0).saturating_mul(86_400_000));
    let shared = Arc::clone(shared);
    run_async(Arc::clone(&shared), sender, move || {
        let result = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::purge_before(&conn, threshold)
        };
        match result {
            Ok(0) => respond_plain(sender, "No players to purge".to_owned()),
            Ok(count) => {
                log::info!(
                    "Deleted {count} user accounts, which were not logged in for longer than {days} days"
                );
                respond_plain(sender, "Database has been purged successfully".to_owned());
            }
            Err(error) => {
                log::warn!("failed to purge inactive accounts: {error}");
                respond(&shared, sender, "error.unexpected_error");
            }
        }
    });
    Ok(0)
}

pub(super) fn purge_player_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        permission_usage(shared, inv, "authme.purgeplayer", perm::ADMIN_PURGE_PLAYER)
    });
    let options = with_shared(arg("options", ArgType::Word), shared, |shared, inv| {
        handle_purge_player(shared, inv)
    });
    let player = with_shared(arg("player", ArgType::Word), shared, |shared, inv| {
        permission_usage(shared, inv, "authme.purgeplayer", perm::ADMIN_PURGE_PLAYER)
    });
    root.then(suggest_players(player, shared).then(options))
}

fn handle_purge_player(shared: &Arc<Shared>, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if !require_permission(shared, sender, perm::ADMIN_PURGE_PLAYER) {
        return Ok(0);
    }
    let Some(player_name) = inv
        .string("player")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        usage_handler(shared, sender, "authme.purgeplayer");
        return Ok(0);
    };
    let force = inv
        .string("options")
        .is_some_and(|options| options.trim().eq_ignore_ascii_case("force"));
    let player_name = player_name.to_owned();
    let shared = Arc::clone(shared);
    run_async(Arc::clone(&shared), sender, move || {
        let exists = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::exists(&conn, &player_name)
        };
        match exists {
            Ok(false) if !force => {
                respond_plain(
                    sender,
                    format!(
                        "This player is still registered! Are you sure you want to proceed? \
                         Use '/authme purgeplayer {player_name} force' to run the command anyway"
                    ),
                );
                return;
            }
            Err(error) => {
                log::warn!("failed to check account presence for {player_name}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
            Ok(_) => {}
        }
        let removed = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::delete_auth(&conn, &player_name)
        };
        match removed {
            Ok(_) => respond_plain(sender, format!("Purged data for player {player_name}")),
            Err(error) => {
                log::warn!("failed to purge player {player_name}: {error}");
                respond(&shared, sender, "error.unexpected_error");
            }
        }
    });
    Ok(0)
}

pub(super) fn reset_pos_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        handle_reset_pos(shared, inv, None)
    });
    let player = with_shared(arg("player", ArgType::Word), shared, |shared, inv| {
        let name = inv
            .string("player")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        handle_reset_pos(shared, inv, name)
    });
    root.then(suggest_players(player, shared))
}

fn handle_reset_pos(
    shared: &Arc<Shared>,
    inv: &Invocation<'_>,
    player_arg: Option<String>,
) -> Result<i32> {
    let sender = inv.sender();
    if !require_any_permission(
        shared,
        sender,
        &[perm::ADMIN_PURGE_LAST_POS, perm::ADMIN_RESET_POS],
    ) {
        return Ok(0);
    }
    let target = player_arg.unwrap_or_else(|| match sender_player(sender) {
        Some(id) => name_of(shared, id.uuid()).unwrap_or_else(|| "CONSOLE".to_owned()),
        None => "CONSOLE".to_owned(),
    });
    let shared = Arc::clone(shared);
    run_async(Arc::clone(&shared), sender, move || {
        if target == "*" {
            let result = {
                let conn = shared
                    .db
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                store::reset_positions(&conn)
            };
            match result {
                Ok(_) => respond_plain(
                    sender,
                    "All players last position locations are now reset".to_owned(),
                ),
                Err(error) => {
                    log::warn!("failed to reset all positions: {error}");
                    respond(&shared, sender, "error.unexpected_error");
                }
            }
            return;
        }
        let exists = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::exists(&conn, &target)
        };
        match exists {
            Ok(false) => {
                respond(&shared, sender, "error.unregistered_user");
                return;
            }
            Err(error) => {
                log::warn!("failed to check account presence for {target}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
            Ok(true) => {}
        }
        let result = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::update_quit_loc(&conn, &target, &StoredLocation::default())
        };
        match result {
            Ok(()) => respond_plain(
                sender,
                format!("{target}'s last position location is now reset"),
            ),
            Err(error) => {
                log::warn!("failed to reset position for {target}: {error}");
                respond(&shared, sender, "error.unexpected_error");
            }
        }
    });
    Ok(0)
}

// ---------------------------------------------------------------------------
// reload / version

pub(super) fn reload_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    with_shared(literal(label), shared, |shared, inv| {
        let sender = inv.sender();
        if !require_permission(shared, sender, perm::ADMIN_RELOAD) {
            return Ok(0);
        }
        match runtime::reload(shared) {
            Ok(()) => runtime::reply(shared, sender, "misc.reload", &[]),
            Err(runtime::ReloadError::DbTypeChange) => {
                runtime::reply(shared, sender, "admin.reload.db_type_change", &[]);
                runtime::reply(shared, sender, "admin.reload.error", &[]);
            }
            Err(error @ runtime::ReloadError::Other(_)) => {
                log::warn!("reload failed: {error}");
                runtime::reply(shared, sender, "admin.reload.error", &[]);
            }
        }
        Ok(0)
    })
}

pub(super) fn version_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    with_shared(literal(label), shared, |shared, inv| {
        let sender = inv.sender();
        if !require_permission(shared, sender, perm::ADMIN_ABOUT) {
            return Ok(0);
        }
        let version = env!("CARGO_PKG_VERSION");
        let lines = vec![
            Text::mini("<gold>==========[ AuthMeReloaded ABOUT ]=========="),
            Text::mini(&format!(
                "<yellow>Version: <white>AuthMeReloaded v{}",
                crate::commands::help::escape_for_markup(version)
            )),
            Text::mini("<yellow>Authors: <white>AuthMe-Team"),
            Text::mini("<yellow>Website: <white>https://github.com/AuthMe/AuthMeReloaded"),
            Text::mini("<yellow>License: <white>GNU General Public License v3"),
            Text::mini(
                "<gray>AuthMeReloaded is a native Rust rewrite of the AuthMeReloaded plugin.",
            ),
            Text::mini("<gold>=========================================="),
        ];
        runtime::reply_lines(sender, &lines);
        Ok(0)
    })
}
