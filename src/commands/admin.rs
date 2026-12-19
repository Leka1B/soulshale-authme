//! `/authme` admin commands and the `/authme` root command.
#![allow(
    clippy::unnecessary_wraps,
    reason = "command handlers share the SDK Result<i32> signature"
)]

pub mod account;
pub mod maintenance;
pub mod spawn;

use soulshale_plugin::prelude::*;
use soulshale_plugin::{ArgType, Invocation, Sender};
use std::sync::Arc;

use crate::runtime::Shared;
use crate::settings::Settings;

use super::name_of;
use super::{Cmd, arg, literal, require_permission, sender_player, with_shared};

/// The `/authme` root command with every in-scope admin subcommand.
pub fn authme_tree(shared: &Arc<Shared>) -> Cmd {
    let mut root = with_shared(literal("authme"), shared, |_shared, inv| {
        super::help::show_authme_root(inv.sender());
        Ok(0)
    });
    for label in ["register", "reg", "r"] {
        root = root.then(account::register_tree(label, shared));
    }
    for label in ["unregister", "unreg", "unr"] {
        root = root.then(account::unregister_tree(label, shared));
    }
    for label in ["forcelogin", "login"] {
        root = root.then(account::force_login_tree(label, shared));
    }
    for label in ["password", "changepassword", "changepass", "cp"] {
        root = root.then(account::password_tree(label, shared));
    }
    for label in ["lastlogin", "ll"] {
        root = root.then(account::last_login_tree(label, shared));
    }
    for label in ["accounts", "account"] {
        root = root.then(account::accounts_tree(label, shared));
    }
    for label in ["getip", "ip"] {
        root = root.then(account::get_ip_tree(label, shared));
    }
    for label in ["spawn", "home"] {
        root = root.then(spawn::spawn_tree(label, shared, spawn::SpawnKind::Spawn));
    }
    for label in ["setspawn", "chgspawn"] {
        root = root.then(spawn::set_spawn_tree(
            label,
            shared,
            spawn::SpawnKind::Spawn,
        ));
    }
    for label in ["firstspawn", "firsthome"] {
        root = root.then(spawn::spawn_tree(label, shared, spawn::SpawnKind::First));
    }
    for label in ["setfirstspawn", "chgfirstspawn"] {
        root = root.then(spawn::set_spawn_tree(
            label,
            shared,
            spawn::SpawnKind::First,
        ));
    }
    for label in ["purge", "delete"] {
        root = root.then(maintenance::purge_tree(label, shared));
    }
    root = root.then(maintenance::purge_player_tree("purgeplayer", shared));
    for label in [
        "resetpos",
        "purgelastposition",
        "purgelastpos",
        "resetposition",
        "resetlastposition",
        "resetlastpos",
    ] {
        root = root.then(maintenance::reset_pos_tree(label, shared));
    }
    for label in ["reload", "rld"] {
        root = root.then(maintenance::reload_tree(label, shared));
    }
    for label in ["version", "ver", "v", "about", "info"] {
        root = root.then(maintenance::version_tree(label, shared));
    }
    for label in ["help", "hlp", "h", "sos", "?"] {
        root = root.then(super::help::authme_help_tree(label, shared));
    }
    let unknown = with_shared(
        arg("unknown", ArgType::GreedyString),
        shared,
        |shared, inv| {
            let text = inv.string("unknown").unwrap_or_default();
            let first = text.split_whitespace().next().unwrap_or("");
            super::help::unknown_subcommand(shared, inv.sender(), first);
            Ok(0)
        },
    );
    root.then(unknown)
}

fn usage_handler(shared: &Arc<Shared>, sender: Sender, path: &str) {
    super::help::incorrect_arguments(shared, sender, path);
}

fn permission_usage(
    shared: &Arc<Shared>,
    inv: &Invocation<'_>,
    path: &str,
    permission: &str,
) -> Result<i32> {
    if require_permission(shared, inv.sender(), permission) {
        usage_handler(shared, inv.sender(), path);
    }
    Ok(0)
}

fn sender_log_name(shared: &Shared, sender: Sender) -> String {
    match sender_player(sender) {
        Some(id) => name_of(shared, id.uuid()).unwrap_or_else(|| "player".to_owned()),
        None => "CONSOLE".to_owned(),
    }
}

fn snapshot_settings(shared: &Shared) -> Arc<Settings> {
    Arc::clone(
        &shared
            .settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}
