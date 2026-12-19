//! Player commands: login, logout, register, unregister and changepassword.
#![allow(
    clippy::unnecessary_wraps,
    reason = "command handlers share the SDK Result<i32> signature"
)]

use std::sync::Arc;

use soulshale_plugin::prelude::*;
use soulshale_plugin::{ArgType, Invocation, Sender};

use crate::model::perm;
use crate::runtime::{self, Shared};
use crate::settings::SecondArg;

use super::{Cmd, arg, literal, require_permission, require_player, with_shared};

fn check_login_usage(shared: &Shared, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if require_permission(shared, sender, perm::PLAYER_LOGIN) {
        runtime::reply(shared, sender, "login.command_usage", &[]);
    }
    Ok(0)
}

/// `/login <password>` (or whatever root label is requested).
pub fn login_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        check_login_usage(shared, inv)
    });
    let password = with_shared(arg("password", ArgType::Word), shared, |shared, inv| {
        let sender = inv.sender();
        if !require_permission(shared, sender, perm::PLAYER_LOGIN) {
            return Ok(0);
        }
        let Some(player) = require_player(shared, sender, Some("/authme forcelogin <player>"))
        else {
            return Ok(0);
        };
        let Some(password) = inv.string("password") else {
            return Ok(0);
        };
        runtime::submit_login(shared, player, password.trim().to_owned());
        Ok(0)
    });
    root.then(password)
}

/// `/logout`.
pub fn logout_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    with_shared(literal(label), shared, |shared, inv| {
        let sender = inv.sender();
        if !require_permission(shared, sender, perm::PLAYER_LOGOUT) {
            return Ok(0);
        }
        let Some(player) = require_player(shared, sender, None) else {
            return Ok(0);
        };
        runtime::submit_logout(shared, player);
        Ok(0)
    })
}

fn check_register_usage(shared: &Shared, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if require_permission(shared, sender, perm::PLAYER_REGISTER) {
        runtime::reply(shared, sender, "registration.command_usage", &[]);
    }
    Ok(0)
}

fn submit_registration(
    shared: &Arc<Shared>,
    inv: &Invocation<'_>,
    password_arg: &str,
    confirm_arg: Option<&str>,
) -> Result<i32> {
    let sender = inv.sender();
    if !require_permission(shared, sender, perm::PLAYER_REGISTER) {
        return Ok(0);
    }
    let Some(player) = require_player(
        shared,
        sender,
        Some("/authme register <playername> <password>"),
    ) else {
        return Ok(0);
    };
    let Some(password) = inv.string(password_arg) else {
        return Ok(0);
    };
    let confirmation = confirm_arg
        .and_then(|name| inv.string(name))
        .map(str::trim)
        .map(str::to_owned);
    let password = password.trim().to_owned();
    // With the confirmation setting disabled AuthMe ignores an extra argument.
    let confirmation = if settings_second_arg(shared) == SecondArg::Confirmation {
        confirmation
    } else {
        None
    };
    runtime::submit_register(shared, player, password, confirmation);
    Ok(0)
}

fn settings_second_arg(shared: &Shared) -> SecondArg {
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    settings.second_arg_behavior()
}

/// `/register <password> [confirmation]`.
pub fn register_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        check_register_usage(shared, inv)
    });
    let confirm = with_shared(
        arg("verifyPassword", ArgType::Word),
        shared,
        |shared, inv| submit_registration(shared, inv, "password", Some("verifyPassword")),
    );
    let password = with_shared(arg("password", ArgType::Word), shared, |shared, inv| {
        if settings_second_arg(shared) == SecondArg::Confirmation {
            check_register_usage(shared, inv)
        } else {
            submit_registration(shared, inv, "password", None)
        }
    });
    root.then(password.then(confirm))
}

fn check_unregister_usage(shared: &Shared, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if require_permission(shared, sender, perm::PLAYER_UNREGISTER) {
        runtime::reply(shared, sender, "unregister.command_usage", &[]);
    }
    Ok(0)
}

/// `/unregister <password>`.
pub fn unregister_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        check_unregister_usage(shared, inv)
    });
    let password = with_shared(arg("password", ArgType::Word), shared, |shared, inv| {
        let sender = inv.sender();
        if !require_permission(shared, sender, perm::PLAYER_UNREGISTER) {
            return Ok(0);
        }
        let Some(player) = require_player(shared, sender, Some("/authme unregister <player>"))
        else {
            return Ok(0);
        };
        let Some(password) = inv.string("password") else {
            return Ok(0);
        };
        runtime::submit_unregister(shared, player, password.trim().to_owned());
        Ok(0)
    });
    root.then(password)
}

fn check_change_password_usage(shared: &Shared, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if require_permission(shared, sender, perm::PLAYER_CHANGE_PASSWORD) {
        runtime::reply(shared, sender, "misc.usage_change_password", &[]);
    }
    Ok(0)
}

/// `/changepassword <oldPassword> <newPassword>`.
pub fn change_password_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        check_change_password_usage(shared, inv)
    });
    let new_password = with_shared(arg("newPassword", ArgType::Word), shared, |shared, inv| {
        let sender = inv.sender();
        if !require_permission(shared, sender, perm::PLAYER_CHANGE_PASSWORD) {
            return Ok(0);
        }
        let Some(player) = require_player(
            shared,
            sender,
            Some("/authme password <playername> <password>"),
        ) else {
            return Ok(0);
        };
        let Some(old_password) = inv.string("oldPassword") else {
            return Ok(0);
        };
        let Some(new_password) = inv.string("newPassword") else {
            return Ok(0);
        };
        runtime::submit_change_password(
            shared,
            player,
            old_password.trim().to_owned(),
            new_password.trim().to_owned(),
        );
        Ok(0)
    });
    let old_password = with_shared(arg("oldPassword", ArgType::Word), shared, |shared, inv| {
        check_change_password_usage(shared, inv)
    });
    root.then(old_password.then(new_password))
}

/// Helper for sending the player-only alternative from a console invocation.
pub fn reply_player_only(shared: &Shared, sender: Sender, alternative: Option<&str>) {
    let _ = require_player(shared, sender, alternative);
}
