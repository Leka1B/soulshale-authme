//! `/authme` admin commands and the `/authme` root command.
#![allow(
    clippy::unnecessary_wraps,
    reason = "command handlers share the SDK Result<i32> signature"
)]

use soulshale_plugin::prelude::*;
use soulshale_plugin::{ArgType, Invocation, Sender};
use std::sync::Arc;

use crate::hash;
use crate::model::{PlayerAuth, StoredLocation, now_ms, perm};
use crate::runtime::{self, Shared};
use crate::settings::Settings;
use crate::store;
use crate::teleport;
use crate::validation;

use super::{
    Cmd, arg, find_online, literal, name_of, player_location, require_any_permission,
    require_permission, require_player, respond, respond_lines, respond_plain, run_async,
    sender_player, suggest_players, with_shared,
};

/// The `/authme` root command with every in-scope admin subcommand.
pub fn authme_tree(shared: &Arc<Shared>) -> Cmd {
    let mut root = with_shared(literal("authme"), shared, |_shared, inv| {
        super::help::show_authme_root(inv.sender());
        Ok(0)
    });
    for label in ["register", "reg", "r"] {
        root = root.then(register_tree(label, shared));
    }
    for label in ["unregister", "unreg", "unr"] {
        root = root.then(unregister_tree(label, shared));
    }
    for label in ["forcelogin", "login"] {
        root = root.then(force_login_tree(label, shared));
    }
    for label in ["password", "changepassword", "changepass", "cp"] {
        root = root.then(password_tree(label, shared));
    }
    for label in ["lastlogin", "ll"] {
        root = root.then(last_login_tree(label, shared));
    }
    for label in ["accounts", "account"] {
        root = root.then(accounts_tree(label, shared));
    }
    for label in ["getip", "ip"] {
        root = root.then(get_ip_tree(label, shared));
    }
    for label in ["spawn", "home"] {
        root = root.then(spawn_tree(label, shared, SpawnKind::Spawn));
    }
    for label in ["setspawn", "chgspawn"] {
        root = root.then(set_spawn_tree(label, shared, SpawnKind::Spawn));
    }
    for label in ["firstspawn", "firsthome"] {
        root = root.then(spawn_tree(label, shared, SpawnKind::First));
    }
    for label in ["setfirstspawn", "chgfirstspawn"] {
        root = root.then(set_spawn_tree(label, shared, SpawnKind::First));
    }
    for label in ["purge", "delete"] {
        root = root.then(purge_tree(label, shared));
    }
    root = root.then(purge_player_tree("purgeplayer", shared));
    for label in [
        "resetpos",
        "purgelastposition",
        "purgelastpos",
        "resetposition",
        "resetlastposition",
        "resetlastpos",
    ] {
        root = root.then(reset_pos_tree(label, shared));
    }
    for label in ["reload", "rld"] {
        root = root.then(reload_tree(label, shared));
    }
    for label in ["version", "ver", "v", "about", "info"] {
        root = root.then(version_tree(label, shared));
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

// ---------------------------------------------------------------------------
// register

fn register_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        permission_usage(shared, inv, "authme.register", perm::ADMIN_REGISTER)
    });
    let password = with_shared(arg("password", ArgType::Word), shared, |shared, inv| {
        handle_admin_register(shared, inv)
    });
    let player = with_shared(arg("player", ArgType::Word), shared, |shared, inv| {
        permission_usage(shared, inv, "authme.register", perm::ADMIN_REGISTER)
    });
    root.then(suggest_players(player, shared).then(password))
}

fn handle_admin_register(shared: &Arc<Shared>, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if !require_permission(shared, sender, perm::ADMIN_REGISTER) {
        return Ok(0);
    }
    let Some(player_name) = inv
        .string("player")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        usage_handler(shared, sender, "authme.register");
        return Ok(0);
    };
    let Some(password) = inv
        .string("password")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        usage_handler(shared, sender, "authme.register");
        return Ok(0);
    };
    let player_name = player_name.to_owned();
    let password = password.to_owned();
    let settings = snapshot_settings(shared);

    let username = player_name.to_lowercase();
    if let Err(error) = validation::validate_password(&settings, &password, &player_name) {
        super::reply_validation_error(shared, sender, &error);
        return Ok(0);
    }

    let shared = Arc::clone(shared);
    run_async(Arc::clone(&shared), sender, move || {
        let exists = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::exists(&conn, &username)
        };
        match exists {
            Ok(true) => {
                respond(&shared, sender, "registration.name_taken");
                return;
            }
            Ok(false) => {}
            Err(error) => {
                log::warn!("failed to check account presence for {username}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
        }

        let (hash_value, salt) = match hash::hash(
            settings.security.password_hash,
            &password,
            &username,
            &settings.hash_config(),
        ) {
            Ok(result) => result,
            Err(error) => {
                log::warn!("failed to hash password for {username}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
        };
        let auth = PlayerAuth {
            id: 0,
            username: username.clone(),
            real_name: player_name.clone(),
            password: hash_value,
            salt,
            ip: None,
            last_login: None,
            reg_date: now_ms(),
            reg_ip: None,
            location: StoredLocation::default(),
            email: None,
            logged: false,
            has_session: false,
            totp: None,
            player_uuid: None,
            premium_uuid: None,
        };
        let saved = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::save_auth(&conn, &auth)
        };
        if let Err(error) = saved {
            log::warn!("failed to save account {username}: {error}");
            respond(&shared, sender, "error.unexpected_error");
            return;
        }
        let sender_label = sender_log_name(&shared, sender);
        log::info!("{sender_label} registered {player_name}");

        let shared = Arc::clone(&shared);
        let _ =
            soulshale_plugin::scheduler::run_on(soulshale_plugin::Owner::Global, 0, move |_| {
                runtime::reply(&shared, sender, "registration.success", &[]);
                if let Some((target, _)) = find_online(&shared, &player_name) {
                    let lines = runtime::render_for(
                        &shared,
                        Some(target),
                        "registration.kicked_admin_registered",
                        &[],
                    );
                    if let Some(line) = lines.first() {
                        let _ = Player::new(target.uuid()).kick(line.clone());
                    }
                }
                Ok(())
            });
    });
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

// ---------------------------------------------------------------------------
// unregister

fn unregister_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        permission_usage(shared, inv, "authme.unregister", perm::ADMIN_UNREGISTER)
    });
    let player = with_shared(arg("player", ArgType::Word), shared, |shared, inv| {
        handle_admin_unregister(shared, inv)
    });
    root.then(suggest_players(player, shared))
}

fn handle_admin_unregister(shared: &Arc<Shared>, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if !require_permission(shared, sender, perm::ADMIN_UNREGISTER) {
        return Ok(0);
    }
    let Some(player_name) = inv
        .string("player")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        usage_handler(shared, sender, "authme.unregister");
        return Ok(0);
    };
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
            Ok(false) => {
                respond(&shared, sender, "error.unregistered_user");
                return;
            }
            Ok(true) => {}
            Err(error) => {
                log::warn!("failed to check account presence for {player_name}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
        }
        let removed = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::delete_auth(&conn, &player_name)
        };
        match removed {
            Ok(true) => {
                log::info!(
                    "{} was unregistered by {}",
                    player_name,
                    sender_log_name(&shared, sender)
                );
                let target = find_online(&shared, &player_name).map(|(id, _)| id);
                if let Some(target) = target {
                    let shared = Arc::clone(&shared);
                    let _ = soulshale_plugin::scheduler::run_on(
                        soulshale_plugin::Owner::Global,
                        0,
                        move |_| {
                            runtime::reply(&shared, sender, "unregister.success", &[]);
                            runtime::reset_online_after_unregister(&shared, target);
                            Ok(())
                        },
                    );
                } else {
                    respond(&shared, sender, "unregister.success");
                }
            }
            Ok(false) => respond(&shared, sender, "error.unexpected_error"),
            Err(error) => {
                log::warn!("failed to delete account {player_name}: {error}");
                respond(&shared, sender, "error.unexpected_error");
            }
        }
    });
    Ok(0)
}

// ---------------------------------------------------------------------------
// password

fn password_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        permission_usage(shared, inv, "authme.password", perm::ADMIN_CHANGE_PASSWORD)
    });
    let password = with_shared(arg("password", ArgType::Word), shared, |shared, inv| {
        handle_admin_password(shared, inv)
    });
    let player = with_shared(arg("player", ArgType::Word), shared, |shared, inv| {
        permission_usage(shared, inv, "authme.password", perm::ADMIN_CHANGE_PASSWORD)
    });
    root.then(suggest_players(player, shared).then(password))
}

fn handle_admin_password(shared: &Arc<Shared>, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if !require_permission(shared, sender, perm::ADMIN_CHANGE_PASSWORD) {
        return Ok(0);
    }
    let Some(player_name) = inv
        .string("player")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        usage_handler(shared, sender, "authme.password");
        return Ok(0);
    };
    let Some(password) = inv
        .string("password")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        usage_handler(shared, sender, "authme.password");
        return Ok(0);
    };
    let player_name = player_name.to_owned();
    let password = password.to_owned();
    let settings = snapshot_settings(shared);
    let username = player_name.to_lowercase();
    if let Err(error) = validation::validate_password(&settings, &password, &player_name) {
        super::reply_validation_error(shared, sender, &error);
        return Ok(0);
    }

    let shared = Arc::clone(shared);
    run_async(Arc::clone(&shared), sender, move || {
        let exists = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::exists(&conn, &username)
        };
        match exists {
            Ok(false) => {
                respond(&shared, sender, "error.unregistered_user");
                return;
            }
            Ok(true) => {}
            Err(error) => {
                log::warn!("failed to check account presence for {username}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
        }
        let (hash_value, salt) = match hash::hash(
            settings.security.password_hash,
            &password,
            &username,
            &settings.hash_config(),
        ) {
            Ok(result) => result,
            Err(error) => {
                log::warn!("failed to hash password for {username}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
        };
        let updated = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::update_password(&conn, &username, &hash_value, salt.as_deref())
        };
        match updated {
            Ok(()) => {
                log::info!(
                    "{} changed password of {username}",
                    sender_log_name(&shared, sender)
                );
                respond(&shared, sender, "misc.password_changed");
            }
            Err(error) => {
                log::warn!("failed to update password for {username}: {error}");
                respond(&shared, sender, "error.unexpected_error");
            }
        }
    });
    Ok(0)
}

// ---------------------------------------------------------------------------
// forcelogin

fn force_login_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        handle_force_login(shared, inv, None)
    });
    let player = with_shared(arg("player", ArgType::Word), shared, |shared, inv| {
        let name = inv.string("player").map(str::trim).map(str::to_owned);
        handle_force_login(shared, inv, name)
    });
    root.then(suggest_players(player, shared))
}

fn handle_force_login(
    shared: &Arc<Shared>,
    inv: &Invocation<'_>,
    player_arg: Option<String>,
) -> Result<i32> {
    let sender = inv.sender();
    if !require_permission(shared, sender, perm::ADMIN_FORCE_LOGIN) {
        return Ok(0);
    }
    let requested = match player_arg {
        Some(name) if !name.is_empty() => name,
        _ => match sender_player(sender) {
            Some(id) => name_of(shared, id.uuid()).unwrap_or_default(),
            None => "CONSOLE".to_owned(),
        },
    };
    let Some((target, target_name)) = find_online(shared, &requested) else {
        runtime::reply(shared, sender, "admin.force_login.player_offline", &[]);
        return Ok(0);
    };
    let allowed = Player::new(target.uuid())
        .has_permission(perm::PLAYER_CAN_BE_FORCED)
        .unwrap_or(false);
    if !allowed {
        runtime::reply(
            shared,
            sender,
            "admin.force_login.forbidden",
            &[("name", &target_name)],
        );
        return Ok(0);
    }
    runtime::force_login(shared, target);
    runtime::reply(
        shared,
        sender,
        "admin.force_login.success",
        &[("name", &target_name)],
    );
    Ok(0)
}

// ---------------------------------------------------------------------------
// lastlogin

fn last_login_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        handle_last_login(shared, inv, None)
    });
    let player = with_shared(arg("player", ArgType::Word), shared, |shared, inv| {
        let name = inv.string("player").map(str::trim).map(str::to_owned);
        handle_last_login(shared, inv, name)
    });
    root.then(suggest_players(player, shared))
}

fn handle_last_login(
    shared: &Arc<Shared>,
    inv: &Invocation<'_>,
    player_arg: Option<String>,
) -> Result<i32> {
    let sender = inv.sender();
    if !require_permission(shared, sender, perm::ADMIN_LAST_LOGIN) {
        return Ok(0);
    }
    let player_name = match player_arg {
        Some(name) if !name.is_empty() => name,
        _ => match sender_player(sender) {
            Some(id) => name_of(shared, id.uuid()).unwrap_or_default(),
            None => "CONSOLE".to_owned(),
        },
    };
    let shared = Arc::clone(shared);
    run_async(Arc::clone(&shared), sender, move || {
        let auth = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::get_auth(&conn, &player_name)
        };
        let auth = match auth {
            Ok(Some(auth)) => auth,
            Ok(None) => {
                respond(&shared, sender, "error.unregistered_user");
                return;
            }
            Err(error) => {
                log::warn!("failed to load account for {player_name}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
        };
        let mut lines = Vec::new();
        let date = auth
            .last_login
            .map_or_else(|| "never".to_owned(), format_date);
        lines.push(Text::plain(format!(
            "[AuthMe] {player_name} last login: {date}"
        )));
        if let Some(last_login) = auth.last_login {
            lines.push(Text::plain(format!(
                "[AuthMe] The player {player_name} last logged in {} ago",
                format_interval(now_ms().saturating_sub(last_login))
            )));
        }
        lines.push(Text::plain(format!(
            "[AuthMe] Last player's IP: {}",
            auth.ip.as_deref().unwrap_or("")
        )));
        respond_lines(sender, lines);
    });
    Ok(0)
}

fn format_interval(diff_ms: i64) -> String {
    let diff = diff_ms.max(0) / 1000;
    let days = diff / 86_400;
    let hours = (diff / 3_600) % 24;
    let minutes = (diff / 60) % 60;
    let seconds = diff % 60;
    format!("{days} days {hours} hours {minutes} mins {seconds} secs")
}

/// Formats epoch milliseconds like Java's `Date.toString()` in UTC.
fn format_date(epoch_ms: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let total_seconds = epoch_ms.div_euclid(1000);
    let days = total_seconds.div_euclid(86_400);
    let secs_of_day = total_seconds.rem_euclid(86_400);
    let weekday_index = usize::try_from(days.rem_euclid(7)).unwrap_or(0);
    let weekday = WEEKDAYS[weekday_index];
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day / 60) % 60;
    let second = secs_of_day % 60;
    let month_index = usize::try_from((month - 1).clamp(0, 11)).unwrap_or(0);
    let month_name = MONTHS[month_index];
    format!("{weekday} {month_name} {day:02} {hour:02}:{minute:02}:{second:02} UTC {year}")
}

/// Converts days since 1970-01-01 to `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m, d)
}

// ---------------------------------------------------------------------------
// accounts

fn accounts_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        handle_accounts(shared, inv, None)
    });
    let player = with_shared(arg("player", ArgType::Word), shared, |shared, inv| {
        let name = inv
            .string("player")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        handle_accounts(shared, inv, name)
    });
    root.then(suggest_players(player, shared))
}

fn handle_accounts(
    shared: &Arc<Shared>,
    inv: &Invocation<'_>,
    player_arg: Option<String>,
) -> Result<i32> {
    let sender = inv.sender();
    let sender_self_name = sender_player(sender).and_then(|id| name_of(shared, id.uuid()));
    let target = match player_arg {
        Some(name) => name,
        None => match &sender_self_name {
            Some(name) => name.clone(),
            None => "CONSOLE".to_owned(),
        },
    };
    let is_self = sender_self_name
        .as_deref()
        .is_some_and(|own| own.eq_ignore_ascii_case(&target));
    if is_self {
        if !require_any_permission(
            shared,
            sender,
            &[perm::ADMIN_ACCOUNTS, perm::PLAYER_SEE_OWN_ACCOUNTS],
        ) {
            return Ok(0);
        }
    } else {
        if !require_permission(shared, sender, perm::ADMIN_ACCOUNTS) {
            return Ok(0);
        }
        if !require_permission(shared, sender, perm::ADMIN_SEE_OTHER_ACCOUNTS) {
            return Ok(0);
        }
    }

    let target_owned = target.clone();
    let self_owned = is_self;
    let sender_player_id = sender_player(sender);
    let shared = Arc::clone(shared);
    run_async(Arc::clone(&shared), sender, move || {
        let is_ip = target_owned.contains('.');
        let ip = if is_ip {
            target_owned.clone()
        } else {
            let auth = {
                let conn = shared
                    .db
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                store::get_auth(&conn, &target_owned)
            };
            let auth = match auth {
                Ok(Some(auth)) => auth,
                Ok(None) => {
                    respond(&shared, sender, "error.unregistered_user");
                    return;
                }
                Err(error) => {
                    log::warn!("failed to load account for {target_owned}: {error}");
                    respond(&shared, sender, "error.unexpected_error");
                    return;
                }
            };
            let Some(ip) = auth.ip else {
                respond(&shared, sender, "admin.accounts.no_last_ip");
                return;
            };
            ip
        };
        let accounts = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::accounts_by_ip(&conn, &ip)
        };
        let accounts = match accounts {
            Ok(accounts) => accounts,
            Err(error) => {
                log::warn!("failed to load accounts for {ip}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
        };
        let locale_player = sender_player_id;
        if accounts.is_empty() {
            let key = if is_ip {
                "admin.accounts.ip_not_found"
            } else {
                "error.unregistered_user"
            };
            let lines = runtime::render_for(&shared, locale_player, key, &[]);
            respond_lines(sender, lines);
            return;
        }
        if accounts.len() == 1 {
            let lines = runtime::render_for(
                &shared,
                locale_player,
                "admin.accounts.single_account",
                &[("name", target_owned.as_str())],
            );
            respond_lines(sender, lines);
            return;
        }
        let count = accounts.len().to_string();
        let mut lines = if self_owned {
            runtime::render_for(
                &shared,
                locale_player,
                "misc.accounts_owned_self",
                &[("count", count.as_str())],
            )
        } else {
            runtime::render_for(
                &shared,
                locale_player,
                "misc.accounts_owned_other",
                &[("name", target_owned.as_str()), ("count", count.as_str())],
            )
        };
        lines.push(Text::plain(accounts.join(", ")));
        respond_lines(sender, lines);
    });
    Ok(0)
}

// ---------------------------------------------------------------------------
// getip

fn get_ip_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        permission_usage(shared, inv, "authme.getip", perm::ADMIN_GET_IP)
    });
    let player = with_shared(arg("player", ArgType::Word), shared, |shared, inv| {
        handle_get_ip(shared, inv)
    });
    root.then(suggest_players(player, shared))
}

fn handle_get_ip(shared: &Arc<Shared>, inv: &Invocation<'_>) -> Result<i32> {
    let sender = inv.sender();
    if !require_permission(shared, sender, perm::ADMIN_GET_IP) {
        return Ok(0);
    }
    let Some(player_name) = inv
        .string("player")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        usage_handler(shared, sender, "authme.getip");
        return Ok(0);
    };
    let player_name = player_name.to_owned();
    let shared = Arc::clone(shared);
    run_async(Arc::clone(&shared), sender, move || {
        let online = find_online(&shared, &player_name);
        let current_ip = online
            .as_ref()
            .and_then(|(id, _)| super::online_ip(&shared, *id));
        let auth = {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store::get_auth(&conn, &player_name)
        };
        let mut lines = Vec::new();
        if let (Some((_, display_name)), Some(ip)) = (&online, current_ip) {
            lines.push(Text::plain(format!("Current IP of {display_name} is {ip}")));
        }
        match auth {
            Ok(None) => {
                let display = online
                    .as_ref()
                    .map_or_else(|| player_name.clone(), |(_, name)| name.clone());
                lines.push(Text::plain(format!(
                    "{display} is not registered in the database"
                )));
            }
            Ok(Some(auth)) => {
                lines.push(Text::plain(format!(
                    "Database: last IP: {}, registration IP: {}",
                    auth.ip.as_deref().unwrap_or(""),
                    auth.reg_ip.as_deref().unwrap_or("")
                )));
            }
            Err(error) => {
                log::warn!("failed to load account for {player_name}: {error}");
                respond(&shared, sender, "error.unexpected_error");
                return;
            }
        }
        respond_lines(sender, lines);
    });
    Ok(0)
}

// ---------------------------------------------------------------------------
// spawn commands

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpawnKind {
    Spawn,
    First,
}

fn spawn_tree(label: &str, shared: &Arc<Shared>, kind: SpawnKind) -> Cmd {
    with_shared(literal(label), shared, move |shared, inv| {
        let sender = inv.sender();
        let permission = match kind {
            SpawnKind::Spawn => perm::ADMIN_SPAWN,
            SpawnKind::First => perm::ADMIN_FIRST_SPAWN,
        };
        if !require_permission(shared, sender, permission) {
            return Ok(0);
        }
        let Some(player) = require_player(shared, sender, None) else {
            return Ok(0);
        };
        let location = {
            let spawns = shared
                .spawns
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match kind {
                SpawnKind::Spawn => spawns.spawn(),
                SpawnKind::First => spawns.first_spawn(),
            }
        };
        let Some(location) = location else {
            let key = match kind {
                SpawnKind::Spawn => "admin.spawn.not_defined",
                SpawnKind::First => "admin.spawn.first_not_defined",
            };
            runtime::reply(shared, sender, key, &[]);
            return Ok(0);
        };
        if let Err(error) = teleport::teleport_to(shared, player, &location) {
            log::warn!("failed to teleport player to spawn: {error}");
            runtime::reply(shared, sender, "error.unexpected_error", &[]);
        }
        Ok(0)
    })
}

fn set_spawn_tree(label: &str, shared: &Arc<Shared>, kind: SpawnKind) -> Cmd {
    with_shared(literal(label), shared, move |shared, inv| {
        let sender = inv.sender();
        let permission = match kind {
            SpawnKind::Spawn => perm::ADMIN_SET_SPAWN,
            SpawnKind::First => perm::ADMIN_SET_FIRST_SPAWN,
        };
        if !require_permission(shared, sender, permission) {
            return Ok(0);
        }
        let Some(player) = require_player(shared, sender, None) else {
            return Ok(0);
        };
        let Some(location) = player_location(player.uuid()) else {
            runtime::reply(shared, sender, "error.unexpected_error", &[]);
            return Ok(0);
        };
        let result = {
            let mut spawns = shared
                .spawns
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match kind {
                SpawnKind::Spawn => spawns.set_spawn(location),
                SpawnKind::First => spawns.set_first_spawn(location),
            }
        };
        match result {
            Ok(()) => {
                let key = match kind {
                    SpawnKind::Spawn => "admin.spawn.set_success",
                    SpawnKind::First => "admin.spawn.first_set_success",
                };
                runtime::reply(shared, sender, key, &[]);
            }
            Err(error) => {
                log::warn!("failed to save spawn: {error}");
                let key = match kind {
                    SpawnKind::Spawn => "admin.spawn.set_fail",
                    SpawnKind::First => "admin.spawn.first_set_fail",
                };
                runtime::reply(shared, sender, key, &[]);
            }
        }
        Ok(0)
    })
}

// ---------------------------------------------------------------------------
// purge / purgeplayer / resetpos

fn purge_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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

fn purge_player_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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

fn reset_pos_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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

fn reload_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    with_shared(literal(label), shared, |shared, inv| {
        let sender = inv.sender();
        if !require_permission(shared, sender, perm::ADMIN_RELOAD) {
            return Ok(0);
        }
        match runtime::reload(shared) {
            Ok(()) => runtime::reply(shared, sender, "misc.reload", &[]),
            Err(error) => {
                log::warn!("reload failed: {error}");
                if is_db_type_change(&error) {
                    runtime::reply(shared, sender, "admin.reload.db_type_change", &[]);
                    runtime::reply(shared, sender, "misc.reload", &[]);
                } else {
                    runtime::reply(shared, sender, "admin.reload.error", &[]);
                }
            }
        }
        Ok(0)
    })
}

fn is_db_type_change(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("db_type_change") || (lower.contains("database") && lower.contains("change"))
}

fn version_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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
                super::help::escape_for_markup(version)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_formatting_matches_authme_units() {
        assert_eq!(
            format_interval(86_400_000 + 3_600_000 + 60_000 + 1000),
            "1 days 1 hours 1 mins 1 secs"
        );
        assert_eq!(format_interval(0), "0 days 0 hours 0 mins 0 secs");
    }

    #[test]
    fn date_formatting_matches_java_shape() {
        let text = format_date(0);
        assert_eq!(text, "Thu Jan 01 00:00:00 UTC 1970");
    }

    #[test]
    fn db_type_change_detection() {
        assert!(is_db_type_change("db_type_change"));
        assert!(is_db_type_change(
            "cannot change database type during reload"
        ));
        assert!(!is_db_type_change("invalid config.toml"));
    }
}
