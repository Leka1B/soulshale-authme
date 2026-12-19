#![allow(
    clippy::unnecessary_wraps,
    reason = "command handlers share the SDK Result<i32> signature"
)]

use soulshale_plugin::prelude::*;
use soulshale_plugin::{ArgType, Invocation};
use std::sync::Arc;

use crate::hash;
use crate::model::{PlayerAuth, StoredLocation, now_ms, perm};
use crate::runtime::{self, Shared};
use crate::store;
use crate::validation;

use super::{permission_usage, sender_log_name, snapshot_settings, usage_handler};
use crate::commands::{
    Cmd, arg, find_online, literal, name_of, require_any_permission, require_permission, respond,
    respond_lines, run_async, sender_player, suggest_players, with_shared,
};

// ---------------------------------------------------------------------------
// register

pub(super) fn register_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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
        super::super::reply_validation_error(shared, sender, &error);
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

// ---------------------------------------------------------------------------
// unregister

pub(super) fn unregister_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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

pub(super) fn password_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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
        super::super::reply_validation_error(shared, sender, &error);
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

pub(super) fn force_login_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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

pub(super) fn last_login_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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

pub(super) fn accounts_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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
        let is_ip = target_owned.parse::<std::net::IpAddr>().is_ok();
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

pub(super) fn get_ip_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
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
            .and_then(|(id, _)| crate::commands::online_ip(&shared, *id));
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
}
