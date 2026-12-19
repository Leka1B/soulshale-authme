//! Login flows: `/login`, login decision application and force-login.

use std::sync::Arc;

use soulshale_plugin::prelude::*;
use soulshale_plugin::scheduler;

use crate::auth::{self, LoginDecision, LoginFailureAction, LoginRequest, LoginSuccess};
use crate::hash::{VerifyOutcome, hash, verify_configured};
use crate::model::{PendingAuth, PlayerId, StoredLocation, now_ms};
use crate::settings::Settings;
use crate::validation::Message;

use super::{
    Shared, fail_state, has_permission, is_current, kick_notice, online_snapshot,
    other_logged_in_on_ip, persist_login_row, send_message, send_notice, send_welcome, set_tempban,
    settings_of, store_fail_state,
};

/// `/login <password>` flow (permission checked by the command handler).
pub fn submit_login(shared: &Arc<Shared>, player: PlayerId, password: String) {
    let Some((name, ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    if authenticated {
        send_notice(shared, player, &Message::new("error.logged_in"));
        return;
    }
    let settings = settings_of(shared);
    let allow_multiple =
        has_permission(shared, player, crate::model::perm::ALLOW_MULTIPLE_ACCOUNTS);
    let failure_state = fail_state(shared, &ip);
    let shared_bg = Arc::clone(shared);
    let name_bg = name.clone();
    let ip_bg = ip.clone();
    let settings_bg = Arc::clone(&settings);
    let _ = scheduler::run_async(move || {
        let permit = shared_bg.hash_permits.acquire();
        let stored = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::get_auth(&conn, &name_bg).ok().flatten()
        };
        let verify_outcome = match &stored {
            Some(auth) => verify_configured(
                settings_bg.security.password_hash,
                &settings_bg.security.legacy_hashes,
                &password,
                &name_bg.to_lowercase(),
                &auth.password,
                auth.salt.as_deref(),
            ),
            None => VerifyOutcome::NoMatch,
        };
        let online_now = is_current(&shared_bg, player, generation)
            && shared_bg
                .online
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&player)
                .is_some_and(|state| !state.authenticated);
        let request = LoginRequest {
            name: &name_bg,
            ip: &ip_bg,
            authenticated: false,
            auth: stored.as_ref(),
            verify_outcome,
            allow_multiple_accounts: allow_multiple,
            other_logged_in_on_ip: other_logged_in_on_ip(&shared_bg, player, &ip_bg),
            failure_state,
            player_online: online_now,
            now_ms: now_ms(),
        };
        let mut decision = auth::decide_login(&settings_bg, &request);
        if let LoginDecision::Success(success) = &mut decision
            && success.needs_rehash
        {
            let configured = settings_bg.security.password_hash;
            if let Ok((hash, salt)) = hash(
                configured,
                &password,
                &name_bg.to_lowercase(),
                &settings_bg.hash_config(),
            ) {
                let conn = shared_bg
                    .db
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = crate::store::update_password(&conn, &name_bg, &hash, salt.as_deref());
                success.auth.password = hash;
                success.auth.salt = salt;
            }
        }
        let account_names = match &decision {
            LoginDecision::Success(success) if success.effects.display_other_accounts => {
                let conn = shared_bg
                    .db
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                crate::store::accounts_by_ip(&conn, &ip_bg).unwrap_or_default()
            }
            _ => Vec::new(),
        };
        drop(permit);
        if let LoginDecision::Success(success) = &decision {
            persist_login_row(&shared_bg, &name_bg, success);
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            apply_login_decision(
                &shared_bg,
                ctx,
                player,
                generation,
                &settings_bg,
                &name_bg,
                &ip_bg,
                decision,
                account_names,
            );
            Ok(())
        });
    });
}

fn clear_failure_counter(shared: &Shared, ip: &str) {
    store_fail_state(shared, ip, None);
}

#[allow(
    clippy::too_many_arguments,
    reason = "login application needs surrounding context"
)]
fn apply_login_decision(
    shared: &Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    generation: u64,
    settings: &Settings,
    name: &str,
    ip: &str,
    decision: LoginDecision,
    accounts: Vec<String>,
) {
    if !is_current(shared, player, generation) {
        return;
    }
    match decision {
        LoginDecision::AlreadyAuthenticated { message }
        | LoginDecision::MaxLoginPerIpExceeded { message } => send_notice(shared, player, &message),
        LoginDecision::UnknownUser {
            message,
            pending_register,
        } => {
            send_notice(shared, player, &message);
            if pending_register {
                let pending = if settings.registration.force {
                    PendingAuth::Register
                } else {
                    PendingAuth::Login
                };
                crate::limbo::switch_pending(shared, ctx, player, pending);
            }
        }
        LoginDecision::Offline => {}
        LoginDecision::WrongPassword {
            failure_state,
            action,
        } => {
            store_fail_state(shared, ip, Some(failure_state));
            match action {
                LoginFailureAction::Tempban {
                    message,
                    expires_at_ms,
                    ban_ip,
                    kick,
                    custom_command,
                } => {
                    send_notice(shared, player, &message);
                    if let Some(command) = custom_command {
                        let command = command
                            .replace("%time%", &expires_at_ms.to_string())
                            .replace("%player%", name);
                        let _ = soulshale_plugin::run_console(&command);
                    }
                    if ban_ip {
                        set_tempban(shared, ip, expires_at_ms);
                    }
                    if kick {
                        kick_notice(shared, player, &message);
                    }
                }
                LoginFailureAction::Kick { message } => kick_notice(shared, player, &message),
                LoginFailureAction::Notify { message } => send_notice(shared, player, &message),
            }
        }
        LoginDecision::Success(success) => {
            clear_failure_counter(shared, ip);
            apply_login_success(shared, ctx, player, generation, *success, None, accounts);
        }
    }
}

/// Applies a successful login: state, limbo restore, teleport, messages and hooks.
pub fn apply_login_success(
    shared: &Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    generation: u64,
    success: LoginSuccess,
    join_location: Option<StoredLocation>,
    accounts: Vec<String>,
) {
    let settings = settings_of(shared);
    let (existing_join, name) = {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(state) = online.get_mut(&player) else {
            return;
        };
        if state.generation != generation || state.authenticated {
            return;
        }
        state.authenticated = true;
        state.pending = PendingAuth::None;
        state.dialog = None;
        (
            state
                .limbo
                .as_ref()
                .map(|limbo| limbo.join_location.clone()),
            state.name.clone(),
        )
    };
    let join_loc = join_location.or(existing_join);
    crate::limbo::cancel_tasks(shared, player);
    crate::dialog::clear(shared, ctx, player);
    crate::limbo::restore(shared, ctx, player);
    let current = crate::teleport::player_location(player.uuid()).unwrap_or_default();
    let stored_quit = success.auth.location.clone();
    let decision = crate::teleport_policy::decide_login_teleport(
        &settings,
        &crate::teleport_policy::LoginRestoreContext {
            current_location: &current,
            join_location: join_loc.as_ref(),
            stored_quit_location: &stored_quit,
        },
    );
    match decision {
        crate::teleport_policy::TeleportDecision::Skip => {}
        crate::teleport_policy::TeleportDecision::ToSpawn => {
            let _ = crate::teleport::teleport_to_spawn(shared, player.uuid());
        }
        crate::teleport_policy::TeleportDecision::ToQuitLocation => {
            let _ = crate::teleport::teleport_to_stored(shared, player, &stored_quit);
        }
        crate::teleport_policy::TeleportDecision::ToJoinLocation => {
            if let Some(join) = &join_loc {
                let _ = crate::teleport::teleport_to_stored(shared, player, join);
            }
        }
        crate::teleport_policy::TeleportDecision::ToFirstSpawn => {
            let _ = crate::teleport::teleport_to_first_spawn(shared, player.uuid());
        }
    }
    if success.effects.message.key == "login.success" {
        send_message(shared, player, "login.success", &[]);
    } else {
        send_notice(shared, player, &success.effects.message);
    }
    if success.effects.run_login_hooks {
        crate::hooks::run_event(shared, player, crate::hooks::HookEvent::Login);
    }
    if success.effects.run_first_login_hooks {
        crate::hooks::run_event(shared, player, crate::hooks::HookEvent::FirstLogin);
    }
    if success.effects.send_welcome {
        send_welcome(shared, player);
    }
    if success.effects.send_delayed_join_message
        && !settings.registration.custom_join_message.is_empty()
    {
        let text = Text::plain(
            settings
                .registration
                .custom_join_message
                .replace("%p%", &name),
        );
        for other in Player::online().unwrap_or_default() {
            let _ = other.send(text.clone());
        }
    }
    if success.effects.display_other_accounts {
        display_other_accounts(shared, player, &accounts);
    }
}

fn display_other_accounts(shared: &Shared, player: PlayerId, accounts: &[String]) {
    if accounts.len() <= 1 {
        return;
    }
    let (player_name, online_names) = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            online
                .get(&player)
                .map(|state| state.name.clone())
                .unwrap_or_default(),
            online
                .values()
                .map(|state| state.name.clone())
                .collect::<Vec<_>>(),
        )
    };
    if player_name.is_empty() {
        return;
    }
    let formatted = accounts
        .iter()
        .map(|name| {
            if let Some(display) = online_names
                .iter()
                .find(|online| online.eq_ignore_ascii_case(name))
            {
                format!("&a{display}&7")
            } else {
                name.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let list_line = Text::mini(&crate::messages::legacy_colors_to_markup(&format!(
        "&7{formatted}."
    )));
    let total = accounts.len().to_string();
    let online_players = Player::online().unwrap_or_default();
    for online_player in online_players {
        let target = PlayerId(online_player.uuid());
        if target == player
            && has_permission(shared, target, crate::model::perm::PLAYER_SEE_OWN_ACCOUNTS)
        {
            for line in super::render_for(
                shared,
                Some(target),
                "misc.accounts_owned_self",
                &[("%count", &total)],
            ) {
                let _ = online_player.send(line);
            }
            let _ = online_player.send(list_line.clone());
        } else if has_permission(shared, target, crate::model::perm::ADMIN_SEE_OTHER_ACCOUNTS) {
            for line in super::render_for(
                shared,
                Some(target),
                "misc.accounts_owned_other",
                &[("%name", &player_name), ("%count", &total)],
            ) {
                let _ = online_player.send(line);
            }
            let _ = online_player.send(list_line.clone());
        }
    }
}

/// Force-login an online player without a password (`/authme forcelogin`).
pub fn force_login(shared: &Arc<Shared>, player: PlayerId) {
    let Some((name, ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    if authenticated {
        send_notice(shared, player, &Message::new("error.logged_in"));
        return;
    }
    let settings = settings_of(shared);
    let shared_bg = Arc::clone(shared);
    let _ = scheduler::run_async(move || {
        let stored = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::get_auth(&conn, &name).ok().flatten()
        };
        let Some(auth) = stored else {
            let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |_ctx| {
                send_notice(&shared_bg, player, &Message::new("error.unregistered_user"));
                Ok(())
            });
            return;
        };
        let login = auth::complete_login(&settings, &name, &ip, &auth, now_ms(), true);
        if let LoginDecision::Success(success) = &login {
            persist_login_row(&shared_bg, &name, success);
        }
        let account_names = match &login {
            LoginDecision::Success(success) if success.effects.display_other_accounts => {
                let conn = shared_bg
                    .db
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                crate::store::accounts_by_ip(&conn, &ip).unwrap_or_default()
            }
            _ => Vec::new(),
        };
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            apply_login_decision(
                &shared_bg,
                ctx,
                player,
                generation,
                &settings,
                &name,
                &ip,
                login,
                account_names,
            );
            Ok(())
        });
    });
}
