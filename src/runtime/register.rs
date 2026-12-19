//! Registration flow: `/register`.

use std::sync::Arc;

use soulshale_plugin::prelude::*;
use soulshale_plugin::scheduler;

use crate::auth::{
    self, LoginDecision, LoginSuccess, RegisterAfter, RegisterDecision, RegisterRequest,
};
use crate::hash::hash;
use crate::model::{PendingAuth, PlayerId, now_ms};
use crate::validation::Message;

use super::{
    Shared, apply_login_success, has_permission, is_current, kick_notice, log_warn,
    online_snapshot, persist_login_row, send_message, send_notice, settings_of,
};

/// `/register <password> [confirm]` flow.
pub fn submit_register(
    shared: &Arc<Shared>,
    player: PlayerId,
    password: String,
    confirmation: Option<String>,
) {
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
    let shared_bg = Arc::clone(shared);
    let settings_bg = Arc::clone(&settings);
    let _ = scheduler::run_async(move || {
        let permit = shared_bg.hash_permits.acquire();
        let (already_registered, accounts_on_ip) = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                crate::store::exists(&conn, &name).unwrap_or(false),
                crate::store::accounts_by_ip(&conn, &ip).unwrap_or_default(),
            )
        };
        let online_now = is_current(&shared_bg, player, generation);
        let request = RegisterRequest {
            name: &name,
            ip: &ip,
            player_id: Some(player),
            authenticated: false,
            already_registered,
            accounts_on_ip: &accounts_on_ip,
            allow_multiple_accounts: allow_multiple,
            password: &password,
            confirmation: confirmation.as_deref(),
            player_online: online_now,
            now_ms: now_ms(),
        };
        let decision = auth::decide_register(&settings_bg, &request, |pw, lower| {
            hash(
                settings_bg.security.password_hash,
                pw,
                lower,
                &settings_bg.hash_config(),
            )
        });
        drop(permit);
        let mut auto_login: Option<LoginSuccess> = None;
        let mut auto_accounts: Vec<String> = Vec::new();
        if let RegisterDecision::Success(success) = &decision {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if crate::store::exists(&conn, &name).unwrap_or(true) {
                drop(conn);
                let shared_notice = Arc::clone(&shared_bg);
                let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |_ctx| {
                    send_notice(
                        &shared_notice,
                        player,
                        &Message::new("registration.name_taken"),
                    );
                    Ok(())
                });
                return;
            }
            let accounts = crate::store::accounts_by_ip(&conn, &ip).unwrap_or_default();
            if crate::auth::registration_ip_limit_exceeded(
                &settings_bg,
                allow_multiple,
                &ip,
                &accounts,
            ) {
                let error = crate::validation::ValidationError::MaxRegistrationExceeded {
                    max: settings_bg.restrictions.max_reg_per_ip,
                    count: accounts.len(),
                    names: accounts,
                };
                drop(conn);
                let shared_notice = Arc::clone(&shared_bg);
                let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |_ctx| {
                    send_notice(&shared_notice, player, &error.message());
                    Ok(())
                });
                return;
            }
            if let Err(error) = crate::store::save_auth(&conn, &success.auth) {
                drop(conn);
                let clear_shared = Arc::clone(&shared_bg);
                let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
                    crate::dialog::clear(&clear_shared, ctx, player);
                    send_notice(
                        &clear_shared,
                        player,
                        &Message::new("error.unexpected_error"),
                    );
                    let _ = error;
                    Ok(())
                });
                return;
            }
            drop(conn);
            if success.after == RegisterAfter::AutoLogin {
                let mut login_request = success.auth.clone();
                login_request.last_login = None;
                let login =
                    auth::complete_login(&settings_bg, &name, &ip, &login_request, now_ms(), true);
                if let LoginDecision::Success(login) = login {
                    persist_login_row(&shared_bg, &name, &login);
                    if login.effects.display_other_accounts {
                        let conn = shared_bg
                            .db
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        auto_accounts =
                            crate::store::accounts_by_ip(&conn, &ip).unwrap_or_default();
                    }
                    auto_login = Some(*login);
                }
            }
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            if !is_current(&shared_bg, player, generation) {
                return Ok(());
            }
            match decision {
                RegisterDecision::Invalid { error } => {
                    send_notice(&shared_bg, player, &error.message());
                }
                RegisterDecision::AlreadyAuthenticated { message }
                | RegisterDecision::RegistrationDisabled { message }
                | RegisterDecision::AlreadyRegistered { message }
                | RegisterDecision::MaxRegPerIpExceeded { message } => {
                    send_notice(&shared_bg, player, &message);
                }
                RegisterDecision::Offline => {}
                RegisterDecision::HashFailed { message } => {
                    log_warn(&format!("authme: register hash failed: {message}"));
                    send_notice(&shared_bg, player, &Message::new("error.unexpected_error"));
                }
                RegisterDecision::Success(success) => {
                    send_notice(&shared_bg, player, &success.message);
                    if success.run_register_hooks {
                        crate::hooks::run_event(
                            &shared_bg,
                            player,
                            crate::hooks::HookEvent::Register,
                        );
                    }
                    match &success.after {
                        RegisterAfter::Kick { message } => {
                            kick_notice(&shared_bg, player, message);
                        }
                        RegisterAfter::RequestLogin => {
                            if let Some(state) = shared_bg
                                .online
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(&player)
                            {
                                state.registered = true;
                            }
                            crate::limbo::switch_pending(
                                &shared_bg,
                                ctx,
                                player,
                                PendingAuth::Login,
                            );
                            send_message(&shared_bg, player, "login.login_request", &[]);
                        }
                        RegisterAfter::AutoLogin => {
                            if let Some(state) = shared_bg
                                .online
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(&player)
                            {
                                state.registered = true;
                            }
                            if let Some(login) = auto_login {
                                apply_login_success(
                                    &shared_bg,
                                    ctx,
                                    player,
                                    generation,
                                    login,
                                    None,
                                    auto_accounts,
                                );
                            }
                        }
                    }
                }
            }
            Ok(())
        });
    });
}
