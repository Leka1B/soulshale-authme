//! Account flows: `/logout`, `/changepassword`, `/unregister` and post-unregister reset.

use std::sync::Arc;

use soulshale_plugin::prelude::*;
use soulshale_plugin::scheduler;

use crate::auth::{self, ChangePasswordDecision, LogoutDecision, UnregisterDecision};
use crate::hash::{VerifyOutcome, hash, verify_configured};
use crate::model::{Limbo, PendingAuth, PlayerId, StoredLocation, now_ms};
use crate::validation::Message;

use super::{
    Shared, is_current, log_warn, online_snapshot, send_message, send_notice, settings_of,
};

/// `/logout` flow.
pub fn submit_logout(shared: &Arc<Shared>, player: PlayerId) {
    let Some((name, ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    let settings = settings_of(shared);
    let decision = auth::decide_logout(&settings, authenticated);
    let LogoutDecision::LoggedOut(effects) = decision else {
        if let LogoutDecision::NotLoggedIn { message } = decision {
            send_notice(shared, player, &message);
        }
        return;
    };
    let live = crate::teleport::player_location(player.uuid()).unwrap_or_default();
    let shared_bg = Arc::clone(shared);
    let settings_bg = Arc::clone(&settings);
    let _ = scheduler::run_async(move || {
        {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = crate::store::update_session(&conn, &name, &ip, Some(now_ms()), &name);
            let _ = crate::store::set_logged(&conn, &name, false);
            let _ = crate::store::set_session(&conn, &name, false);
            if effects.save_quit_location {
                let _ = crate::store::update_quit_loc(&conn, &name, &live);
            }
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            if !is_current(&shared_bg, player, generation) {
                return Ok(());
            }
            {
                let mut online = shared_bg
                    .online
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(state) = online.get_mut(&player) else {
                    return Ok(());
                };
                if !state.authenticated {
                    return Ok(());
                }
                state.authenticated = false;
                state.pending = if settings_bg.registration.force {
                    PendingAuth::Login
                } else {
                    PendingAuth::None
                };
                state.dialog = None;
                let limbo = captured_limbo_for(shared_bg.as_ref(), ctx, player, &live);
                state.limbo = Some(limbo.clone());
                crate::limbo::persist_limbo(&shared_bg, player, limbo);
            }
            crate::dialog::clear(&shared_bg, ctx, player);
            send_message(&shared_bg, player, "misc.logout", &[]);
            crate::hooks::run_event(&shared_bg, player, crate::hooks::HookEvent::Logout);
            let pending = if settings_bg.registration.force {
                PendingAuth::Login
            } else {
                PendingAuth::None
            };
            if pending != PendingAuth::None {
                crate::limbo::reapply(&shared_bg, ctx, player, pending);
            }
            if effects.teleport_on_join {
                let target = shared_bg
                    .online
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&player)
                    .and_then(|state| state.limbo.as_ref().map(|l| l.join_location.clone()));
                if let Some(location) = target {
                    let _ = crate::teleport::teleport_to(player.uuid(), &location);
                }
            }
            Ok(())
        });
    });
}

fn captured_limbo_for(
    shared: &Shared,
    ctx: &Ctx<'_>,
    player: PlayerId,
    location: &StoredLocation,
) -> Limbo {
    let persisted = {
        let map = shared
            .limbo_persisted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&crate::model::uuid_to_string(player.uuid()))
            .cloned()
    };
    crate::limbo::capture_limbo(ctx, player.uuid(), location.clone(), persisted.as_ref())
}

/// `/changepassword <old> <new>` flow.
pub fn submit_change_password(
    shared: &Arc<Shared>,
    player: PlayerId,
    old_password: String,
    new_password: String,
) {
    let Some((name, _ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    let settings = settings_of(shared);
    let shared_bg = Arc::clone(shared);
    let _ = scheduler::run_async(move || {
        let permit = shared_bg.hash_permits.acquire();
        let stored = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::get_auth(&conn, &name).ok().flatten()
        };
        let old_matches = stored.as_ref().is_some_and(|auth| {
            verify_configured(
                settings.security.password_hash,
                &settings.security.legacy_hashes,
                &old_password,
                &name.to_lowercase(),
                &auth.password,
                auth.salt.as_deref(),
            ) != VerifyOutcome::NoMatch
        });
        drop(permit);
        let decision = auth::decide_change_password(
            &settings,
            authenticated,
            old_matches,
            &name,
            &new_password,
            |pw, lower| {
                hash(
                    settings.security.password_hash,
                    pw,
                    lower,
                    &settings.hash_config(),
                )
            },
        );
        if let ChangePasswordDecision::Updated {
            hash: new_hash,
            salt,
            ..
        } = &decision
        {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = crate::store::update_password(&conn, &name, new_hash, salt.as_deref());
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            if !is_current(&shared_bg, player, generation) {
                return Ok(());
            }
            match decision {
                ChangePasswordDecision::NotLoggedIn { message } => {
                    send_notice(&shared_bg, player, &message);
                }
                ChangePasswordDecision::InvalidNewPassword { error } => {
                    send_notice(&shared_bg, player, &error.message());
                }
                ChangePasswordDecision::WrongPassword { message } => {
                    send_notice(&shared_bg, player, &message);
                }
                ChangePasswordDecision::HashFailed { message } => {
                    log_warn(&format!("authme: change password hash failed: {message}"));
                    send_notice(&shared_bg, player, &Message::new("error.unexpected_error"));
                }
                ChangePasswordDecision::Updated { message, .. } => {
                    crate::dialog::clear(&shared_bg, ctx, player);
                    send_notice(&shared_bg, player, &message);
                }
            }
            Ok(())
        });
    });
}

/// `/unregister <password>` flow.
pub fn submit_unregister(shared: &Arc<Shared>, player: PlayerId, password: String) {
    let Some((name, _ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    let settings = settings_of(shared);
    let shared_bg = Arc::clone(shared);
    let _ = scheduler::run_async(move || {
        let permit = shared_bg.hash_permits.acquire();
        let stored = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::get_auth(&conn, &name).ok().flatten()
        };
        let password_matches = stored.as_ref().is_some_and(|auth| {
            verify_configured(
                settings.security.password_hash,
                &settings.security.legacy_hashes,
                &password,
                &name.to_lowercase(),
                &auth.password,
                auth.salt.as_deref(),
            ) != VerifyOutcome::NoMatch
        });
        drop(permit);
        let decision = auth::decide_unregister(&settings, authenticated, password_matches);
        if let UnregisterDecision::Unregistered(_) = &decision {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = crate::store::delete_auth(&conn, &name);
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            if !is_current(&shared_bg, player, generation) {
                return Ok(());
            }
            match decision {
                UnregisterDecision::NotLoggedIn { message }
                | UnregisterDecision::WrongPassword { message } => {
                    send_notice(&shared_bg, player, &message);
                }
                UnregisterDecision::Unregistered(effects) => {
                    finish_unregister(&shared_bg, ctx, player, &effects);
                }
            }
            Ok(())
        });
    });
}

fn finish_unregister(
    shared: &Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    effects: &auth::UnregisterEffects,
) {
    let settings = settings_of(shared);
    let live = crate::teleport::player_location(player.uuid()).unwrap_or_default();
    {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = online.get_mut(&player) {
            state.authenticated = false;
            state.registered = false;
            state.dialog = None;
            state.pending = if effects.apply_limbo {
                PendingAuth::Register
            } else {
                PendingAuth::None
            };
            state.limbo = if effects.apply_limbo {
                Some(captured_limbo_for(shared, ctx, player, &live))
            } else {
                None
            };
        }
    }
    crate::dialog::clear(shared, ctx, player);
    if effects.apply_limbo {
        let limbo = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&player)
            .and_then(|state| state.limbo.clone());
        if let Some(limbo) = limbo {
            crate::limbo::persist_limbo(shared, player, limbo);
        }
        crate::limbo::reapply(shared, ctx, player, PendingAuth::Register);
        if effects.teleport_on_join {
            let _ = crate::teleport::teleport_to_spawn(shared, player.uuid());
        }
    }
    let _ = settings;
    send_notice(shared, player, &effects.message);
    if effects.run_unregister_hooks {
        crate::hooks::run_event(shared, player, crate::hooks::HookEvent::Unregister);
    }
}

/// Post-unregister online state reset (limbo/hooks/message), after the row was deleted.
pub fn reset_online_after_unregister(shared: &Arc<Shared>, player: PlayerId) {
    let settings = settings_of(shared);
    let effect_settings = settings.clone();
    let shared = Arc::clone(shared);
    if scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
        let effects = auth::UnregisterEffects {
            message: Message::new("unregister.success"),
            run_unregister_hooks: true,
            apply_limbo: effect_settings.registration.force,
            teleport_on_join: effect_settings.registration.force,
            apply_blind_effect: effect_settings.registration.force
                && effect_settings.registration.apply_blind_effect,
        };
        finish_unregister(&shared, ctx, player, &effects);
        Ok(())
    })
    .is_err()
    {
        log_warn("authme: failed to schedule unregister reset");
    }
}
