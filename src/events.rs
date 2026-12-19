//! Event registration and join/quit lifecycle (plan 2.1, 3.5).
#![allow(
    clippy::needless_pass_by_value,
    clippy::redundant_clone,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::map_unwrap_or,
    clippy::needless_borrow,
    clippy::unnecessary_mut_passed,
    reason = "event lifecycle code mirrors AuthMe ordering"
)]

use std::sync::Arc;

use soulshale_plugin::Concurrent;
use soulshale_plugin::event::{
    PlayerClientOptions, PlayerCustomClick, PlayerDeath, PlayerJoin, PlayerLeave,
    PlayerLocaleChange, PlayerLogin, PlayerPreLogin, PlayerRespawn, PlayerSpawnLocation,
};
use soulshale_plugin::prelude::*;
use soulshale_plugin::prop;
use soulshale_plugin::scheduler;

use crate::auth::{self, JoinDecision, JoinRequest, PreLoginDecision, PreLoginRequest};
use crate::limbo;
use crate::model::{
    DialogMode as ModelDialogMode, OnlinePlayer, PendingAuth, PlayerId, PreLoginInfo, now_ms,
};
use crate::protection;
use crate::runtime::{self, Shared};
use crate::teleport_policy::{
    FirstSpawnRequest, QuitLocationRequest, decide_first_spawn, decide_join_teleport,
    quit_location_to_save,
};
use crate::validation::Message;

fn locale_normalize(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    match lower.as_str() {
        "pt_br" => Some("br".to_owned()),
        "zh_cn" => Some("zhcn".to_owned()),
        "zh_tw" => Some("zhtw".to_owned()),
        "zh_hk" => Some("zhhk".to_owned()),
        other => Some(other.split('_').next().unwrap_or(other).to_owned()),
    }
}

fn cache_locale(shared: &Shared, uuid: Uuid, raw: &str) {
    let Some(locale) = locale_normalize(raw) else {
        return;
    };
    let player = PlayerId(uuid);
    shared
        .locale
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(player, locale.clone());
    if let Some(state) = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_mut(&player)
    {
        state.locale = Some(locale);
    }
}

/// Registers all events (lifecycle, locale, dialog, protection).
pub fn register<P>(load: &mut Load<P, Concurrent>, shared: Arc<Shared>) -> Result<()>
where
    P: Send + Sync + 'static,
{
    let s = Arc::clone(&shared);
    load.on::<PlayerPreLogin>().handle(move |_, _ctx, event| {
        handle_pre_login(&s, event);
        Ok(())
    })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerLogin>().handle(move |_, _ctx, _event| {
        let _ = &s;
        Ok(())
    })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerJoin>().handle(move |_, ctx, event| {
        handle_join(&s, ctx, event);
        Ok(())
    })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerLeave>().handle(move |_, ctx, event| {
        handle_leave(&s, ctx, event);
        Ok(())
    })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerDeath>().handle(move |_, _ctx, event| {
        let player = PlayerId(event.player());
        shared_death_mark(&s, player);
        Ok(())
    })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerRespawn>().handle(move |_, _ctx, event| {
        s.dead_players
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&PlayerId(event.player()));
        Ok(())
    })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerClientOptions>()
        .handle(move |_, _ctx, event| {
            cache_locale(&s, event.player(), event.locale());
            Ok(())
        })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerLocaleChange>()
        .handle(move |_, _ctx, event| {
            cache_locale(&s, event.player(), event.locale());
            Ok(())
        })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerSpawnLocation>()
        .handle(move |_, _ctx, _event| {
            let _ = &s;
            Ok(())
        })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerCustomClick>()
        .handle(move |_, ctx, event| {
            crate::dialog::handle_custom_click(
                &s,
                ctx,
                PlayerId(event.player()),
                event.id(),
                event.payload(),
            );
            Ok(())
        })?;

    // Protection handlers.
    protection::register(load, shared)?;
    Ok(())
}

fn shared_death_mark(shared: &Shared, player: PlayerId) {
    shared
        .dead_players
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(player);
}

fn handle_pre_login(shared: &Arc<Shared>, event: &mut soulshale_plugin::event::LoginEvent<'_>) {
    let name = event.name().to_owned();
    let ip = event.address().to_owned();
    let hostname = Some(event.hostname().to_owned()).filter(|s| !s.is_empty());
    let player = PlayerId(event.player());
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    shared
        .prelogin
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            name.to_ascii_lowercase(),
            PreLoginInfo {
                name: name.clone(),
                id: player,
                ip: ip.clone(),
                hostname: hostname.clone(),
            },
        );
    let auth_row = {
        let conn = shared
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::store::get_auth(&conn, &name).ok().flatten()
    };
    let online_same_name_other_uuid = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .values()
        .any(|state| state.name.eq_ignore_ascii_case(&name) && state.id != player);
    let request = PreLoginRequest {
        name: &name,
        ip: &ip,
        hostname: hostname.as_deref(),
        auth: auth_row.as_ref(),
        online_same_name_other_uuid,
    };
    let decision = auth::decide_pre_login(&settings, &request);
    match decision {
        PreLoginDecision::Allowed(allowed) => {
            if allowed.update_real_name
                && let Some(auth_row) = &auth_row
            {
                let mut updated = auth_row.clone();
                updated.real_name.clone_from(&name);
                let conn = shared
                    .db
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = crate::store::save_auth(&conn, &updated);
            }
        }
        PreLoginDecision::Kick { message, ban_ip } => {
            let lines = runtime::render_message(shared, None, &message);
            let reason = lines
                .iter()
                .map(|line| line.as_str().to_owned())
                .collect::<Vec<_>>()
                .join("\n");
            event.set_message(&Text::plain(reason));
            if ban_ip {
                log_warn(&format!("authme: unsafe IP rejected at pre-login: {ip}"));
            }
            shared
                .prelogin
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&name.to_ascii_lowercase());
        }
    }
}

fn log_warn(message: &str) {
    soulshale_plugin::raw::log(soulshale_plugin::abi::log_level::WARN, message);
}

fn set_game_mode(ctx: &Ctx<'_>, uuid: Uuid, mode: u32) {
    let entity = ctx.entity(uuid);
    let _ = entity.set(prop::PLAYER_GAME_MODE, &Value::int(i64::from(mode)));
}

fn handle_join(
    shared: &Arc<Shared>,
    ctx: &Ctx<'_>,
    event: &mut soulshale_plugin::event::PlayerJoinEvent<'_>,
) {
    let uuid = event.player();
    let player = PlayerId(uuid);
    let name = event.name().to_owned();
    let prelogin = shared
        .prelogin
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&name.to_ascii_lowercase());
    let ip = prelogin
        .as_ref()
        .map(|info| info.ip.clone())
        .filter(|ip| !ip.is_empty())
        .unwrap_or_default();
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let exists = {
        let conn = shared
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::store::exists(&conn, &name).unwrap_or(false)
    };
    let others_on_ip = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .values()
        .filter(|state| state.id != player && state.ip == ip)
        .count();
    let allow_multiple = Player::new(uuid)
        .has_permission(crate::model::perm::ALLOW_MULTIPLE_ACCOUNTS)
        .unwrap_or(false);
    let bypass_survival = Player::new(uuid)
        .has_permission(crate::model::perm::BYPASS_FORCE_SURVIVAL)
        .unwrap_or(false);
    let current_mode = ctx
        .entity(uuid)
        .get(prop::PLAYER_GAME_MODE)
        .ok()
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as u32;
    let request = JoinRequest {
        name: &name,
        ip: &ip,
        registered: exists,
        others_on_ip,
        allow_multiple_accounts: allow_multiple,
        game_mode_survival: current_mode == soulshale_plugin::abi::game_mode::SURVIVAL,
        bypass_force_survival: bypass_survival,
    };
    let decision = auth::decide_join(&settings, &request);
    if let JoinDecision::Kick { message } = &decision {
        runtime::kick_notice(shared, player, message);
        return;
    }
    if settings.registration.remove_join_message {
        event.set_message(&Text::plain(""));
    }
    shared
        .dead_players
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&player);
    let location = crate::teleport::player_location(uuid).unwrap_or_default();
    let persisted = {
        let map = shared
            .limbo_persisted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&crate::model::uuid_to_string(uuid)).cloned()
    };
    let generation = {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = online
            .get(&player)
            .map(|state| state.generation.saturating_add(1))
            .unwrap_or_else(|| now_ms().max(1) as u64);
        let locale = shared
            .locale
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&player)
            .cloned();
        online.insert(
            player,
            OnlinePlayer {
                id: player,
                name: name.clone(),
                ip: ip.clone(),
                authenticated: false,
                locale,
                limbo: None,
                generation: next,
                joined_at_ms: now_ms(),
                registered: exists,
                pending: PendingAuth::None,
                menu_title: None,
                dialog: None,
            },
        );
        next
    };
    let set_survival = matches!(
        decision,
        JoinDecision::RequireLogin { set_survival: true }
            | JoinDecision::RequireRegister {
                set_survival: true,
                ..
            }
            | JoinDecision::OptionalRegistration { set_survival: true }
    );
    if set_survival {
        set_game_mode(ctx, uuid, soulshale_plugin::abi::game_mode::SURVIVAL);
    }
    match decision {
        JoinDecision::Unrestricted => {
            mark_unrestricted(shared, player);
            crate::hooks::run_event(shared, player, crate::hooks::HookEvent::Join);
            return;
        }
        JoinDecision::Kick { .. } => return,
        JoinDecision::OptionalRegistration { .. } => {
            // Optional registration: clear limbo, treat as unrestricted for protection.
            mark_unrestricted(shared, player);
            let optional_unregistered = true;
            let teleport = decide_join_teleport(&settings, optional_unregistered);
            if teleport == crate::teleport_policy::TeleportDecision::ToSpawn {
                let _ = crate::teleport::teleport_to_spawn(shared, uuid);
            }
            run_first_spawn(shared, ctx, player, &settings, false, exists);
            send_welcome(shared, player);
            crate::hooks::run_event(shared, player, crate::hooks::HookEvent::Join);
            return;
        }
        JoinDecision::RequireLogin { .. } | JoinDecision::RequireRegister { .. } => {}
    }
    let pending = match decision {
        JoinDecision::RequireRegister { .. } => PendingAuth::Register,
        _ => PendingAuth::Login,
    };
    let limbo = limbo::capture_limbo(ctx, uuid, location.clone(), persisted.as_ref());
    {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = online.get_mut(&player)
            && state.generation == generation
        {
            state.limbo = Some(limbo.clone());
            state.pending = pending;
        }
    }
    limbo::enter_limbo(shared, ctx, player, generation, pending);
    let join_teleport = decide_join_teleport(&settings, false);
    if join_teleport == crate::teleport_policy::TeleportDecision::ToSpawn {
        let _ = crate::teleport::teleport_to_spawn(shared, uuid);
    }
    run_first_spawn(shared, ctx, player, &settings, false, exists);
    if settings.registration.delay_join_message && exists {
        send_welcome(shared, player);
    }
    crate::hooks::run_event(shared, player, crate::hooks::HookEvent::Join);
    let shared_bg = Arc::clone(shared);
    let settings_bg = Arc::clone(&settings);
    let name_bg = name.clone();
    let ip_bg = ip.clone();
    let _ = scheduler::run_async(move || {
        let auth_row = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::get_auth(&conn, &name_bg).ok().flatten()
        };
        if pending == PendingAuth::Register || auth_row.is_none() {
            let _ = scheduler::run_on(Owner::of_entity(uuid), 0, move |ctx| {
                if !is_current(&shared_bg, player, generation) {
                    return Ok(());
                }
                if settings_bg.registration_enabled() {
                    show_prompt(&shared_bg, ctx, player, PendingAuth::Register);
                } else {
                    mark_unrestricted(&shared_bg, player);
                }
                Ok(())
            });
            return;
        }
        let Some(auth_row) = auth_row else {
            return;
        };
        let session =
            crate::session::check_session(&settings_bg, Some(&auth_row), &ip_bg, now_ms());
        if session.is_valid() {
            let login =
                auth::complete_login(&settings_bg, &name_bg, &ip_bg, &auth_row, now_ms(), true);
            if let auth::LoginDecision::Success(success) = &login {
                persist_session_resume(&shared_bg, &settings_bg, &name_bg, success);
            }
            let session_accounts = match &login {
                auth::LoginDecision::Success(success) if success.effects.display_other_accounts => {
                    let conn = shared_bg
                        .db
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    crate::store::accounts_by_ip(&conn, &ip_bg).unwrap_or_default()
                }
                _ => Vec::new(),
            };
            let _ = scheduler::run_on(Owner::of_entity(uuid), 0, move |ctx| {
                if !is_current(&shared_bg, player, generation) {
                    return Ok(());
                }
                let cancelled = false;
                if crate::session::should_resume_session(session, cancelled) {
                    runtime::send_notice(
                        &shared_bg,
                        player,
                        &crate::session::valid_session_message(),
                    );
                    crate::hooks::run_event(
                        &shared_bg,
                        player,
                        crate::hooks::HookEvent::SessionLogin,
                    );
                    if let auth::LoginDecision::Success(success) = login {
                        runtime::apply_login_success(
                            &shared_bg,
                            ctx,
                            player,
                            generation,
                            *success,
                            None,
                            session_accounts,
                        );
                    }
                }
                Ok(())
            });
            return;
        }
        // Invalid or expired session: clear flags, send invalid_session, fall through to limbo.
        if crate::session::should_clear_session_flags(session, false) {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = crate::store::set_session(&conn, &name_bg, false);
            let _ = crate::store::set_logged(&conn, &name_bg, false);
        }
        let invalid_message = crate::session::session_message(session);
        let _ = scheduler::run_on(Owner::of_entity(uuid), 0, move |ctx| {
            if !is_current(&shared_bg, player, generation) {
                return Ok(());
            }
            if let Some(message) = invalid_message {
                runtime::send_notice(&shared_bg, player, &message);
            }
            show_prompt(&shared_bg, ctx, player, PendingAuth::Login);
            Ok(())
        });
    });
}

fn persist_session_resume(
    shared: &Shared,
    settings: &crate::settings::Settings,
    name: &str,
    success: &auth::LoginSuccess,
) {
    let conn = shared
        .db
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = crate::store::update_session(
        &conn,
        name,
        success.auth.ip.as_deref().unwrap_or_default(),
        success.auth.last_login,
        &success.auth.real_name,
    );
    let _ = crate::store::set_logged(&conn, name, true);
    let _ = crate::store::set_session(&conn, name, settings.sessions.enabled);
}

fn is_current(shared: &Shared, player: PlayerId, generation: u64) -> bool {
    shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&player)
        .is_some_and(|state| state.generation == generation)
}

fn mark_unrestricted(shared: &Shared, player: PlayerId) {
    if let Some(state) = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_mut(&player)
    {
        state.registered = false;
        state.authenticated = true;
        state.pending = PendingAuth::None;
        state.limbo = None;
    }
    limbo::cancel_tasks(shared, player);
}

fn show_prompt(shared: &Arc<Shared>, ctx: &Ctx<'_>, player: PlayerId, pending: PendingAuth) {
    let mode = match pending {
        PendingAuth::Register => ModelDialogMode::Register,
        _ => ModelDialogMode::Login,
    };
    let shown = crate::dialog::show_post_join_dialog(shared, ctx, player, mode);
    if !shown {
        let path = match pending {
            PendingAuth::Register => "registration.register_request",
            _ => "login.login_request",
        };
        runtime::send_message(shared, player, path, &[]);
    }
}

fn run_first_spawn(
    shared: &Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    settings: &crate::settings::Settings,
    played_before: bool,
    registered: bool,
) {
    let defined = shared
        .spawns
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .first_spawn()
        .is_some();
    let request = FirstSpawnRequest {
        first_spawn_defined: defined,
        played_before,
        registered,
    };
    if decide_first_spawn(settings, request)
        == crate::teleport_policy::TeleportDecision::ToFirstSpawn
    {
        let _ = crate::teleport::teleport_to_first_spawn(shared, player.uuid());
        let _ = ctx;
    }
}

fn send_welcome(shared: &Shared, player: PlayerId) {
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if !settings.registration.use_welcome_message {
        return;
    }
    let Ok(text) = std::fs::read_to_string(shared.data_dir.join("welcome.txt")) else {
        return;
    };
    if text.trim().is_empty() {
        return;
    }
    let name = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&player)
        .map(|state| state.name.clone())
        .unwrap_or_default();
    let tags = [
        ("PLAYER", name.as_str()),
        ("DISPLAYNAME", name.as_str()),
        ("IP", ""),
    ];
    for line in crate::messages::render_welcome(&text, &tags) {
        let _ = Player::new(player.uuid()).send(line);
    }
}

fn handle_leave(
    shared: &Arc<Shared>,
    ctx: &Ctx<'_>,
    event: &soulshale_plugin::event::PlayerJoinEvent<'_>,
) {
    let uuid = event.player();
    let player = PlayerId(uuid);
    let was_dead = shared
        .dead_players
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&player);
    let state = {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online.remove(&player)
    };
    let Some(state) = state else {
        return;
    };
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if state.authenticated {
        let live = crate::teleport::player_location(uuid).unwrap_or_default();
        let respawn = live.clone();
        let quit = quit_location_to_save(
            &settings,
            &QuitLocationRequest {
                authenticated: state.authenticated,
                dead: was_dead,
                live_location: &live,
                respawn_location: &respawn,
            },
        );
        {
            let conn = shared
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = crate::store::update_session(
                &conn,
                &state.name,
                &state.ip,
                Some(now_ms()),
                &state.name,
            );
            let _ = crate::store::set_logged(&conn, &state.name, false);
            let _ = crate::store::set_session(&conn, &state.name, settings.sessions.enabled);
            if let Some(quit) = &quit {
                let _ = crate::store::update_quit_loc(&conn, &state.name, quit);
            }
        }
        // Restore any remaining limbo values synchronously, then cancel tasks.
        limbo::restore_on_leave(shared, ctx, player);
        {
            // Hook context needs online state; run with explicit context via run_entries.
            let entries = crate::hooks::entries_for(shared, crate::hooks::HookEvent::Logout);
            crate::hooks::run_entries(
                shared,
                player,
                entries,
                state.name.clone(),
                state.ip.clone(),
            );
        }
    } else {
        limbo::restore_on_leave(shared, ctx, player);
    }
    let _ = event;
    let _ = Message::new("misc.logout");
}
