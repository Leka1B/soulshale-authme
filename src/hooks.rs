//! Command hooks (`commands.yml` equivalent) according to plan 2.6 / 3.7.
#![allow(
    clippy::needless_pass_by_value,
    clippy::too_many_arguments,
    clippy::map_unwrap_or,
    reason = "hook dispatch needs explicit context"
)]

use std::sync::Arc;

use soulshale_plugin::abi::commands::Sender as AbiSender;
use soulshale_plugin::abi::commands::sender as sender_kind;
use soulshale_plugin::prelude::*;
use soulshale_plugin::scheduler;
use soulshale_plugin::{Player, raw};

use crate::model::PlayerId;
use crate::runtime::Shared;
use crate::settings::HookEntry;
use crate::teleport_policy::{HookContext, HookExecutor, ScheduledHook, evaluate_hooks};

/// Hook events configured in `[hooks]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookEvent {
    Join,
    Login,
    SessionLogin,
    FirstLogin,
    Register,
    Unregister,
    Logout,
}

/// Collects the entries configured for an event.
pub fn entries_for(shared: &Shared, event: HookEvent) -> Vec<HookEntry> {
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match event {
        HookEvent::Join => settings.hooks.on_join.clone(),
        HookEvent::Login => settings.hooks.on_login.clone(),
        HookEvent::SessionLogin => settings.hooks.on_session_login.clone(),
        HookEvent::FirstLogin => settings.hooks.on_first_login.clone(),
        HookEvent::Register => settings.hooks.on_register.clone(),
        HookEvent::Unregister => settings.hooks.on_unregister.clone(),
        HookEvent::Logout => settings.hooks.on_logout.clone(),
    }
}

/// Runs a set of hook entries for a player; context comes from the online state.
pub fn run_event(shared: &Arc<Shared>, player: PlayerId, event: HookEvent) {
    let entries = entries_for(shared, event);
    if entries.is_empty() {
        return;
    }
    let context = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online
            .get(&player)
            .map(|state| (state.name.clone(), state.ip.clone()))
    };
    let Some((name, ip)) = context else {
        return;
    };
    run_entries(shared, player, entries, name, ip);
}

/// Runs explicit hook entries (used by admin/register paths where online state was set).
pub fn run_entries(
    shared: &Arc<Shared>,
    player: PlayerId,
    entries: Vec<HookEntry>,
    name: String,
    ip: String,
) {
    if entries.is_empty() {
        return;
    }
    let shared_bg = Arc::clone(shared);
    let name_bg = name.clone();
    let _ = scheduler::run_async(move || {
        let others = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::accounts_by_ip(&conn, &ip)
                .map(|accounts| {
                    accounts
                        .iter()
                        .filter(|account| !account.eq_ignore_ascii_case(&name_bg))
                        .count()
                })
                .unwrap_or(0)
        };
        let context = HookContext {
            player_name: &name_bg,
            nick: &name_bg,
            ip: &ip,
            country: "",
            accounts_on_ip: others,
        };
        let scheduled = evaluate_hooks(&entries, &context);
        if scheduled.is_empty() {
            return;
        }
        let shared_task = Arc::clone(&shared_bg);
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |_ctx| {
            for hook in scheduled {
                let delay = hook.delay;
                let owner = match hook.executor {
                    HookExecutor::Player => Owner::of_entity(player.uuid()),
                    HookExecutor::Console => Owner::Global,
                };
                let shared_clone = Arc::clone(&shared_task);
                let hook_clone = hook.clone();
                let _ = scheduler::run_on(owner, delay, move |ctx| {
                    dispatch(ctx, &shared_clone, player, &hook_clone);
                    Ok(())
                });
            }
            Ok(())
        });
    });
}

fn dispatch(ctx: &Ctx<'_>, shared: &Arc<Shared>, player: PlayerId, hook: &ScheduledHook) {
    match hook.executor {
        HookExecutor::Console => {
            let _ = soulshale_plugin::run_console(&hook.command);
        }
        HookExecutor::Player => {
            let _ = shared;
            let Ok(world) = Player::new(player.uuid()).info().map(|info| info.world) else {
                return;
            };
            let sender = AbiSender {
                size: soulshale_abi_size_sender(),
                kind: sender_kind::PLAYER,
                entity: player.uuid(),
                world,
                pos: soulshale_plugin::Vec3 {
                    x: 0.0,
                    y: 0.0,
                    z: 0.0,
                },
            };
            let _ = raw::commands::run(ctx, world, &sender, &hook.command);
        }
    }
}

fn soulshale_abi_size_sender() -> u32 {
    soulshale_plugin::record_size::<AbiSender>()
}
