//! Limbo capture, restriction application, exact restore and crash-safe persistence.
#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::map_unwrap_or,
    reason = "limbo persistence uses game float values"
)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use soulshale_plugin::prelude::*;
use soulshale_plugin::prop;
use soulshale_plugin::scheduler::TaskId;
use soulshale_plugin::{Key, Player, Uuid};

use crate::model::{Limbo, PendingAuth, PlayerId, StoredLocation};
use crate::runtime::{Shared, render_for};
use crate::settings::Settings;
use crate::teleport::{player_location, teleport_to_spawn};
use crate::teleport_policy::{self, merge_limbo, restore_limbo};

const BLINDNESS: &str = "minecraft:blindness";
const DEFAULT_DISABLED_TIMEOUT_SECS: i64 = 99999;

/// Path of `limbo.json` inside the plugin data folder.
pub fn limbo_path(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("limbo.json")
}

fn limbo_to_json(limbo: &Limbo) -> serde_json::Value {
    serde_json::json!({
        "world": limbo.join_location.world,
        "x": limbo.join_location.x,
        "y": limbo.join_location.y,
        "z": limbo.join_location.z,
        "yaw": limbo.join_location.yaw,
        "pitch": limbo.join_location.pitch,
        "allow_flight": limbo.allow_flight,
        "may_fly": limbo.may_fly,
        "flying": limbo.flying,
        "walk_speed": limbo.walk_speed,
        "fly_speed": limbo.fly_speed,
        "persisted_at": limbo.persisted_at,
    })
}

fn limbo_from_json(value: &serde_json::Value) -> Option<Limbo> {
    let world = value.get("world")?.as_str()?.to_owned();
    Some(Limbo {
        join_location: StoredLocation {
            x: value.get("x")?.as_f64()?,
            y: value.get("y")?.as_f64()?,
            z: value.get("z")?.as_f64()?,
            world,
            yaw: value
                .get("yaw")
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(0.0) as f32,
            pitch: value
                .get("pitch")
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(0.0) as f32,
        },
        allow_flight: value
            .get("allow_flight")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        may_fly: value
            .get("may_fly")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        flying: value
            .get("flying")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        walk_speed: value
            .get("walk_speed")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.2) as f32,
        fly_speed: value
            .get("fly_speed")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.1) as f32,
        persisted_at: value
            .get("persisted_at")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0),
    })
}

/// Loads `limbo.json`; invalid entries are skipped and a missing file is empty.
pub fn load_persisted(data_dir: &std::path::Path) -> HashMap<String, Limbo> {
    let path = data_dir.join("limbo.json");
    let Ok(text) = fs::read_to_string(&path) else {
        return HashMap::new();
    };
    let Ok(root) = serde_json::from_str::<serde_json::Value>(&text) else {
        return HashMap::new();
    };
    let Some(players) = root.get("players").and_then(serde_json::Value::as_object) else {
        return HashMap::new();
    };
    players
        .iter()
        .filter_map(|(uuid, value)| Some((uuid.clone(), limbo_from_json(value)?)))
        .collect()
}

/// Writes the persisted map atomically (temp file + rename).
pub fn save_persisted(shared: &Shared) -> Result<()> {
    let map = shared
        .limbo_persisted
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut players = serde_json::Map::new();
    for (uuid, limbo) in map.iter() {
        players.insert(uuid.clone(), limbo_to_json(limbo));
    }
    let text = serde_json::to_string_pretty(&serde_json::json!({ "players": players }))
        .map_err(|e| Error::msg(format!("limbo.json: {e}")))?;
    let path = limbo_path(&shared.data_dir);
    let tmp = shared.data_dir.join("limbo.json.tmp");
    fs::write(&tmp, text).map_err(|e| Error::msg(format!("limbo.json temp: {e}")))?;
    fs::rename(&tmp, &path).map_err(|e| Error::msg(format!("limbo.json rename: {e}")))?;
    Ok(())
}

/// Stores and persists one player's limbo entry.
pub fn persist_limbo(shared: &Shared, player: PlayerId, limbo: Limbo) {
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if !settings.limbo.persistence {
        return;
    }
    {
        let mut map = shared
            .limbo_persisted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(crate::model::uuid_to_string(player.uuid()), limbo);
    }
    let _ = save_persisted(shared);
}

/// Removes and persists the deletion of one player's limbo entry.
pub fn remove_persisted(shared: &Shared, player: PlayerId) {
    let changed = {
        let mut map = shared
            .limbo_persisted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(&crate::model::uuid_to_string(player.uuid()))
            .is_some()
    };
    if changed {
        let _ = save_persisted(shared);
    }
}

fn entity_bool(ctx: &Ctx<'_>, uuid: Uuid, prop: u32) -> Option<bool> {
    ctx.entity(uuid).get(prop).ok().and_then(|v| v.as_bool())
}

fn entity_f64(ctx: &Ctx<'_>, uuid: Uuid, prop: u32) -> Option<f64> {
    ctx.entity(uuid).get(prop).ok().and_then(|v| v.as_f64())
}

/// Captures the player's current limbo values and merges with a persisted limbo.
pub fn capture_limbo(
    ctx: &Ctx<'_>,
    uuid: Uuid,
    join_location: StoredLocation,
    persisted: Option<&Limbo>,
) -> Limbo {
    let may_fly = entity_bool(ctx, uuid, prop::PLAYER_MAY_FLY).unwrap_or(false);
    let new = Limbo {
        join_location,
        allow_flight: may_fly,
        may_fly,
        flying: entity_bool(ctx, uuid, prop::PLAYER_FLYING).unwrap_or(false),
        walk_speed: entity_f64(ctx, uuid, prop::PLAYER_WALK_SPEED)
            .unwrap_or(f64::from(teleport_policy::DEFAULT_WALK_SPEED)) as f32,
        fly_speed: entity_f64(ctx, uuid, prop::PLAYER_FLY_SPEED)
            .unwrap_or(f64::from(teleport_policy::DEFAULT_FLY_SPEED)) as f32,
        persisted_at: crate::model::now_ms(),
    };
    merge_limbo(&new, persisted)
}

/// Timeout in seconds for the current pending state (`0`/negative disables the kick).
pub fn timeout_seconds(settings: &Settings, pending: PendingAuth) -> i64 {
    match pending {
        PendingAuth::Register => settings.restrictions.register_timeout,
        PendingAuth::Login | PendingAuth::None => settings.restrictions.login_timeout,
    }
}

fn effect_ticks(timeout_secs: i64) -> i32 {
    let secs = if timeout_secs <= 0 {
        DEFAULT_DISABLED_TIMEOUT_SECS
    } else {
        timeout_secs
    };
    i32::try_from(secs.saturating_mul(20)).unwrap_or(i32::MAX)
}

/// Applies baseline limbo restrictions (no flight, no movement when configured, blindness).
pub fn apply_restrictions(ctx: &Ctx<'_>, uuid: Uuid, settings: &Settings, timeout_secs: i64) {
    let entity = ctx.entity(uuid);
    let _ = entity.set(prop::PLAYER_MAY_FLY, &Value::int(0));
    let _ = entity.set(prop::PLAYER_FLYING, &Value::int(0));
    if !settings.restrictions.allow_movement {
        let _ = entity.set(prop::PLAYER_WALK_SPEED, &Value::float(0.0));
        let _ = entity.set(prop::PLAYER_FLY_SPEED, &Value::float(0.0));
    }
    let ticks = effect_ticks(timeout_secs);
    let _ = entity.set(prop::NO_DAMAGE_TICKS, &Value::int(i64::from(ticks)));
    if settings.registration.apply_blind_effect
        && let Ok(key) = Key::of(BLINDNESS)
    {
        let _ = entity.add_effect(key, ticks, 1, 0);
    }
}

/// Cancels and forgets the scheduled prompt/timeout tasks of a player.
pub fn cancel_tasks(shared: &Shared, player: PlayerId) {
    let removed = shared
        .tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&player);
    if let Some(tasks) = removed {
        for task in tasks {
            let _ = task.cancel();
        }
    }
}

fn remember_task(shared: &Shared, player: PlayerId, task: TaskId) {
    shared
        .tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(player)
        .or_default()
        .push(task);
}

fn kick_timeout(shared: &Shared, player: PlayerId, generation: u64, pending: PendingAuth) {
    let still = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online.get(&player).is_some_and(|state| {
            state.generation == generation && !state.authenticated && state.pending == pending
        })
    };
    if !still {
        return;
    }
    let path = match pending {
        PendingAuth::Register => "registration.timeout_kick",
        _ => "login.timeout_kick",
    };
    let lines = render_for(shared, Some(player), path, &[]);
    let reason = lines
        .iter()
        .map(|line| line.as_str().to_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let _ = Player::new(player.uuid()).kick(reason);
}

fn send_prompt(shared: &Shared, player: PlayerId, generation: u64, pending: PendingAuth) {
    let still = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online.get(&player).is_some_and(|state| {
            state.generation == generation && !state.authenticated && state.pending == pending
        })
    };
    if !still {
        return;
    }
    let path = match pending {
        PendingAuth::Register => "registration.register_request",
        _ => "login.login_request",
    };
    crate::runtime::send_message(shared, player, path, &[]);
}

/// Starts timeout and repeating prompt tasks for the player's pending state.
pub fn start_tasks(
    shared: &std::sync::Arc<Shared>,
    player: PlayerId,
    generation: u64,
    pending: PendingAuth,
) {
    cancel_tasks(shared, player);
    if pending == PendingAuth::None {
        return;
    }
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let timeout = timeout_seconds(&settings, pending);
    if timeout > 0 {
        let shared_clone = std::sync::Arc::clone(shared);
        let ticks = u64::try_from(timeout.saturating_mul(20)).unwrap_or(u64::MAX);
        if let Ok(task) = scheduler::run_on(Owner::of_entity(player.uuid()), ticks, move |_ctx| {
            kick_timeout(&shared_clone, player, generation, pending);
            Ok(())
        }) {
            remember_task(shared, player, task);
        }
    }
    let interval = settings.registration.message_interval.max(1);
    let period = u64::from(interval) * 20;
    let shared_clone = std::sync::Arc::clone(shared);
    if let Ok(task) = scheduler::every(
        Owner::of_entity(player.uuid()),
        period,
        period,
        move |_ctx| {
            send_prompt(&shared_clone, player, generation, pending);
            Ok(())
        },
    ) {
        remember_task(shared, player, task);
    }
}

fn apply_restore_plan(
    ctx: &Ctx<'_>,
    uuid: Uuid,
    shared: &Shared,
    limbo: &Limbo,
    settings: &Settings,
) {
    let current_walk = entity_f64(ctx, uuid, prop::PLAYER_WALK_SPEED)
        .unwrap_or(f64::from(teleport_policy::DEFAULT_WALK_SPEED)) as f32;
    let current_fly = entity_f64(ctx, uuid, prop::PLAYER_FLY_SPEED)
        .unwrap_or(f64::from(teleport_policy::DEFAULT_FLY_SPEED)) as f32;
    let plan = restore_limbo(settings, limbo, current_walk, current_fly);
    let entity = ctx.entity(uuid);
    if let Some(may_fly) = plan.may_fly {
        let _ = entity.set(prop::PLAYER_MAY_FLY, &Value::int(i64::from(may_fly)));
    }
    if let Some(flying) = plan.flying {
        let _ = entity.set(prop::PLAYER_FLYING, &Value::int(i64::from(flying)));
    }
    let _ = entity.set(
        prop::PLAYER_WALK_SPEED,
        &Value::float(f64::from(plan.walk_speed)),
    );
    let _ = entity.set(
        prop::PLAYER_FLY_SPEED,
        &Value::float(f64::from(plan.fly_speed)),
    );
    let _ = entity.set(
        prop::NO_DAMAGE_TICKS,
        &Value::int(i64::from(plan.no_damage_ticks)),
    );
    if plan.remove_blindness
        && let Ok(key) = Key::of(BLINDNESS)
    {
        let _ = entity.remove_effect(key);
    }
    let _ = shared;
}

/// Restores limbo values recorded in `online.limbo`, cancels tasks and clears persistence.
pub fn restore(shared: &std::sync::Arc<Shared>, ctx: &Ctx<'_>, player: PlayerId) -> bool {
    let limbo = {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online.get_mut(&player).and_then(|state| state.limbo.take())
    };
    cancel_tasks(shared, player);
    remove_persisted(shared, player);
    let Some(limbo) = limbo else {
        return false;
    };
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    apply_restore_plan(ctx, player.uuid(), shared, &limbo, &settings);
    true
}

/// Applies unauth limbo restrictions, persists the limbo and starts prompt/timeout tasks.
pub fn enter_limbo(
    shared: &std::sync::Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    generation: u64,
    pending: PendingAuth,
) {
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let timeout = timeout_seconds(&settings, pending);
    apply_restrictions(ctx, player.uuid(), &settings, timeout);
    let limbo = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online.get(&player).cloned()
    };
    if let Some(state) = limbo {
        if let Some(limbo) = state.limbo.clone() {
            persist_limbo(shared, player, limbo);
        }
        start_tasks(shared, player, generation, pending);
    }
}

/// Re-applies limbo restrictions without capturing new values (respawn, logout).
pub fn reapply(
    shared: &std::sync::Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    pending: PendingAuth,
) {
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let timeout = timeout_seconds(&settings, pending);
    apply_restrictions(ctx, player.uuid(), &settings, timeout);
    let generation = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online.get(&player).map(|state| state.generation)
    };
    if let Some(generation) = generation {
        start_tasks(shared, player, generation, pending);
    }
}

/// Replaces the pending prompt tasks after registration changes pending state.
pub fn switch_pending(
    shared: &std::sync::Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    pending: PendingAuth,
) {
    let generation = {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match online.get_mut(&player) {
            Some(state) => {
                state.pending = pending;
                state.generation
            }
            None => return,
        }
    };
    if pending == PendingAuth::None {
        cancel_tasks(shared, player);
        return;
    }
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let timeout = timeout_seconds(&settings, pending);
    apply_restrictions(ctx, player.uuid(), &settings, timeout);
    start_tasks(shared, player, generation, pending);
}

/// Restores limbo synchronously on quit/shutdown and removes the persisted entry.
pub fn restore_on_leave(shared: &std::sync::Arc<Shared>, ctx: &Ctx<'_>, player: PlayerId) {
    cancel_tasks(shared, player);
    let limbo = {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online.get_mut(&player).and_then(|state| state.limbo.take())
    };
    if let Some(limbo) = limbo {
        let settings = shared
            .settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        apply_restore_plan(ctx, player.uuid(), shared, &limbo, &settings);
    }
    let removed = {
        let mut map = shared
            .limbo_persisted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(&crate::model::uuid_to_string(player.uuid()))
            .is_some()
    };
    if removed {
        let _ = save_persisted(shared);
    }
}

/// Quits an unauthenticated player after restoring limbo; used on shutdown.
pub fn teleport_to_join_after_logout(shared: &Shared, player: PlayerId) {
    let location = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online.get(&player).and_then(|state| state.limbo.clone())
    };
    if let Some(limbo) = location {
        let _ = crate::teleport::teleport_to(player.uuid(), &limbo.join_location);
    } else if let Some(loc) = player_location(player.uuid()) {
        let _ = teleport_to_spawn(shared, player.uuid());
        let _ = loc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limbo_json_round_trip() {
        let limbo = Limbo {
            join_location: StoredLocation {
                x: 1.5,
                y: 64.0,
                z: -3.25,
                world: "world".to_owned(),
                yaw: 0.5,
                pitch: 10.0,
            },
            allow_flight: true,
            may_fly: false,
            flying: true,
            walk_speed: 0.0,
            fly_speed: 0.1,
            persisted_at: 1234,
        };
        let json = serde_json::json!({ "players": { "u": limbo_to_json(&limbo) } });
        let text = serde_json::to_string(&json).expect("json");
        let root: serde_json::Value = serde_json::from_str(&text).expect("parse");
        let parsed = limbo_from_json(&root["players"]["u"]).expect("limbo");
        assert_eq!(parsed, limbo);
    }

    #[test]
    fn disabled_timeout_uses_long_blindness() {
        assert_eq!(effect_ticks(0), DEFAULT_DISABLED_TIMEOUT_SECS as i32 * 20);
        assert_eq!(effect_ticks(30), 600);
        assert_eq!(effect_ticks(-5), DEFAULT_DISABLED_TIMEOUT_SECS as i32 * 20);
    }
}
