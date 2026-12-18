//! Pure teleport decisions (slice 1C).
//!
//! Teleport/spawn policy per plan 2.4, limbo restore rules, and command-hook
//! condition evaluation. The runtime performs the actual teleports and commands.

use crate::model::{Limbo, StoredLocation};
use crate::settings::{AllowFlightRestore, HookEntry, HookSpec, Settings, SpeedRestore};
use crate::validation::replace_placeholders_once;

/// `AuthMe` `LimboPlayer.DEFAULT_WALK_SPEED`.
pub const DEFAULT_WALK_SPEED: f32 = 0.2;
/// `AuthMe` `LimboPlayer.DEFAULT_FLY_SPEED`.
pub const DEFAULT_FLY_SPEED: f32 = 0.1;

/// Target of a teleport decided by the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeleportDecision {
    /// Do not teleport.
    Skip,
    /// Teleport to the `AuthMe` spawn (world spawn when undefined).
    ToSpawn,
    /// Teleport to the stored quit location.
    ToQuitLocation,
    /// Teleport to the remembered join location.
    ToJoinLocation,
    /// Teleport to the first spawn.
    ToFirstSpawn,
}

/// Join teleport: spawn only when allowed and the player is not an optional-auth unregistered user.
pub fn decide_join_teleport(settings: &Settings, optional_unregistered: bool) -> TeleportDecision {
    if !settings.restrictions.no_teleport
        && settings.restrictions.teleport_unauthed_to_spawn
        && !optional_unregistered
    {
        TeleportDecision::ToSpawn
    } else {
        TeleportDecision::Skip
    }
}

/// First-spawn teleport inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstSpawnRequest {
    pub first_spawn_defined: bool,
    /// `player.hasPlayedBefore()`.
    pub played_before: bool,
    /// An account row exists (`isAuthAvailable`).
    pub registered: bool,
}

/// First-spawn decision: new players and unregistered accounts go to the first spawn.
pub fn decide_first_spawn(settings: &Settings, request: FirstSpawnRequest) -> TeleportDecision {
    if settings.restrictions.no_teleport || !request.first_spawn_defined {
        return TeleportDecision::Skip;
    }
    if !request.played_before || !request.registered {
        TeleportDecision::ToFirstSpawn
    } else {
        TeleportDecision::Skip
    }
}

/// Inputs for the post-login teleport decision.
#[derive(Clone, Debug, PartialEq)]
pub struct LoginRestoreContext<'a> {
    /// Player's current location when login finishes.
    pub current_location: &'a StoredLocation,
    /// Limbo/original join location; `None` when unavailable (e.g. missing persisted limbo).
    pub join_location: Option<&'a StoredLocation>,
    /// Quit location stored on the account row.
    pub stored_quit_location: &'a StoredLocation,
}

fn same_position_and_world(first: &StoredLocation, second: &StoredLocation) -> bool {
    first.world == second.world
        && (first.x - second.x).abs() == 0.0
        && (first.y - second.y).abs() == 0.0
        && (first.z - second.z).abs() == 0.0
}

/// Decides the post-login teleport like `TeleportationService.teleportOnLogin`.
///
/// Order: `no_teleport`; `force_spawn_on_join` for listed join worlds; then with
/// `teleport_unauthed_to_spawn` the stored quit location (sentinel falls back to the
/// remembered join location) when `save_quit_location`, otherwise the join location.
/// Already being at the target position and world skips the teleport.
pub fn decide_login_teleport(
    settings: &Settings,
    context: &LoginRestoreContext<'_>,
) -> TeleportDecision {
    if settings.restrictions.no_teleport {
        return TeleportDecision::Skip;
    }
    if settings.restrictions.force_spawn_on_join
        && let Some(join) = context.join_location
        && settings
            .restrictions
            .force_spawn_worlds
            .iter()
            .any(|world| world == &join.world)
    {
        return TeleportDecision::ToSpawn;
    }
    if !settings.restrictions.teleport_unauthed_to_spawn {
        return TeleportDecision::Skip;
    }
    let (target, decision) = if settings.restrictions.save_quit_location {
        if context.stored_quit_location.is_sentinel() {
            let Some(join) = context.join_location else {
                return TeleportDecision::Skip;
            };
            (join, TeleportDecision::ToJoinLocation)
        } else {
            (
                context.stored_quit_location,
                TeleportDecision::ToQuitLocation,
            )
        }
    } else {
        let Some(join) = context.join_location else {
            return TeleportDecision::Skip;
        };
        (join, TeleportDecision::ToJoinLocation)
    };
    if same_position_and_world(target, context.current_location) {
        return TeleportDecision::Skip;
    }
    decision
}

/// Quit-location save inputs.
#[derive(Clone, Debug, PartialEq)]
pub struct QuitLocationRequest<'a> {
    pub authenticated: bool,
    pub dead: bool,
    pub live_location: &'a StoredLocation,
    /// Respawn/spawn location used when the player died and has not respawned yet.
    pub respawn_location: &'a StoredLocation,
}

/// Returns the location to save on quit, or `None` when it must not be saved.
///
/// Only authenticated quits with `save_quit_location` are stored; dead players
/// save the respawn/spawn location.
pub fn quit_location_to_save(
    settings: &Settings,
    request: &QuitLocationRequest<'_>,
) -> Option<StoredLocation> {
    if !settings.restrictions.save_quit_location || !request.authenticated {
        return None;
    }
    if request.dead {
        Some(request.respawn_location.clone())
    } else {
        Some(request.live_location.clone())
    }
}

/// Parses `restrictions.spawn_priority` into ordered, lowercase plugin names.
pub fn parse_spawn_priority(text: &str) -> Vec<String> {
    text.split(',')
        .map(|entry| entry.trim().to_lowercase())
        .filter(|entry| !entry.is_empty())
        .collect()
}

/// What the runtime should restore on login/logout/quit.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LimboRestorePlan {
    /// New `allow_flight`; `None` leaves the player's current value untouched.
    pub allow_flight: Option<bool>,
    /// New `may_fly` (`PLAYER_MAY_FLY`); `None` leaves unchanged.
    pub may_fly: Option<bool>,
    /// New `flying`; `None` leaves unchanged.
    pub flying: Option<bool>,
    pub walk_speed: f32,
    pub fly_speed: f32,
    pub no_damage_ticks: u32,
    pub remove_blindness: bool,
}

fn restore_speed(mode: SpeedRestore, original: f32, current: f32, default: f32) -> f32 {
    match mode {
        SpeedRestore::Restore => original,
        SpeedRestore::RestoreNoZero => {
            if original > 0.01 {
                original
            } else {
                default
            }
        }
        SpeedRestore::Default => default,
        SpeedRestore::MaxRestore => {
            if current > original {
                current
            } else {
                original
            }
        }
    }
}

/// Computes limbo restore values from settings and the values captured at join.
///
/// `current_walk_speed`/`current_fly_speed` are the player's current values, used by
/// `MAX_RESTORE`. `RESTORE` preserves the exact captured speed, including `0.0`
/// (plan 1.3.8); `RESTORE_NO_ZERO` maps anything `<= 0.01` to the `AuthMe` default.
pub fn restore_limbo(
    settings: &Settings,
    limbo: &Limbo,
    current_walk_speed: f32,
    current_fly_speed: f32,
) -> LimboRestorePlan {
    let (allow_flight, may_fly, flying) = match settings.limbo.restore_allow_flight {
        AllowFlightRestore::Restore => (
            Some(limbo.allow_flight),
            Some(limbo.may_fly),
            Some(limbo.flying),
        ),
        AllowFlightRestore::Enable => (Some(true), Some(true), None),
        AllowFlightRestore::Disable => (Some(false), Some(false), Some(false)),
        AllowFlightRestore::Nothing => (None, None, None),
    };
    LimboRestorePlan {
        allow_flight,
        may_fly,
        flying,
        walk_speed: restore_speed(
            settings.limbo.restore_walk_speed,
            limbo.walk_speed,
            current_walk_speed,
            DEFAULT_WALK_SPEED,
        ),
        fly_speed: restore_speed(
            settings.limbo.restore_fly_speed,
            limbo.fly_speed,
            current_fly_speed,
            DEFAULT_FLY_SPEED,
        ),
        no_damage_ticks: 0,
        remove_blindness: true,
    }
}

/// Merges a new join limbo with a persisted limbo for the same UUID.
///
/// Mirrors `LimboServiceHelper.merge`: flight capability is kept if either had it,
/// speeds and the persisted timestamp come from the new join, and the original join
/// location comes from the persisted limbo when present.
pub fn merge_limbo(new: &Limbo, persisted: Option<&Limbo>) -> Limbo {
    let Some(old) = persisted else {
        return new.clone();
    };
    Limbo {
        join_location: old.join_location.clone(),
        allow_flight: new.allow_flight || old.allow_flight,
        may_fly: new.may_fly,
        flying: new.flying,
        walk_speed: new.walk_speed,
        fly_speed: new.fly_speed,
        persisted_at: new.persisted_at,
    }
}

/// Runtime values available to command hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HookContext<'a> {
    pub player_name: &'a str,
    pub nick: &'a str,
    pub ip: &'a str,
    /// Always empty in 1.0 (`GeoIP` deferred).
    pub country: &'a str,
    /// Accounts sharing the player's IP, excluding the player (`AuthMe`'s `otherAccounts`).
    pub accounts_on_ip: usize,
}

/// Hook executor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookExecutor {
    Player,
    Console,
}

impl HookExecutor {
    /// Parses `PLAYER` / `CONSOLE`; anything else falls back to `PLAYER`.
    pub fn parse(text: &str) -> Self {
        if text.trim().eq_ignore_ascii_case("CONSOLE") {
            Self::Console
        } else {
            Self::Player
        }
    }
}

/// A hook ready for dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledHook {
    pub command: String,
    pub executor: HookExecutor,
    pub delay: u64,
}

fn hook_conditions_hold(spec: &HookSpec, accounts_on_ip: usize) -> bool {
    let at_least = spec
        .if_accounts_at_least
        .is_none_or(|minimum| usize::try_from(minimum).is_ok_and(|m| m <= accounts_on_ip));
    let less_than = spec
        .if_accounts_less_than
        .is_none_or(|maximum| usize::try_from(maximum).is_ok_and(|m| accounts_on_ip < m));
    at_least && less_than
}

/// Evaluates configured hooks: filters by account conditions and expands placeholders
/// in a single pass (plan 1.3.9).
pub fn evaluate_hooks(entries: &[HookEntry], context: &HookContext<'_>) -> Vec<ScheduledHook> {
    let placeholders = [
        ("%p", context.player_name),
        ("%nick", context.nick),
        ("%ip", context.ip),
        ("%country", context.country),
    ];
    entries
        .iter()
        .filter_map(|entry| {
            let spec = entry.spec();
            if !hook_conditions_hold(&spec, context.accounts_on_ip) {
                return None;
            }
            Some(ScheduledHook {
                command: replace_placeholders_once(&spec.command, &placeholders),
                executor: HookExecutor::parse(&spec.executor),
                delay: spec.delay,
            })
        })
        .collect()
}
