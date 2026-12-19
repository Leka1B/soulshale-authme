//! Protection predicate and event handlers (plan 2.2).
#![allow(
    clippy::needless_pass_by_value,
    clippy::too_many_lines,
    clippy::needless_borrow,
    clippy::map_unwrap_or,
    clippy::too_many_arguments,
    reason = "protection handlers follow the AuthMe event matrix"
)]

use std::sync::Arc;

use soulshale_plugin::Concurrent;
use soulshale_plugin::Uuid;
use soulshale_plugin::event::{
    BlockBreak, BlockPlace, CraftItem, EntityAirChange, EntityChangeBlock, EntityDamage,
    EntityPickupItem, EntityRegainHealth, EntityShootBow, EntityTarget, InventoryClick,
    InventoryDrag, InventoryOpen, PlayerAttackEntity, PlayerBedEnter, PlayerBucket, PlayerChat,
    PlayerCommand, PlayerCustomClick, PlayerDropItem, PlayerEditBook, PlayerFish,
    PlayerFoodLevelChange, PlayerGameModeChange, PlayerHarvestBlock, PlayerInteract,
    PlayerInteractEntity, PlayerItemConsume, PlayerItemHeld, PlayerLaunchProjectile, PlayerMove,
    PlayerShearBlock, PlayerSwapHands, PlayerTeleport, PlayerToggleFlight, SignChange,
    VehicleDamage, VehicleDestroy,
};
use soulshale_plugin::prelude::*;
use soulshale_plugin::scheduler;

use crate::auth;
use crate::model::{PendingAuth, PlayerId};
use crate::runtime::{self, Shared};
use crate::settings::Settings;
use crate::teleport::teleport_to_spawn;
use crate::validation::Message;

/// Whether a player must be protected from unauthenticated actions.
pub fn should_cancel(shared: &Shared, uuid: Uuid) -> bool {
    let player = PlayerId(uuid);
    let (name, authenticated, registered) = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(state) = online.get(&player) else {
            return false;
        };
        (state.name.clone(), state.authenticated, state.registered)
    };
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    auth::should_protect(&settings, &name, authenticated, registered)
}

/// Protected and does not have `authme.allowchatbeforelogin` or `allow_chat`.
fn chat_denied(shared: &Shared, player: PlayerId) -> bool {
    if !should_cancel(shared, player.uuid()) {
        return false;
    }
    let allow_chat = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .restrictions
        .allow_chat;
    if allow_chat {
        return false;
    }
    !Player::new(player.uuid())
        .has_permission(crate::model::perm::ALLOW_CHAT_BEFORE_LOGIN)
        .unwrap_or(false)
}

/// Result of quick-command window evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickCommandDecision {
    Allow,
    Deny,
}

/// Whether a command is allowed regarding the quick-command window.
///
/// Players with `authme.player.protection.quickcommandsprotection` are blocked (kicked)
/// during the first `deny_before_ms` milliseconds after joining.
pub fn quick_command_allowed(
    joined_at_ms: i64,
    now_ms: i64,
    deny_before_ms: u64,
    has_quick_command_protection: bool,
) -> bool {
    if !has_quick_command_protection || deny_before_ms == 0 {
        return true;
    }
    now_ms.saturating_sub(joined_at_ms) >= i64::try_from(deny_before_ms).unwrap_or(i64::MAX)
}

/// A command's first token, lowercased, without a leading slash.
pub fn command_root(input: &str) -> String {
    input
        .trim()
        .trim_start_matches('/')
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Whether a command is allowed by `allow_commands` or the `use_essentials_motd` hook.
pub fn command_in_allowlist(settings: &Settings, root: &str) -> bool {
    if settings
        .restrictions
        .allow_commands
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(root))
    {
        return true;
    }
    settings.hooks.use_essentials_motd && root.eq_ignore_ascii_case("motd")
}

/// Whether a menu title is whitelisted (case-insensitive, trimmed).
pub fn inventory_whitelisted(settings: &Settings, menu_type: &str, title: &str) -> bool {
    let lower = title.trim().to_ascii_lowercase();
    settings
        .restrictions
        .unrestricted_inventories
        .iter()
        .any(|allowed| {
            let allowed_lower = allowed.trim().to_ascii_lowercase();
            allowed_lower == lower || allowed_lower == menu_type.to_ascii_lowercase()
        })
}

/// Movement check (plan 2.2): cancel when `allow_movement=false`, or outside radius/world.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveAction {
    Allow,
    Cancel,
    Teleport,
}

#[allow(clippy::too_many_arguments, reason = "command handler wiring")]
pub fn move_action(
    settings: &Settings,
    from_world_same_block: bool,
    upward_or_same_y: bool,
    from_pos: (f64, f64, f64),
    to_pos: (f64, f64, f64),
    same_world: bool,
) -> MoveAction {
    if from_world_same_block && !upward_or_same_y {
        return MoveAction::Allow;
    }
    if !settings.restrictions.allow_movement {
        return MoveAction::Cancel;
    }
    let radius = f64::from(settings.restrictions.allowed_movement_radius);
    let dx = to_pos.0 - from_pos.0;
    let dy = to_pos.1 - from_pos.1;
    let dz = to_pos.2 - from_pos.2;
    let outside = dx * dx + dy * dy + dz * dz > radius * radius;
    if !same_world || outside {
        if settings.restrictions.no_teleport {
            MoveAction::Cancel
        } else {
            MoveAction::Teleport
        }
    } else {
        MoveAction::Allow
    }
}

/// Teleport causes cancelled for unauthenticated players.
pub fn teleport_cause_blocked(cause: u32) -> bool {
    use soulshale_plugin::abi::events::teleport_cause;
    matches!(
        cause,
        teleport_cause::ENDER_PEARL
            | teleport_cause::CONSUMABLE
            | teleport_cause::END_GATEWAY
            | teleport_cause::SPECTATE
    )
}

fn send_denied(shared: &Shared, player: PlayerId, path: &str) {
    runtime::send_message(shared, player, path, &[]);
}

fn uses_plugin_teleport(shared: &Shared) -> bool {
    !shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .restrictions
        .no_teleport
}

fn reapply_limbo_next_tick(shared: &Arc<Shared>, player: PlayerId) {
    let state = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&player)
        .map(|state| (state.generation, state.pending));
    let Some((generation, pending)) = state else {
        return;
    };
    let shared_clone = Arc::clone(&shared);
    let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 1, move |ctx| {
        let still = shared_clone
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&player)
            .is_some_and(|state| {
                state.generation == generation
                    && !state.authenticated
                    && state.pending != PendingAuth::None
            });
        if still {
            crate::limbo::reapply(&shared_clone, ctx, player, pending);
        }
        Ok(())
    });
}

fn protected_event(shared: &Arc<Shared>, player: Uuid, event: &mut dyn FnMut()) -> bool {
    let _ = (shared, player, event);
    false
}

/// Registers every protection handler on `load`.
pub fn register<P>(load: &mut Load<P, Concurrent>, shared: Arc<Shared>) -> Result<()>
where
    P: Send + Sync + 'static,
{
    let s = Arc::clone(&shared);
    load.on::<PlayerChat>().handle(move |_, _ctx, event| {
        let player = PlayerId(event.player());
        if chat_denied(&s, player) {
            event.cancel();
            send_denied(&s, player, "error.denied_chat");
        }
        Ok(())
    })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerCommand>().handle(move |_, _ctx, event| {
        let uuid = event.player();
        let player = PlayerId(uuid);
        if !should_cancel(&s, uuid) {
            return Ok(());
        }
        let settings = Arc::clone(
            &s.settings
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let quick_protection = Player::new(uuid)
            .has_permission(crate::model::perm::PLAYER_QUICK_COMMANDS)
            .unwrap_or(false);
        let joined_at_ms = s
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&player)
            .map(|state| state.joined_at_ms)
            .unwrap_or(0);
        let check = auth::CommandCheck {
            command: event.text(),
            protected: true,
            authenticated: false,
            quick_command_protection: quick_protection,
            joined_at_ms,
            now_ms: crate::model::now_ms(),
        };
        match auth::decide_command(&settings, &check) {
            auth::CommandDecision::Allow => {}
            auth::CommandDecision::Kick { message } => {
                event.cancel();
                runtime::kick_notice(&s, player, &message);
            }
            auth::CommandDecision::Deny { message } => {
                event.cancel();
                runtime::send_message(&s, player, &message.key, &[]);
            }
        }
        Ok(())
    })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerMove>().handle(move |_, _ctx, event| {
        let uuid = event.player();
        if !should_cancel(&s, uuid) {
            return Ok(());
        }
        let settings = Arc::clone(
            &s.settings
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let from = event.from();
        let to = event.to();
        let same_world = from.world.index == to.world.index;
        let same_block = (from.pos.x - to.pos.x).abs() < 1.0
            && (from.pos.z - to.pos.z).abs() < 1.0
            && from.pos.y.floor() == to.pos.y.floor();
        let upward = to.pos.y >= from.pos.y;
        let action = move_action(
            &settings,
            same_block,
            upward,
            (from.pos.x, from.pos.y, from.pos.z),
            (to.pos.x, to.pos.y, to.pos.z),
            same_world,
        );
        match action {
            MoveAction::Allow => {}
            MoveAction::Cancel => event.set_to(from),
            MoveAction::Teleport => {
                event.set_to(from);
                let _ = teleport_to_spawn(&s, uuid);
            }
        }
        Ok(())
    })?;

    let s = Arc::clone(&shared);
    load.on::<PlayerTeleport>().handle(move |_, _ctx, event| {
        let uuid = event.player();
        if should_cancel(&s, uuid) && teleport_cause_blocked(event.cause()) {
            event.cancel();
        }
        Ok(())
    })?;

    macro_rules! simple_cancel {
        ($kind:ty) => {{
            let s = Arc::clone(&shared);
            load.on::<$kind>().handle(move |_, _ctx, event| {
                if should_cancel(&s, event.player()) {
                    event.cancel();
                }
                Ok(())
            })?;
        }};
    }
    simple_cancel!(PlayerInteract);
    simple_cancel!(PlayerInteractEntity);
    simple_cancel!(PlayerAttackEntity);
    simple_cancel!(PlayerDropItem);
    simple_cancel!(PlayerItemHeld);
    simple_cancel!(PlayerItemConsume);
    simple_cancel!(PlayerSwapHands);
    simple_cancel!(PlayerBedEnter);
    simple_cancel!(PlayerFish);
    simple_cancel!(PlayerLaunchProjectile);
    simple_cancel!(PlayerShearBlock);
    simple_cancel!(SignChange);
    simple_cancel!(PlayerEditBook);
    simple_cancel!(PlayerHarvestBlock);
    simple_cancel!(BlockBreak);
    simple_cancel!(BlockPlace);
    simple_cancel!(PlayerBucket);
    simple_cancel!(CraftItem);

    {
        let s = Arc::clone(&shared);
        load.on::<EntityPickupItem>()
            .handle(move |_, _ctx, event| {
                if should_cancel(&s, event.entity()) {
                    event.cancel();
                }
                Ok(())
            })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<EntityChangeBlock>()
            .handle(move |_, _ctx, event| {
                if should_cancel(&s, event.entity()) {
                    event.cancel();
                }
                Ok(())
            })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<PlayerToggleFlight>()
            .handle(move |_, _ctx, event| {
                if event.on() && should_cancel(&s, event.player()) {
                    event.cancel();
                }
                Ok(())
            })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<PlayerGameModeChange>()
            .handle(move |_, _ctx, event| {
                if event.to() != soulshale_plugin::abi::game_mode::SURVIVAL
                    && should_cancel(&s, event.player())
                {
                    event.cancel();
                }
                Ok(())
            })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<InventoryOpen>().handle(move |_, _ctx, event| {
            let uuid = event.player();
            let player = PlayerId(uuid);
            if !should_cancel(&s, uuid) {
                return Ok(());
            }
            let settings = Arc::clone(
                &s.settings
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            let allowed = inventory_whitelisted(&settings, event.menu_type(), event.title());
            if allowed {
                if let Some(state) = s
                    .online
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_mut(&player)
                {
                    state.menu_title = Some(event.title().trim().to_ascii_lowercase());
                }
                return Ok(());
            }
            event.cancel();
            let shared_later = Arc::clone(&s);
            let _ = scheduler::run_on(Owner::of_entity(uuid), 1, move |ctx| {
                if let Err(error) = soulshale_plugin::raw::inventories::close_menu(ctx, uuid) {
                    let _ = error;
                }
                let _ = shared_later;
                Ok(())
            });
            Ok(())
        })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<InventoryClick>().handle(move |_, _ctx, event| {
            let uuid = event.player();
            if !should_cancel(&s, uuid) {
                return Ok(());
            }
            let settings = Arc::clone(
                &s.settings
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            let tracked = s
                .online
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&PlayerId(uuid))
                .and_then(|state| state.menu_title.clone());
            let Some(title) = tracked else {
                event.cancel();
                return Ok(());
            };
            if !inventory_whitelisted(&settings, event.menu_type(), &title) {
                event.cancel();
            }
            Ok(())
        })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<InventoryDrag>().handle(move |_, _ctx, event| {
            let uuid = event.player();
            if !should_cancel(&s, uuid) {
                return Ok(());
            }
            let settings = Arc::clone(
                &s.settings
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            let tracked = s
                .online
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&PlayerId(uuid))
                .and_then(|state| state.menu_title.clone());
            match tracked {
                Some(title) if inventory_whitelisted(&settings, event.menu_type(), &title) => {}
                _ => event.cancel(),
            }
            Ok(())
        })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<EntityDamage>().handle(move |_, _ctx, event| {
            if should_cancel(&s, event.entity()) {
                event.cancel();
                event.set_amount(0.0);
            }
            Ok(())
        })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<EntityTarget>().handle(move |_, _ctx, event| {
            if should_cancel(&s, event.target()) {
                event.cancel();
            }
            Ok(())
        })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<PlayerFoodLevelChange>()
            .handle(move |_, _ctx, event| {
                if should_cancel(&s, event.player()) {
                    event.cancel();
                }
                Ok(())
            })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<EntityRegainHealth>()
            .handle(move |_, _ctx, event| {
                if should_cancel(&s, event.entity()) {
                    event.cancel();
                    event.set_amount(0.0);
                }
                Ok(())
            })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<EntityAirChange>().handle(move |_, _ctx, event| {
            if should_cancel(&s, event.entity()) {
                event.cancel();
            }
            Ok(())
        })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<EntityShootBow>().handle(move |_, _ctx, event| {
            if should_cancel(&s, event.shooter()) {
                event.cancel();
            }
            Ok(())
        })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<VehicleDamage>().handle(move |_, _ctx, event| {
            if should_cancel(&s, event.attacker()) {
                event.cancel();
            }
            Ok(())
        })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<VehicleDestroy>().handle(move |_, _ctx, event| {
            if should_cancel(&s, event.attacker()) {
                event.cancel();
            }
            Ok(())
        })?;
    }
    {
        let s = Arc::clone(&shared);
        load.on::<soulshale_plugin::event::PlayerRespawn>()
            .handle(move |_, _ctx, event| {
                let player = PlayerId(event.player());
                if should_cancel(&s, player.uuid()) {
                    if uses_plugin_teleport(&s) {
                        let _ = teleport_to_spawn(&s, player.uuid());
                    }
                    reapply_limbo_next_tick(&s, player);
                }
                Ok(())
            })?;
    }
    {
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
    }
    let _ = protected_event;
    let _ = Message::new("error.denied_chat");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;

    fn settings() -> Settings {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.toml");
        Settings::load(&path).expect("default config")
    }

    #[test]
    fn command_root_strips_slash_and_arguments() {
        assert_eq!(command_root("/Login secret"), "login");
        assert_eq!(command_root("  SAY hello"), "say");
        assert_eq!(command_root(""), "");
    }

    #[test]
    fn allowlist_and_motd_hook() {
        let mut s = settings();
        s.restrictions.allow_commands = vec!["login".to_owned()];
        s.hooks.use_essentials_motd = false;
        assert!(command_in_allowlist(&s, "login"));
        assert!(!command_in_allowlist(&s, "motd"));
        s.hooks.use_essentials_motd = true;
        assert!(command_in_allowlist(&s, "MOTD"));
    }

    #[test]
    fn quick_command_window() {
        assert!(quick_command_allowed(1000, 1500, 1000, false));
        assert!(!quick_command_allowed(1000, 1500, 1000, true));
        assert!(quick_command_allowed(1000, 2001, 1000, true));
        assert!(quick_command_allowed(1000, 1000, 0, true));
    }

    #[test]
    fn movement_decisions() {
        let mut s = settings();
        s.restrictions.allow_movement = false;
        assert_eq!(
            move_action(&s, false, true, (0.0, 64.0, 0.0), (0.2, 64.0, 0.0), true),
            MoveAction::Cancel
        );
        assert_eq!(
            move_action(&s, true, false, (0.0, 64.0, 0.0), (0.2, 63.5, 0.0), true),
            MoveAction::Allow
        );
        s.restrictions.allow_movement = true;
        s.restrictions.allowed_movement_radius = 100;
        s.restrictions.no_teleport = false;
        assert_eq!(
            move_action(&s, false, true, (0.0, 64.0, 0.0), (200.0, 64.0, 0.0), true),
            MoveAction::Teleport
        );
        s.restrictions.no_teleport = true;
        assert_eq!(
            move_action(&s, false, true, (0.0, 64.0, 0.0), (200.0, 64.0, 0.0), true),
            MoveAction::Cancel
        );
    }

    #[test]
    fn teleport_causes_blocked() {
        use soulshale_plugin::abi::events::teleport_cause;
        assert!(teleport_cause_blocked(teleport_cause::ENDER_PEARL));
        assert!(teleport_cause_blocked(teleport_cause::CONSUMABLE));
        assert!(!teleport_cause_blocked(teleport_cause::PLUGIN));
    }

    #[test]
    fn inventory_whitelist_is_case_insensitive() {
        let mut s = settings();
        s.restrictions.unrestricted_inventories = vec!["Chest".to_owned()];
        assert!(inventory_whitelisted(&s, "minecraft:chest", " chest "));
        assert!(!inventory_whitelisted(
            &s,
            "minecraft:inventory",
            "Inventory"
        ));
    }
}
