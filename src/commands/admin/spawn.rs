use std::sync::Arc;

use crate::model::perm;
use crate::runtime::{self, Shared};
use crate::teleport;
use crate::teleport::player_location;

use crate::commands::{Cmd, literal, require_permission, require_player, with_shared};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SpawnKind {
    Spawn,
    First,
}

pub(super) fn spawn_tree(label: &str, shared: &Arc<Shared>, kind: SpawnKind) -> Cmd {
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
        if let Err(error) = teleport::teleport_to(player.uuid(), &location) {
            log::warn!("failed to teleport player to spawn: {error}");
            runtime::reply(shared, sender, "error.unexpected_error", &[]);
        }
        Ok(0)
    })
}

pub(super) fn set_spawn_tree(label: &str, shared: &Arc<Shared>, kind: SpawnKind) -> Cmd {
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
