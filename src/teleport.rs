//! Spawn and quit-location teleport application (slice 2A).

use std::path::Path;
use std::sync::Arc;

use crate::model::{PlayerId, StoredLocation};
use crate::runtime::Shared;

/// AuthMe `spawn.yml` contents (`spawn` and `firstspawn` locations).
#[derive(Clone, Debug, Default)]
pub struct Spawns;

impl Spawns {
    /// Loads `spawn.yml` from `data_dir` (defaults when absent or invalid).
    pub fn load(_data_dir: &Path) -> Self {
        Self
    }

    /// The AuthMe spawn, if defined.
    pub fn spawn(&self) -> Option<StoredLocation> {
        None
    }

    /// The first spawn, if defined.
    pub fn first_spawn(&self) -> Option<StoredLocation> {
        None
    }

    /// Sets and persists the AuthMe spawn in `spawn.yml`.
    pub fn set_spawn(&mut self, _location: StoredLocation) -> std::result::Result<(), String> {
        Err("spawn persistence is not implemented".to_owned())
    }

    /// Sets and persists the first spawn in `spawn.yml`.
    pub fn set_first_spawn(
        &mut self,
        _location: StoredLocation,
    ) -> std::result::Result<(), String> {
        Err("first spawn persistence is not implemented".to_owned())
    }
}

/// Teleports a player to a stored location (uses the player's own owner when needed).
pub fn teleport_to(
    _shared: &Arc<Shared>,
    _player: PlayerId,
    _target: &StoredLocation,
) -> std::result::Result<(), String> {
    Err("teleport is not implemented".to_owned())
}
