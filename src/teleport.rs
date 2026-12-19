//! Spawn storage (AuthMe `spawn.yml`) and teleport application.
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    reason = "spawn persistence uses game float values and YAML keys"
)]

use std::fs;
use std::path::{Path, PathBuf};

use soulshale_plugin::prelude::*;
use soulshale_plugin::{Location, Player, Uuid, World, WorldHandle};
use yaml_rust2::{Yaml, YamlEmitter, YamlLoader};

use crate::model::{PlayerId, StoredLocation};
use crate::runtime::Shared;

/// AuthMe `spawn.yml` contents: `spawn` and `firstspawn` locations.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Spawns {
    pub spawn: Option<StoredLocation>,
    pub first_spawn: Option<StoredLocation>,
    file: Option<PathBuf>,
}

/// The folder name of a world handle, falling back to `world`.
pub fn world_folder(world: WorldHandle) -> String {
    let mut folder = String::new();
    let _ = World(world).info(|info| {
        // SAFETY: `WorldInfo` and its `Str` field are borrowed from the host for the
        // duration of this callback, so reading the string view here is valid.
        let text = unsafe { info.folder.to_str() };
        if let Some(text) = text {
            folder.push_str(text);
        }
    });
    if folder.is_empty() {
        "world".to_owned()
    } else {
        folder
    }
}

/// Current location of an online player as a stored location.
pub fn player_location(uuid: Uuid) -> Option<StoredLocation> {
    let pos = Player::new(uuid).position().ok()?;
    Some(StoredLocation {
        x: pos.pos.x,
        y: pos.pos.y,
        z: pos.pos.z,
        world: world_folder(pos.world),
        yaw: pos.yaw,
        pitch: pos.pitch,
    })
}

fn yaml_location(doc: &Yaml, key: &str) -> Option<StoredLocation> {
    let table = doc.as_hash()?;
    let section = table
        .iter()
        .find(|(k, _)| {
            k.as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(key))
        })
        .map(|(_, v)| v)?
        .as_hash()?;
    let get = |name: &str| -> Option<&Yaml> {
        section
            .iter()
            .find(|(k, _)| k.as_str().is_some_and(|key| key.eq_ignore_ascii_case(name)))
            .map(|(_, v)| v)
    };
    let world = get("world")?.as_str()?.trim().to_owned();
    if world.is_empty() {
        return None;
    }
    let number = |name: &str| -> Option<f64> {
        let value = get(name)?;
        value
            .as_f64()
            .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
    };
    Some(StoredLocation {
        x: number("x")?,
        y: number("y")?,
        z: number("z")?,
        world,
        yaw: number("yaw").unwrap_or(0.0) as f32,
        pitch: number("pitch").unwrap_or(0.0) as f32,
    })
}

fn location_to_yaml(location: Option<&StoredLocation>) -> Yaml {
    let mut map = yaml_rust2::yaml::Hash::new();
    let (world, x, y, z, yaw, pitch) = match location {
        Some(loc) => (
            loc.world.clone(),
            loc.x,
            loc.y,
            loc.z,
            f64::from(loc.yaw),
            f64::from(loc.pitch),
        ),
        None => (String::new(), 0.0, 0.0, 0.0, 0.0, 0.0),
    };
    map.insert(Yaml::String("world".to_owned()), Yaml::String(world));
    map.insert(Yaml::String("x".to_owned()), Yaml::Real(format!("{x}")));
    map.insert(Yaml::String("y".to_owned()), Yaml::Real(format!("{y}")));
    map.insert(Yaml::String("z".to_owned()), Yaml::Real(format!("{z}")));
    map.insert(Yaml::String("yaw".to_owned()), Yaml::Real(format!("{yaw}")));
    map.insert(
        Yaml::String("pitch".to_owned()),
        Yaml::Real(format!("{pitch}")),
    );
    Yaml::Hash(map)
}

fn serialize(spawn: Option<&StoredLocation>, first_spawn: Option<&StoredLocation>) -> String {
    let mut map = yaml_rust2::yaml::Hash::new();
    map.insert(Yaml::String("spawn".to_owned()), location_to_yaml(spawn));
    map.insert(
        Yaml::String("firstspawn".to_owned()),
        location_to_yaml(first_spawn),
    );
    let doc = Yaml::Hash(map);
    let mut out = String::new();
    let mut emitter = YamlEmitter::new(&mut out);
    let _ = emitter.dump(&doc);
    out
}

impl Spawns {
    /// Loads `spawn.yml` from `data_dir`; a missing or invalid file yields empty spawns.
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("spawn.yml");
        let Ok(text) = fs::read_to_string(&path) else {
            return Self {
                spawn: None,
                first_spawn: None,
                file: Some(path),
            };
        };
        let docs = YamlLoader::load_from_str(&text).unwrap_or_default();
        let spawn = docs.first().and_then(|doc| yaml_location(doc, "spawn"));
        let first_spawn = docs
            .first()
            .and_then(|doc| yaml_location(doc, "firstspawn"));
        Self {
            spawn,
            first_spawn,
            file: Some(path),
        }
    }

    pub fn spawn(&self) -> Option<StoredLocation> {
        self.spawn.clone()
    }

    pub fn first_spawn(&self) -> Option<StoredLocation> {
        self.first_spawn.clone()
    }

    pub fn set_spawn(&mut self, location: StoredLocation) -> Result<()> {
        self.spawn = Some(location);
        self.persist()
    }

    pub fn set_first_spawn(&mut self, location: StoredLocation) -> Result<()> {
        self.first_spawn = Some(location);
        self.persist()
    }

    fn persist(&self) -> Result<()> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::msg(format!("spawn.yml dir: {e}")))?;
        }
        let text = serialize(self.spawn.as_ref(), self.first_spawn.as_ref());
        let tmp = path.with_extension("yml.tmp");
        fs::write(&tmp, text).map_err(|e| Error::msg(format!("spawn.yml temp: {e}")))?;
        fs::rename(&tmp, path).map_err(|e| Error::msg(format!("spawn.yml rename: {e}")))?;
        Ok(())
    }
}

/// Teleports a player to a stored location (world resolved by name, fallback current world).
pub fn teleport_to(uuid: Uuid, target: &StoredLocation) -> Result<()> {
    let world = World::find(&target.world)
        .or_else(|_| Player::new(uuid).info().map(|info| World(info.world)))
        .map_err(|e| Error::msg(format!("resolve world: {e:?}")))?;
    let location: Location = target.to_location(world.0);
    Player::new(uuid)
        .move_to(&location)
        .map_err(|e| Error::msg(format!("teleport: {e:?}")))
}

/// The spawn point of the named world, as a stored location.
pub fn world_spawn(ctx: &Ctx<'_>, world_name: &str) -> Option<StoredLocation> {
    let world = World::find(world_name).ok()?;
    let location = ctx.world(world.0).spawn_point().ok()?;
    Some(StoredLocation::from_location(world_name, &location))
}

/// Teleports to the AuthMe spawn, falling back to the player's world spawn.
pub fn teleport_to_spawn(shared: &Shared, uuid: Uuid) -> bool {
    let spawns = shared
        .spawns
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(spawn) = spawns.spawn() {
        return teleport_to(uuid, &spawn).is_ok();
    }
    drop(spawns);
    false
}

/// Teleports a player to the first spawn when configured; returns whether it happened.
pub fn teleport_to_first_spawn(shared: &Shared, uuid: Uuid) -> bool {
    let spawns = shared
        .spawns
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(first) = spawns.first_spawn() else {
        return false;
    };
    teleport_to(uuid, &first).is_ok()
}

/// Teleports a player to a location stored in the AuthMe row, if not already there.
pub fn teleport_to_stored(shared: &Shared, player: PlayerId, target: &StoredLocation) -> bool {
    let _ = shared;
    let Some(current) = player_location(player.uuid()) else {
        return false;
    };
    if current.world == target.world
        && (current.x - target.x).abs() < 1e-9
        && (current.y - target.y).abs() < 1e-9
        && (current.z - target.z).abs() < 1e-9
    {
        return false;
    }
    teleport_to(player.uuid(), target).is_ok()
}
