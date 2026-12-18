//! Shared state and async orchestration (slice 2A).

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};

use soulshale_plugin::Concurrent;
use soulshale_plugin::prelude::*;

use crate::messages::Catalog;
use crate::model::{OnlinePlayer, PlayerId, PreLoginInfo};
use crate::settings::Settings;
use crate::teleport::Spawns;

/// State shared by every handler, command and async completion.
#[derive(Debug)]
pub struct Shared {
    pub settings: RwLock<Arc<Settings>>,
    pub messages: RwLock<Arc<Catalog>>,
    pub online: Mutex<HashMap<PlayerId, OnlinePlayer>>,
    pub prelogin: Mutex<HashMap<String, PreLoginInfo>>,
    pub db: Mutex<rusqlite::Connection>,
    pub spawns: RwLock<Spawns>,
    pub quick_commands: Mutex<HashMap<PlayerId, std::time::Instant>>,
    pub fail_counters: Mutex<HashMap<String, FailureState>>,
    pub locale: Mutex<HashMap<PlayerId, String>>,
    pub hash_permits: HashPermits,
    pub shutting_down: AtomicBool,
}

/// One failed-login counter (`AuthMe` `FailedLoginCounter`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailureState {
    pub failures: u32,
    pub since_ms: i64,
}

/// Bounded permits for expensive password hashing (bcrypt, argon2).
#[derive(Debug)]
pub struct HashPermits;

impl HashPermits {
    pub fn new() -> Self {
        Self
    }
}

impl Default for HashPermits {
    fn default() -> Self {
        Self::new()
    }
}

/// Loads config, database and files and returns the shared state.
pub fn load<P>(_load: &mut Load<P, Concurrent>) -> Result<Arc<Shared>>
where
    P: Send + Sync + 'static,
{
    Err(Error::msg("authme runtime load is not implemented"))
}

pub fn enable(_shared: &Arc<Shared>, _ctx: &Ctx<'_>) -> Result<()> {
    Ok(())
}

pub fn disable(_shared: &Arc<Shared>, _ctx: &Ctx<'_>) -> Result<()> {
    Ok(())
}
