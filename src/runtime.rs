//! Shared state and async orchestration (slice 2A).

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};

use soulshale_plugin::Concurrent;
use soulshale_plugin::Sender;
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

// ---------------------------------------------------------------------------
// Command-facing contract. Slice 2A implements the TODO stubs; slice 2B calls
// only these functions from `src/commands/**`.
// ---------------------------------------------------------------------------

/// Resolves a player's locale (cached client locale, else online state).
pub fn locale_of(shared: &Shared, player: Option<PlayerId>) -> Option<String> {
    let player = player?;
    if let Some(locale) = shared
        .locale
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&player)
        .cloned()
    {
        return Some(locale);
    }
    shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&player)
        .and_then(|online| online.locale.clone())
}

/// Renders a message path for a player (or the server locale when `None`).
pub fn render_for(
    shared: &Shared,
    player: Option<PlayerId>,
    path: &str,
    placeholders: &[(&str, &str)],
) -> Vec<Text> {
    let locale = locale_of(shared, player);
    let catalog = Arc::clone(
        &shared
            .messages
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    catalog.render(path, locale.as_deref(), placeholders)
}

/// Sends the rendered lines of a message path to a player.
pub fn send_message(shared: &Shared, player: PlayerId, path: &str, placeholders: &[(&str, &str)]) {
    for line in render_for(shared, Some(player), path, placeholders) {
        let _ = Player::new(player.uuid()).send(line);
    }
}

/// Replies to a command sender (console and other non-player senders log).
pub fn reply_lines(sender: Sender, lines: &[Text]) {
    for line in lines {
        match sender {
            Sender::Player(uuid) => {
                let _ = Player::new(uuid).send(line.clone());
            }
            Sender::Console | Sender::CommandBlock(_, _) | Sender::Entity(_) => {
                soulshale_plugin::raw::log(soulshale_plugin::abi::log_level::INFO, line.as_str());
            }
        }
    }
}

/// Renders a message path for the sender and replies.
pub fn reply(shared: &Shared, sender: Sender, path: &str, placeholders: &[(&str, &str)]) {
    let target = match sender {
        Sender::Player(uuid) => Some(PlayerId(uuid)),
        _ => None,
    };
    let lines = render_for(shared, target, path, placeholders);
    reply_lines(sender, &lines);
}

/// `/login <password>` flow (permission checked by the command handler).
pub fn submit_login(_shared: &Arc<Shared>, _player: PlayerId, _password: String) {}

/// `/register <password> [confirm]` flow.
pub fn submit_register(
    _shared: &Arc<Shared>,
    _player: PlayerId,
    _password: String,
    _confirmation: Option<String>,
) {
}

/// `/logout` flow.
pub fn submit_logout(_shared: &Arc<Shared>, _player: PlayerId) {}

/// `/changepassword <old> <new>` flow.
pub fn submit_change_password(
    _shared: &Arc<Shared>,
    _player: PlayerId,
    _old_password: String,
    _new_password: String,
) {
}

/// `/unregister <password>` flow.
pub fn submit_unregister(_shared: &Arc<Shared>, _player: PlayerId, _password: String) {}

/// Force-login an online player without a password (`/authme forcelogin`).
pub fn force_login(_shared: &Arc<Shared>, _player: PlayerId) {}

/// Post-unregister online state reset (limbo/hooks/message), after the row was deleted.
pub fn reset_online_after_unregister(_shared: &Arc<Shared>, _player: PlayerId) {}

/// Reloads config.toml, messages and spawns; DB changes require a restart.
pub fn reload(_shared: &Arc<Shared>) -> std::result::Result<(), String> {
    Err("reload is not implemented".to_owned())
}

pub fn disable(_shared: &Arc<Shared>, _ctx: &Ctx<'_>) -> Result<()> {
    Ok(())
}
