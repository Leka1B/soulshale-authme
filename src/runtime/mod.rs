//! Shared state and async orchestration (slice 2A).
#![allow(
    clippy::needless_pass_by_value,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::map_unwrap_or,
    clippy::needless_borrow,
    clippy::redundant_clone,
    clippy::bool_comparison,
    reason = "runtime orchestration follows AuthMe ordering"
)]

pub mod account;
pub mod login;
pub mod register;

pub use account::*;
pub use login::*;
pub use register::*;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

use soulshale_plugin::Concurrent;
use soulshale_plugin::Sender;
use soulshale_plugin::prelude::*;
use soulshale_plugin::scheduler::TaskId;

use crate::auth::LoginSuccess;
use crate::messages::Catalog;
use crate::model::{Limbo, OnlinePlayer, PlayerId, PreLoginInfo, now_ms};
use crate::settings::Settings;
use crate::teleport::Spawns;
use crate::validation::Message;

/// State shared by every handler, command and async completion.
#[derive(Debug)]
pub struct Shared {
    pub settings: RwLock<Arc<Settings>>,
    pub messages: RwLock<Arc<Catalog>>,
    pub online: Mutex<HashMap<PlayerId, OnlinePlayer>>,
    pub prelogin: Mutex<HashMap<String, PreLoginInfo>>,
    pub db: Mutex<rusqlite::Connection>,
    pub spawns: RwLock<Spawns>,
    pub fail_counters: Mutex<HashMap<String, FailureState>>,
    pub tempbans: Mutex<HashMap<String, i64>>,
    pub locale: Mutex<HashMap<PlayerId, String>>,
    pub hash_permits: HashPermits,
    pub shutting_down: AtomicBool,
    pub data_dir: PathBuf,
    pub limbo_persisted: Mutex<HashMap<String, Limbo>>,
    pub tasks: Mutex<HashMap<PlayerId, Vec<TaskId>>>,
    pub dialog_error_logged: AtomicBool,
    pub dead_players: Mutex<HashSet<PlayerId>>,
}

/// One failed-login counter (`AuthMe` `FailedLoginCounter`).
pub use crate::auth::FailureState;

/// Bounded permits for expensive password hashing (bcrypt, argon2).
#[derive(Debug)]
pub struct HashPermits {
    available: Mutex<usize>,
    ready: Condvar,
}

/// A held hashing permit; released on drop.
#[derive(Debug)]
pub struct HashPermit<'a> {
    permits: &'a HashPermits,
}

impl Drop for HashPermit<'_> {
    fn drop(&mut self) {
        let mut available = self
            .permits
            .available
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *available = available.saturating_add(1);
        self.permits.ready.notify_one();
    }
}

impl HashPermits {
    pub fn new() -> Self {
        let count = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(2)
            .max(1);
        Self {
            available: Mutex::new(count),
            ready: Condvar::new(),
        }
    }

    pub fn acquire(&self) -> HashPermit<'_> {
        let mut available = self
            .available
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *available == 0 {
            available = self
                .ready
                .wait(available)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *available -= 1;
        HashPermit { permits: self }
    }
}

impl Default for HashPermits {
    fn default() -> Self {
        Self::new()
    }
}

fn log_warn(message: &str) {
    soulshale_plugin::raw::log(soulshale_plugin::abi::log_level::WARN, message);
}

fn log_info(message: &str) {
    soulshale_plugin::raw::log(soulshale_plugin::abi::log_level::INFO, message);
}

fn data_root() -> Result<PathBuf> {
    soulshale_plugin::data_dir().map_err(|e| Error::msg(format!("authme: data_dir: {e:?}")))
}

fn legacy_dir(data_dir: &std::path::Path) -> PathBuf {
    data_dir
        .parent()
        .map(|parent| parent.join("AuthMe"))
        .unwrap_or_else(|| PathBuf::from("AuthMe"))
}

/// Loads config, database and files and returns the shared state.
pub fn load<P>(_load: &mut Load<P, Concurrent>) -> Result<Arc<Shared>>
where
    P: Send + Sync + 'static,
{
    let data_dir = data_root()?;
    let outcome = crate::migrate::prepare(&data_dir, &legacy_dir(&data_dir)).map_err(Error::msg)?;
    for warning in &outcome.warnings {
        log_warn(&format!("authme migration: {warning}"));
    }
    if outcome.migrated_from_legacy {
        log_info("authme: migrated legacy AuthMe configuration");
    }
    let config_path = data_dir.join("config.toml");
    let settings = Settings::load(&config_path).map_err(Error::msg)?;
    let warnings = settings.validate().map_err(Error::msg)?;
    for warning in warnings {
        log_warn(&format!("authme: {warning}"));
    }
    if !settings.uses_sqlite() {
        return Err(Error::msg(format!(
            "authme: database backend {:?} is not supported; only SQLITE is available",
            settings.deferred.backend
        )));
    }
    if settings.registration.apply_blind_effect {
        log_warn("authme: blindness is applied to unauthenticated players while in limbo");
    }
    if settings.hooks.use_essentials_motd {
        log_warn("authme: hooks.use_essentials_motd is accepted; /motd is allowed before login");
    }
    let db_path = if std::path::Path::new(&settings.database.path).is_absolute() {
        PathBuf::from(&settings.database.path)
    } else {
        data_dir.join(&settings.database.path)
    };
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let connection =
        crate::store::open(&db_path).map_err(|e| Error::msg(format!("authme db: {e}")))?;
    let catalog = Catalog::from_settings(&data_dir, &settings.messages);
    let spawns = Spawns::load(&data_dir);
    let limbo_persisted = crate::limbo::load_persisted(&data_dir);
    let shared = Arc::new(Shared {
        settings: RwLock::new(Arc::new(settings)),
        messages: RwLock::new(Arc::new(catalog)),
        online: Mutex::new(HashMap::new()),
        prelogin: Mutex::new(HashMap::new()),
        db: Mutex::new(connection),
        spawns: RwLock::new(spawns),
        fail_counters: Mutex::new(HashMap::new()),
        tempbans: Mutex::new(HashMap::new()),
        locale: Mutex::new(HashMap::new()),
        hash_permits: HashPermits::new(),
        shutting_down: AtomicBool::new(false),
        data_dir,
        limbo_persisted: Mutex::new(limbo_persisted),
        tasks: Mutex::new(HashMap::new()),
        dialog_error_logged: AtomicBool::new(false),
        dead_players: Mutex::new(HashSet::new()),
    });
    Ok(shared)
}

pub fn enable(shared: &Arc<Shared>, _ctx: &Ctx<'_>) -> Result<()> {
    shared.shutting_down.store(false, Ordering::SeqCst);
    Ok(())
}

// ---------------------------------------------------------------------------
// Command-facing contract used by slice 2B (`src/commands/**`).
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
                let plain = crate::messages::text_plain(line);
                soulshale_plugin::raw::log(soulshale_plugin::abi::log_level::INFO, &plain);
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

fn placeholders_for_message(msg: &Message) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![
        ("%username%".to_owned(), String::new()),
        ("%displayname%".to_owned(), String::new()),
    ];
    let names: &[&str] = match msg.key {
        "on_join_validation.invalid_name_case" => &["%valid", "%invalid"],
        "password.forbidden_characters" | "on_join_validation.characters_in_name" => {
            &["%valid_chars"]
        }
        "error.max_registration" => &["%max_acc", "%reg_count", "%reg_names"],
        _ => &[],
    };
    for (index, arg) in msg.args.iter().enumerate() {
        if let Some(name) = names.get(index) {
            out.push(((*name).to_owned(), arg.clone()));
        } else {
            out.push((format!("%{}", index + 1), arg.clone()));
        }
    }
    out
}

/// Renders a validation/auth [`Message`] for a player.
pub fn render_message(shared: &Shared, player: Option<PlayerId>, msg: &Message) -> Vec<Text> {
    let mut placeholders = placeholders_for_message(msg);
    if let Some(player) = player {
        let name = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&player)
            .map(|state| state.name.as_str().to_owned())
            .unwrap_or_default();
        for (key, value) in &mut placeholders {
            if key == "%username%" || key == "%displayname%" {
                value.clone_from(&name);
            }
        }
    }
    let refs: Vec<(&str, &str)> = placeholders
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    render_for(shared, player, msg.key, &refs)
}

/// Sends a [`Message`] to a player.
pub fn send_notice(shared: &Shared, player: PlayerId, msg: &Message) {
    for line in render_message(shared, Some(player), msg) {
        let _ = Player::new(player.uuid()).send(line);
    }
}

/// Kicks a player with the rendered [`Message`].
pub fn kick_notice(shared: &Shared, player: PlayerId, msg: &Message) {
    let reason = render_message(shared, Some(player), msg)
        .iter()
        .map(|line| line.as_str().to_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let _ = Player::new(player.uuid()).kick(reason);
}

pub(super) fn online_snapshot(
    shared: &Shared,
    player: PlayerId,
) -> Option<(String, String, bool, u64)> {
    let online = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    online.get(&player).map(|state| {
        (
            state.name.clone(),
            state.ip.clone(),
            state.authenticated,
            state.generation,
        )
    })
}

pub(crate) fn is_current(shared: &Shared, player: PlayerId, generation: u64) -> bool {
    let online = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    online
        .get(&player)
        .is_some_and(|state| state.generation == generation)
}

pub(super) fn settings_of(shared: &Shared) -> Arc<Settings> {
    Arc::clone(
        &shared
            .settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

pub(super) fn other_logged_in_on_ip(shared: &Shared, player: PlayerId, ip: &str) -> usize {
    let online = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    online
        .values()
        .filter(|state| state.id != player && state.authenticated && state.ip == ip)
        .count()
}

pub(super) fn has_permission(shared: &Shared, player: PlayerId, node: &str) -> bool {
    let _ = shared;
    Player::new(player.uuid())
        .has_permission(node)
        .unwrap_or(false)
}

pub(super) fn fail_state(shared: &Shared, ip: &str) -> Option<FailureState> {
    shared
        .fail_counters
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(ip)
        .copied()
}

pub(super) fn store_fail_state(shared: &Shared, ip: &str, state: Option<FailureState>) {
    let mut map = shared
        .fail_counters
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match state {
        Some(state) => {
            map.insert(ip.to_owned(), state);
        }
        None => {
            map.remove(ip);
        }
    }
}

/// Whether `ip` has an unexpired tempban; removes expired entries.
pub(crate) fn tempban_active(shared: &Shared, ip: &str, now_ms: i64) -> bool {
    let mut map = shared
        .tempbans
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let until = map.get(ip).copied();
    if until.is_some_and(|until| until <= now_ms) {
        map.remove(ip);
    }
    crate::auth::tempban_active(until, now_ms)
}

pub(super) fn set_tempban(shared: &Shared, ip: &str, until_ms: i64) {
    shared
        .tempbans
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(ip.to_owned(), until_ms);
}

pub(crate) fn persist_login_row(shared: &Shared, name: &str, success: &LoginSuccess) {
    let conn = shared
        .db
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(error) = crate::store::update_session(
        &conn,
        name,
        success.auth.ip.as_deref().unwrap_or_default(),
        success.auth.last_login,
        &success.auth.real_name,
    ) {
        log_warn(&format!("authme: login persistence failed: {error}"));
    }
    if let Err(error) = crate::store::set_logged(&conn, name, true) {
        log_warn(&format!("authme: login persistence failed: {error}"));
    }
    if let Err(error) = crate::store::set_session(&conn, name, success.grant_session) {
        log_warn(&format!("authme: login persistence failed: {error}"));
    }
    drop(conn);
}

pub(crate) fn send_welcome(shared: &Shared, player: PlayerId) {
    let settings = settings_of(shared);
    if !settings.registration.use_welcome_message {
        return;
    }
    let path = shared.data_dir.join("welcome.txt");
    let template = std::fs::read_to_string(&path).unwrap_or_default();
    if template.trim().is_empty() {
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
    let lines = crate::messages::render_welcome(&template, &tags);
    for line in &lines {
        let _ = Player::new(player.uuid()).send(line.clone());
    }
    if settings.registration.broadcast_welcome_message {
        for other in Player::online().unwrap_or_default() {
            if other.uuid().to_u128() == player.uuid().to_u128() {
                continue;
            }
            for line in &lines {
                let _ = other.send(line.clone());
            }
        }
    }
}

/// Why a configuration reload was refused.
#[derive(Debug)]
pub enum ReloadError {
    DbTypeChange,
    Other(String),
}

impl std::fmt::Display for ReloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DbTypeChange => f.write_str("database path changed; restart required"),
            Self::Other(message) => f.write_str(message),
        }
    }
}

/// Reloads config.toml, messages and spawns; DB changes require a restart.
pub fn reload(shared: &Arc<Shared>) -> std::result::Result<(), ReloadError> {
    let config_path = shared.data_dir.join("config.toml");
    let new_settings = Settings::load(&config_path).map_err(ReloadError::Other)?;
    let warnings = new_settings.validate().map_err(ReloadError::Other)?;
    for warning in &warnings {
        log_warn(&format!("authme reload: {warning}"));
    }
    let current_db = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .database
        .path
        .clone();
    if new_settings.database.path != current_db {
        log_warn("authme reload: database.path changed; restart the server to switch databases");
        return Err(ReloadError::DbTypeChange);
    }
    if new_settings.registration.registration_type != crate::settings::RegistrationType::Password {
        log_warn("authme reload: registration.type EMAIL/TWO_FACTOR is deferred");
    }
    if new_settings.deferred.enable_premium {
        log_warn("authme reload: deferred.enable_premium = true is ignored in 1.0");
    }
    let catalog = Catalog::from_settings(&shared.data_dir, &new_settings.messages);
    let spawns = Spawns::load(&shared.data_dir);
    *shared
        .settings
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(new_settings);
    *shared
        .messages
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(catalog);
    *shared
        .spawns
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = spawns;
    log_info("authme: configuration reloaded");
    Ok(())
}

pub fn disable(shared: &Arc<Shared>, ctx: &Ctx<'_>) -> Result<()> {
    shared.shutting_down.store(true, Ordering::SeqCst);
    let players: Vec<PlayerId> = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .keys()
        .copied()
        .collect();
    for player in players {
        let state = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&player)
            .cloned();
        if let Some(state) = state {
            if state.authenticated {
                let live = crate::teleport::player_location(player.uuid()).unwrap_or_default();
                let settings = settings_of(shared);
                let name = state.name.clone();
                let ip = state.ip.clone();
                {
                    let conn = shared
                        .db
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let _ = crate::store::update_session(&conn, &name, &ip, Some(now_ms()), &name);
                    let _ = crate::store::set_logged(&conn, &name, false);
                    let _ = crate::store::set_session(&conn, &name, settings.sessions.enabled);
                    if settings.restrictions.save_quit_location {
                        let _ = crate::store::update_quit_loc(&conn, &name, &live);
                    }
                }
                crate::limbo::cancel_tasks(shared, player);
                crate::limbo::remove_persisted(shared, player);
            } else {
                crate::limbo::restore_on_leave(shared, ctx, player);
            }
        }
    }
    let _ = crate::limbo::save_persisted(shared);
    Ok(())
}
