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

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::Duration;

use soulshale_plugin::Concurrent;
use soulshale_plugin::Sender;
use soulshale_plugin::prelude::*;
use soulshale_plugin::scheduler::{self, TaskId};

use crate::auth::{
    self, ChangePasswordDecision, LoginDecision, LoginFailureAction, LoginRequest, LoginSuccess,
    LogoutDecision, RegisterAfter, RegisterDecision, RegisterRequest, UnregisterDecision,
};
use crate::hash::{HashConfig, VerifyOutcome, hash, verify_configured};
use crate::messages::Catalog;
use crate::model::{
    Limbo, OnlinePlayer, PendingAuth, PlayerId, PreLoginInfo, StoredLocation, now_ms,
};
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
    pub quick_commands: Mutex<HashMap<PlayerId, std::time::Instant>>,
    pub fail_counters: Mutex<HashMap<String, FailureState>>,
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
    if settings.registration.registration_type != crate::settings::RegistrationType::Password {
        log_warn(
            "authme: registration.type EMAIL/TWO_FACTOR is deferred; registration is disabled",
        );
    }
    if settings.registration.second_arg as u8 == crate::settings::SecondArg::EmailOptional as u8
        || settings.registration.second_arg == crate::settings::SecondArg::EmailMandatory
    {
        log_warn("authme: registration.second_arg EMAIL forms are deferred; treated as NONE");
    }
    if settings.registration.apply_blind_effect {
        log_warn("authme: blindness is applied to unauthenticated players while in limbo");
    }
    if settings.hooks.use_essentials_motd {
        log_warn("authme: hooks.use_essentials_motd is accepted; /motd is allowed before login");
    }
    if settings.restrictions.hide_chat {
        log_warn("authme: restrictions.hide_chat is unsupported; only denying chat is implemented");
    }
    if settings.deferred.enable_premium {
        log_warn("authme: deferred.enable_premium = true is ignored in 1.0");
    }
    for (name, table) in [
        ("email", &settings.deferred.email),
        ("totp", &settings.deferred.totp),
        ("captcha", &settings.deferred.captcha),
        ("antibot", &settings.deferred.antibot),
        ("geoip", &settings.deferred.geoip),
    ] {
        if !table.keys.is_empty() {
            log_warn(&format!(
                "authme: deferred feature '{name}' is configured but unsupported in 1.0 ({})",
                table.keys.join(", ")
            ));
        }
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
        quick_commands: Mutex::new(HashMap::new()),
        fail_counters: Mutex::new(HashMap::new()),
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

fn online_snapshot(shared: &Shared, player: PlayerId) -> Option<(String, String, bool, u64)> {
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

fn is_current(shared: &Shared, player: PlayerId, generation: u64) -> bool {
    let online = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    online
        .get(&player)
        .is_some_and(|state| state.generation == generation)
}

fn settings_of(shared: &Shared) -> Arc<Settings> {
    Arc::clone(
        &shared
            .settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

fn hash_config(settings: &Settings) -> HashConfig {
    HashConfig {
        pbkdf2_rounds: settings.security.pbkdf2_rounds,
        double_md5_salt_length: settings.security.double_md5_salt_length,
        bcrypt_log2_rounds: settings.security.bcrypt_log2_rounds,
    }
}

fn other_logged_in_on_ip(shared: &Shared, player: PlayerId, ip: &str) -> usize {
    let online = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    online
        .values()
        .filter(|state| state.id != player && state.authenticated && state.ip == ip)
        .count()
}

fn has_permission(shared: &Shared, player: PlayerId, node: &str) -> bool {
    let _ = shared;
    Player::new(player.uuid())
        .has_permission(node)
        .unwrap_or(false)
}

fn fail_state(shared: &Shared, ip: &str) -> Option<FailureState> {
    shared
        .fail_counters
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(ip)
        .copied()
}

fn store_fail_state(shared: &Shared, ip: &str, state: Option<FailureState>) {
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

/// `/login <password>` flow (permission checked by the command handler).
pub fn submit_login(shared: &Arc<Shared>, player: PlayerId, password: String) {
    let Some((name, ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    if authenticated {
        send_notice(shared, player, &Message::new("error.logged_in"));
        return;
    }
    let settings = settings_of(shared);
    let allow_multiple =
        has_permission(shared, player, crate::model::perm::ALLOW_MULTIPLE_ACCOUNTS);
    let failure_state = fail_state(shared, &ip);
    let shared_bg = Arc::clone(shared);
    let name_bg = name.clone();
    let ip_bg = ip.clone();
    let settings_bg = Arc::clone(&settings);
    let _ = scheduler::run_async(move || {
        let permit = shared_bg.hash_permits.acquire();
        let stored = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::get_auth(&conn, &name_bg).ok().flatten()
        };
        let verify_outcome = match &stored {
            Some(auth) => verify_configured(
                settings_bg.security.password_hash,
                &settings_bg.security.legacy_hashes,
                &password,
                &name_bg.to_lowercase(),
                &auth.password,
                auth.salt.as_deref(),
            ),
            None => VerifyOutcome::NoMatch,
        };
        let online_now = is_current(&shared_bg, player, generation)
            && shared_bg
                .online
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&player)
                .is_some_and(|state| !state.authenticated);
        let request = LoginRequest {
            name: &name_bg,
            ip: &ip_bg,
            authenticated: false,
            auth: stored.as_ref(),
            verify_outcome,
            allow_multiple_accounts: allow_multiple,
            other_logged_in_on_ip: other_logged_in_on_ip(&shared_bg, player, &ip_bg),
            failure_state,
            player_online: online_now,
            now_ms: now_ms(),
        };
        let mut decision = auth::decide_login(&settings_bg, &request);
        if let LoginDecision::Success(success) = &mut decision
            && success.needs_rehash
        {
            let algo = success
                .legacy_algorithm
                .unwrap_or(settings_bg.security.password_hash);
            let configured = settings_bg.security.password_hash;
            let _ = algo;
            if let Ok((hash, salt)) = hash(
                configured,
                &password,
                &name_bg.to_lowercase(),
                &hash_config(&settings_bg),
            ) {
                let conn = shared_bg
                    .db
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = crate::store::update_password(&conn, &name_bg, &hash, salt.as_deref());
                success.auth.password = hash;
                success.auth.salt = salt;
            }
        }
        let account_names = match &decision {
            LoginDecision::Success(success) if success.effects.display_other_accounts => {
                let conn = shared_bg
                    .db
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                crate::store::accounts_by_ip(&conn, &ip_bg).unwrap_or_default()
            }
            _ => Vec::new(),
        };
        drop(permit);
        if let LoginDecision::Success(success) = &decision {
            persist_login_row(&shared_bg, &settings_bg, &name_bg, success);
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            apply_login_decision(
                &shared_bg,
                ctx,
                player,
                generation,
                &settings_bg,
                &name_bg,
                &ip_bg,
                decision,
                account_names,
            );
            Ok(())
        });
    });
}

fn persist_login_row(shared: &Shared, settings: &Settings, name: &str, success: &LoginSuccess) {
    let conn = shared
        .db
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = crate::store::update_session(
        &conn,
        name,
        success.auth.ip.as_deref().unwrap_or_default(),
        success.auth.last_login,
        &success.auth.real_name,
    );
    let _ = crate::store::set_logged(&conn, name, true);
    let _ = crate::store::set_session(
        &conn,
        name,
        settings.sessions.enabled || success.grant_session,
    );
    drop(conn);
}

fn clear_failure_counter(shared: &Shared, ip: &str) {
    store_fail_state(shared, ip, None);
}

#[allow(
    clippy::too_many_arguments,
    reason = "login application needs surrounding context"
)]
fn apply_login_decision(
    shared: &Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    generation: u64,
    settings: &Settings,
    name: &str,
    ip: &str,
    decision: LoginDecision,
    accounts: Vec<String>,
) {
    if !is_current(shared, player, generation) {
        return;
    }
    match decision {
        LoginDecision::AlreadyAuthenticated { message }
        | LoginDecision::MaxLoginPerIpExceeded { message } => send_notice(shared, player, &message),
        LoginDecision::UnknownUser {
            message,
            pending_register,
        } => {
            send_notice(shared, player, &message);
            if pending_register {
                let pending = if settings.registration.force {
                    PendingAuth::Register
                } else {
                    PendingAuth::Login
                };
                crate::limbo::switch_pending(shared, ctx, player, pending);
            }
        }
        LoginDecision::Offline => {}
        LoginDecision::WrongPassword {
            failure_state,
            action,
        } => {
            store_fail_state(shared, ip, Some(failure_state));
            match action {
                LoginFailureAction::Tempban {
                    message,
                    expires_at_ms,
                    ban_ip,
                    kick,
                    custom_command,
                } => {
                    send_notice(shared, player, &message);
                    if let Some(command) = custom_command {
                        let command = command
                            .replace("%time%", &expires_at_ms.to_string())
                            .replace("%player%", name);
                        let _ = soulshale_plugin::run_console(&command);
                    }
                    let _ = ban_ip;
                    if kick {
                        kick_notice(shared, player, &message);
                    }
                }
                LoginFailureAction::Kick { message } => kick_notice(shared, player, &message),
                LoginFailureAction::Notify { message } => send_notice(shared, player, &message),
            }
        }
        LoginDecision::Success(success) => {
            clear_failure_counter(shared, ip);
            apply_login_success(shared, ctx, player, generation, *success, None, accounts);
        }
    }
}

/// Applies a successful login: state, limbo restore, teleport, messages and hooks.
pub fn apply_login_success(
    shared: &Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    generation: u64,
    success: LoginSuccess,
    join_location: Option<StoredLocation>,
    accounts: Vec<String>,
) {
    let settings = settings_of(shared);
    let existing_join = {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(state) = online.get_mut(&player) else {
            return;
        };
        if state.generation != generation || state.authenticated {
            return;
        }
        state.authenticated = true;
        state.pending = PendingAuth::None;
        state.dialog = None;
        state
            .limbo
            .as_ref()
            .map(|limbo| limbo.join_location.clone())
    };
    let join_loc = join_location.or(existing_join);
    crate::limbo::cancel_tasks(shared, player);
    crate::dialog::clear(shared, ctx, player);
    crate::limbo::restore(shared, ctx, player);
    let current = crate::teleport::player_location(player.uuid()).unwrap_or_default();
    let stored_quit = success.auth.location.clone();
    let decision = crate::teleport_policy::decide_login_teleport(
        &settings,
        &crate::teleport_policy::LoginRestoreContext {
            current_location: &current,
            join_location: join_loc.as_ref(),
            stored_quit_location: &stored_quit,
        },
    );
    match decision {
        crate::teleport_policy::TeleportDecision::Skip => {}
        crate::teleport_policy::TeleportDecision::ToSpawn => {
            let _ = crate::teleport::teleport_to_spawn(shared, player.uuid());
        }
        crate::teleport_policy::TeleportDecision::ToQuitLocation => {
            let _ = crate::teleport::teleport_to_stored(shared, player, &stored_quit);
        }
        crate::teleport_policy::TeleportDecision::ToJoinLocation => {
            if let Some(join) = &join_loc {
                let _ = crate::teleport::teleport_to_stored(shared, player, join);
            }
        }
        crate::teleport_policy::TeleportDecision::ToFirstSpawn => {
            let _ = crate::teleport::teleport_to_first_spawn(shared, player.uuid());
        }
    }
    if success.effects.message.key == "login.success" {
        send_message(shared, player, "login.success", &[]);
    } else {
        send_notice(shared, player, &success.effects.message);
    }
    if success.effects.run_login_hooks {
        crate::hooks::run_event(shared, player, crate::hooks::HookEvent::Login);
    }
    if success.effects.run_first_login_hooks {
        crate::hooks::run_event(shared, player, crate::hooks::HookEvent::FirstLogin);
    }
    if success.effects.send_welcome {
        send_welcome(shared, player);
    }
    if success.effects.display_other_accounts {
        display_other_accounts(shared, player, &accounts);
    }
}

fn display_other_accounts(shared: &Shared, player: PlayerId, accounts: &[String]) {
    if accounts.len() <= 1 {
        return;
    }
    let (player_name, online_names) = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            online
                .get(&player)
                .map(|state| state.name.clone())
                .unwrap_or_default(),
            online
                .values()
                .map(|state| state.name.clone())
                .collect::<Vec<_>>(),
        )
    };
    if player_name.is_empty() {
        return;
    }
    let formatted = accounts
        .iter()
        .map(|name| {
            if let Some(display) = online_names
                .iter()
                .find(|online| online.eq_ignore_ascii_case(name))
            {
                format!("&a{display}&7")
            } else {
                name.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let list_line = Text::mini(&crate::messages::legacy_colors_to_markup(&format!(
        "&7{formatted}."
    )));
    let total = accounts.len().to_string();
    let online_players = Player::online().unwrap_or_default();
    for online_player in online_players {
        let target = PlayerId(online_player.uuid());
        if target == player
            && has_permission(shared, target, crate::model::perm::PLAYER_SEE_OWN_ACCOUNTS)
        {
            for line in render_for(
                shared,
                Some(target),
                "misc.accounts_owned_self",
                &[("%count", &total)],
            ) {
                let _ = online_player.send(line);
            }
            let _ = online_player.send(list_line.clone());
        } else if has_permission(shared, target, crate::model::perm::ADMIN_SEE_OTHER_ACCOUNTS) {
            for line in render_for(
                shared,
                Some(target),
                "misc.accounts_owned_other",
                &[("%name", &player_name), ("%count", &total)],
            ) {
                let _ = online_player.send(line);
            }
            let _ = online_player.send(list_line.clone());
        }
    }
}

fn send_welcome(shared: &Shared, player: PlayerId) {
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

/// `/register <password> [confirm]` flow.
pub fn submit_register(
    shared: &Arc<Shared>,
    player: PlayerId,
    password: String,
    confirmation: Option<String>,
) {
    let Some((name, ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    if authenticated {
        send_notice(shared, player, &Message::new("error.logged_in"));
        return;
    }
    let settings = settings_of(shared);
    let allow_multiple =
        has_permission(shared, player, crate::model::perm::ALLOW_MULTIPLE_ACCOUNTS);
    let shared_bg = Arc::clone(shared);
    let settings_bg = Arc::clone(&settings);
    let _ = scheduler::run_async(move || {
        let permit = shared_bg.hash_permits.acquire();
        let (already_registered, accounts_on_ip) = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                crate::store::exists(&conn, &name).unwrap_or(false),
                crate::store::accounts_by_ip(&conn, &ip).unwrap_or_default(),
            )
        };
        let online_now = is_current(&shared_bg, player, generation);
        let request = RegisterRequest {
            name: &name,
            ip: &ip,
            player_id: Some(player),
            authenticated: false,
            already_registered,
            accounts_on_ip: &accounts_on_ip,
            allow_multiple_accounts: allow_multiple,
            password: &password,
            confirmation: confirmation.as_deref(),
            player_online: online_now,
            now_ms: now_ms(),
        };
        let decision = auth::decide_register(&settings_bg, &request, |pw, lower| {
            hash(
                settings_bg.security.password_hash,
                pw,
                lower,
                &hash_config(&settings_bg),
            )
        });
        drop(permit);
        let mut auto_login: Option<LoginSuccess> = None;
        let mut auto_accounts: Vec<String> = Vec::new();
        if let RegisterDecision::Success(success) = &decision {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(error) = crate::store::save_auth(&conn, &success.auth) {
                drop(conn);
                let clear_shared = Arc::clone(&shared_bg);
                let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
                    crate::dialog::clear(&clear_shared, ctx, player);
                    send_notice(
                        &clear_shared,
                        player,
                        &Message::new("error.unexpected_error"),
                    );
                    let _ = error;
                    Ok(())
                });
                return;
            }
            drop(conn);
            if success.after == RegisterAfter::AutoLogin {
                let mut login_request = success.auth.clone();
                login_request.last_login = None;
                let login =
                    auth::complete_login(&settings_bg, &name, &ip, &login_request, now_ms(), true);
                if let LoginDecision::Success(login) = login {
                    persist_login_row(&shared_bg, &settings_bg, &name, &login);
                    if login.effects.display_other_accounts {
                        let conn = shared_bg
                            .db
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        auto_accounts =
                            crate::store::accounts_by_ip(&conn, &ip).unwrap_or_default();
                    }
                    auto_login = Some(*login);
                }
            }
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            if !is_current(&shared_bg, player, generation) {
                return Ok(());
            }
            match decision {
                RegisterDecision::Invalid { error } => {
                    send_notice(&shared_bg, player, &error.message());
                }
                RegisterDecision::AlreadyAuthenticated { message }
                | RegisterDecision::RegistrationDisabled { message }
                | RegisterDecision::AlreadyRegistered { message }
                | RegisterDecision::MaxRegPerIpExceeded { message } => {
                    send_notice(&shared_bg, player, &message);
                }
                RegisterDecision::Offline => {}
                RegisterDecision::HashFailed { message } => {
                    log_warn(&format!("authme: register hash failed: {message}"));
                    send_notice(&shared_bg, player, &Message::new("error.unexpected_error"));
                }
                RegisterDecision::Success(success) => {
                    send_notice(&shared_bg, player, &success.message);
                    if success.run_register_hooks {
                        crate::hooks::run_event(
                            &shared_bg,
                            player,
                            crate::hooks::HookEvent::Register,
                        );
                    }
                    match &success.after {
                        RegisterAfter::Kick { message } => {
                            kick_notice(&shared_bg, player, message);
                        }
                        RegisterAfter::RequestLogin => {
                            if let Some(state) = shared_bg
                                .online
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(&player)
                            {
                                state.registered = true;
                            }
                            crate::limbo::switch_pending(
                                &shared_bg,
                                ctx,
                                player,
                                PendingAuth::Login,
                            );
                            send_message(&shared_bg, player, "login.login_request", &[]);
                        }
                        RegisterAfter::AutoLogin => {
                            if let Some(state) = shared_bg
                                .online
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(&player)
                            {
                                state.registered = true;
                            }
                            if let Some(login) = auto_login {
                                apply_login_success(
                                    &shared_bg,
                                    ctx,
                                    player,
                                    generation,
                                    login,
                                    None,
                                    auto_accounts,
                                );
                            }
                        }
                    }
                }
            }
            Ok(())
        });
    });
}

/// `/logout` flow.
pub fn submit_logout(shared: &Arc<Shared>, player: PlayerId) {
    let Some((name, ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    let settings = settings_of(shared);
    let decision = auth::decide_logout(&settings, authenticated);
    let LogoutDecision::LoggedOut(effects) = decision else {
        if let LogoutDecision::NotLoggedIn { message } = decision {
            send_notice(shared, player, &message);
        }
        return;
    };
    let live = crate::teleport::player_location(player.uuid()).unwrap_or_default();
    let shared_bg = Arc::clone(shared);
    let settings_bg = Arc::clone(&settings);
    let _ = scheduler::run_async(move || {
        {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = crate::store::update_session(&conn, &name, &ip, Some(now_ms()), &name);
            let _ = crate::store::set_logged(&conn, &name, false);
            let _ = crate::store::set_session(&conn, &name, false);
            if effects.save_quit_location {
                let _ = crate::store::update_quit_loc(&conn, &name, &live);
            }
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            if !is_current(&shared_bg, player, generation) {
                return Ok(());
            }
            {
                let mut online = shared_bg
                    .online
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(state) = online.get_mut(&player) else {
                    return Ok(());
                };
                if !state.authenticated {
                    return Ok(());
                }
                state.authenticated = false;
                state.pending = if settings_bg.registration.force {
                    PendingAuth::Login
                } else {
                    PendingAuth::None
                };
                state.dialog = None;
                let limbo = captured_limbo_for(shared_bg.as_ref(), ctx, player, &live);
                state.limbo = Some(limbo.clone());
                crate::limbo::persist_limbo(&shared_bg, player, limbo);
            }
            crate::dialog::clear(&shared_bg, ctx, player);
            send_message(&shared_bg, player, "misc.logout", &[]);
            crate::hooks::run_event(&shared_bg, player, crate::hooks::HookEvent::Logout);
            let pending = if settings_bg.registration.force {
                PendingAuth::Login
            } else {
                PendingAuth::None
            };
            if pending != PendingAuth::None {
                crate::limbo::reapply(&shared_bg, ctx, player, pending);
            }
            if effects.teleport_on_join {
                let target = shared_bg
                    .online
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&player)
                    .and_then(|state| state.limbo.as_ref().map(|l| l.join_location.clone()));
                if let Some(location) = target {
                    let _ = crate::teleport::teleport_to(player.uuid(), &location);
                }
            }
            Ok(())
        });
    });
}

fn captured_limbo_for(
    shared: &Shared,
    ctx: &Ctx<'_>,
    player: PlayerId,
    location: &StoredLocation,
) -> Limbo {
    let persisted = {
        let map = shared
            .limbo_persisted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&crate::model::uuid_to_string(player.uuid()))
            .cloned()
    };
    crate::limbo::capture_limbo(ctx, player.uuid(), location.clone(), persisted.as_ref())
}

/// `/changepassword <old> <new>` flow.
pub fn submit_change_password(
    shared: &Arc<Shared>,
    player: PlayerId,
    old_password: String,
    new_password: String,
) {
    let Some((name, _ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    let settings = settings_of(shared);
    let shared_bg = Arc::clone(shared);
    let _ = scheduler::run_async(move || {
        let permit = shared_bg.hash_permits.acquire();
        let stored = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::get_auth(&conn, &name).ok().flatten()
        };
        let old_matches = stored.as_ref().is_some_and(|auth| {
            verify_configured(
                settings.security.password_hash,
                &settings.security.legacy_hashes,
                &old_password,
                &name.to_lowercase(),
                &auth.password,
                auth.salt.as_deref(),
            ) != VerifyOutcome::NoMatch
        });
        drop(permit);
        let decision = auth::decide_change_password(
            &settings,
            authenticated,
            old_matches,
            &name,
            &new_password,
            |pw, lower| {
                hash(
                    settings.security.password_hash,
                    pw,
                    lower,
                    &hash_config(&settings),
                )
            },
        );
        if let ChangePasswordDecision::Updated {
            hash: new_hash,
            salt,
            ..
        } = &decision
        {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = crate::store::update_password(&conn, &name, new_hash, salt.as_deref());
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            if !is_current(&shared_bg, player, generation) {
                return Ok(());
            }
            match decision {
                ChangePasswordDecision::NotLoggedIn { message } => {
                    send_notice(&shared_bg, player, &message);
                }
                ChangePasswordDecision::InvalidNewPassword { error } => {
                    send_notice(&shared_bg, player, &error.message());
                }
                ChangePasswordDecision::WrongPassword { message } => {
                    send_notice(&shared_bg, player, &message);
                }
                ChangePasswordDecision::HashFailed { message } => {
                    log_warn(&format!("authme: change password hash failed: {message}"));
                    send_notice(&shared_bg, player, &Message::new("error.unexpected_error"));
                }
                ChangePasswordDecision::Updated { message, .. } => {
                    crate::dialog::clear(&shared_bg, ctx, player);
                    send_notice(&shared_bg, player, &message);
                }
            }
            Ok(())
        });
    });
}

/// `/unregister <password>` flow.
pub fn submit_unregister(shared: &Arc<Shared>, player: PlayerId, password: String) {
    let Some((name, _ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    let settings = settings_of(shared);
    let shared_bg = Arc::clone(shared);
    let _ = scheduler::run_async(move || {
        let permit = shared_bg.hash_permits.acquire();
        let stored = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::get_auth(&conn, &name).ok().flatten()
        };
        let password_matches = stored.as_ref().is_some_and(|auth| {
            verify_configured(
                settings.security.password_hash,
                &settings.security.legacy_hashes,
                &password,
                &name.to_lowercase(),
                &auth.password,
                auth.salt.as_deref(),
            ) != VerifyOutcome::NoMatch
        });
        drop(permit);
        let decision = auth::decide_unregister(&settings, authenticated, password_matches);
        if let UnregisterDecision::Unregistered(_) = &decision {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = crate::store::delete_auth(&conn, &name);
        }
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            if !is_current(&shared_bg, player, generation) {
                return Ok(());
            }
            match decision {
                UnregisterDecision::NotLoggedIn { message }
                | UnregisterDecision::WrongPassword { message } => {
                    send_notice(&shared_bg, player, &message);
                }
                UnregisterDecision::Unregistered(effects) => {
                    finish_unregister(&shared_bg, ctx, player, &effects);
                }
            }
            Ok(())
        });
    });
}

fn finish_unregister(
    shared: &Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    effects: &auth::UnregisterEffects,
) {
    let settings = settings_of(shared);
    let live = crate::teleport::player_location(player.uuid()).unwrap_or_default();
    {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = online.get_mut(&player) {
            state.authenticated = false;
            state.registered = false;
            state.dialog = None;
            state.pending = if effects.apply_limbo {
                PendingAuth::Register
            } else {
                PendingAuth::None
            };
            state.limbo = if effects.apply_limbo {
                Some(captured_limbo_for(shared, ctx, player, &live))
            } else {
                None
            };
        }
    }
    crate::dialog::clear(shared, ctx, player);
    if effects.apply_limbo {
        let limbo = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&player)
            .and_then(|state| state.limbo.clone());
        if let Some(limbo) = limbo {
            crate::limbo::persist_limbo(shared, player, limbo);
        }
        crate::limbo::reapply(shared, ctx, player, PendingAuth::Register);
        if effects.teleport_on_join {
            let _ = crate::teleport::teleport_to_spawn(shared, player.uuid());
        }
    }
    let _ = settings;
    send_notice(shared, player, &effects.message);
    if effects.run_unregister_hooks {
        crate::hooks::run_event(shared, player, crate::hooks::HookEvent::Unregister);
    }
}

/// Force-login an online player without a password (`/authme forcelogin`).
pub fn force_login(shared: &Arc<Shared>, player: PlayerId) {
    let Some((name, ip, authenticated, generation)) = online_snapshot(shared, player) else {
        return;
    };
    if authenticated {
        send_notice(shared, player, &Message::new("error.logged_in"));
        return;
    }
    let settings = settings_of(shared);
    let shared_bg = Arc::clone(shared);
    let _ = scheduler::run_async(move || {
        let stored = {
            let conn = shared_bg
                .db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::store::get_auth(&conn, &name).ok().flatten()
        };
        let Some(auth) = stored else {
            let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |_ctx| {
                send_notice(&shared_bg, player, &Message::new("error.unregistered_user"));
                Ok(())
            });
            return;
        };
        let login = auth::complete_login(&settings, &name, &ip, &auth, now_ms(), true);
        if let LoginDecision::Success(success) = &login {
            persist_login_row(&shared_bg, &settings, &name, success);
        }
        let account_names = match &login {
            LoginDecision::Success(success) if success.effects.display_other_accounts => {
                let conn = shared_bg
                    .db
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                crate::store::accounts_by_ip(&conn, &ip).unwrap_or_default()
            }
            _ => Vec::new(),
        };
        let _ = scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
            apply_login_decision(
                &shared_bg,
                ctx,
                player,
                generation,
                &settings,
                &name,
                &ip,
                login,
                account_names,
            );
            Ok(())
        });
    });
}

/// Post-unregister online state reset (limbo/hooks/message), after the row was deleted.
pub fn reset_online_after_unregister(shared: &Arc<Shared>, player: PlayerId) {
    let settings = settings_of(shared);
    let effect_settings = settings.clone();
    let shared = Arc::clone(shared);
    if scheduler::run_on(Owner::of_entity(player.uuid()), 0, move |ctx| {
        let effects = auth::UnregisterEffects {
            message: Message::new("unregister.success"),
            run_unregister_hooks: true,
            apply_limbo: effect_settings.registration.force,
            teleport_on_join: effect_settings.registration.force,
            apply_blind_effect: effect_settings.registration.force
                && effect_settings.registration.apply_blind_effect,
        };
        finish_unregister(&shared, ctx, player, &effects);
        Ok(())
    })
    .is_err()
    {
        log_warn("authme: failed to schedule unregister reset");
    }
}

/// Reloads config.toml, messages and spawns; DB changes require a restart.
pub fn reload(shared: &Arc<Shared>) -> std::result::Result<(), String> {
    let config_path = shared.data_dir.join("config.toml");
    let new_settings = Settings::load(&config_path)?;
    let warnings = new_settings.validate()?;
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
        let message = "database.path changed; restart the server to switch databases".to_owned();
        log_warn(&format!("authme reload: {message}"));
        return Err(message);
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
    {
        let spawns = shared
            .spawns
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        spawns.flush();
    }
    let _ = Duration::from_secs(0);
    Ok(())
}
