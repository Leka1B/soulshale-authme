//! Command registration, shared handler helpers and permissions.

use std::sync::Arc;

use soulshale_plugin::prelude::*;
use soulshale_plugin::{Concurrent, Invocation, Sender, SuggestRequest};

use crate::model::{PlayerId, StoredLocation, perm};
use crate::runtime::{self, Shared};
use crate::validation::ValidationError;

pub mod admin;
pub mod help;
pub mod player;

/// The command node type for this plugin.
pub type Cmd = Command<crate::AuthMe, Concurrent>;

/// Registers permissions and all command trees.
#[allow(
    clippy::needless_pass_by_value,
    reason = "lib.rs passes an Arc by value"
)]
pub fn register(load: &mut Load<crate::AuthMe, Concurrent>, shared: Arc<Shared>) -> Result<()> {
    register_permissions(load)?;

    for label in ["login", "l", "log"] {
        load.command(player::login_tree(label, &shared))?;
    }
    load.command(player::logout_tree("logout", &shared))?;
    for label in ["register", "reg"] {
        load.command(player::register_tree(label, &shared))?;
    }
    for label in ["unregister", "unreg"] {
        load.command(player::unregister_tree(label, &shared))?;
    }
    for label in ["changepassword", "changepass", "cp"] {
        load.command(player::change_password_tree(label, &shared))?;
    }

    load.command(admin::authme_tree(&shared))?;

    for label in ["help", "hlp", "h", "sos", "?"] {
        load.command(help::root_help_tree(label, &shared))?;
    }
    Ok(())
}

fn register_permissions(load: &mut Load<crate::AuthMe, Concurrent>) -> Result<()> {
    for node in [
        perm::PLAYER_LOGIN,
        perm::PLAYER_LOGOUT,
        perm::PLAYER_REGISTER,
        perm::PLAYER_UNREGISTER,
        perm::PLAYER_CHANGE_PASSWORD,
        perm::PLAYER_SEE_OWN_ACCOUNTS,
        perm::PLAYER_CAN_BE_FORCED,
        perm::PLAYER_QUICK_COMMANDS,
    ] {
        load.permission(node, PermissionDefault::True)?;
    }
    for node in [
        perm::ADMIN_REGISTER,
        perm::ADMIN_UNREGISTER,
        perm::ADMIN_FORCE_LOGIN,
        perm::ADMIN_CHANGE_PASSWORD,
        perm::ADMIN_LAST_LOGIN,
        perm::ADMIN_ACCOUNTS,
        perm::ADMIN_SEE_OTHER_ACCOUNTS,
        perm::ADMIN_GET_IP,
        perm::ADMIN_SPAWN,
        perm::ADMIN_SET_SPAWN,
        perm::ADMIN_FIRST_SPAWN,
        perm::ADMIN_SET_FIRST_SPAWN,
        perm::ADMIN_PURGE,
        perm::ADMIN_PURGE_PLAYER,
        perm::ADMIN_PURGE_LAST_POS,
        perm::ADMIN_RESET_POS,
        perm::ADMIN_RELOAD,
        perm::ADMIN_ABOUT,
        perm::ALLOW_MULTIPLE_ACCOUNTS,
        perm::BYPASS_FORCE_SURVIVAL,
    ] {
        load.permission(node, PermissionDefault::Op)?;
    }
    for node in [perm::ALLOW_CHAT_BEFORE_LOGIN, perm::BYPASS_PURGE] {
        load.permission(node, PermissionDefault::False)?;
    }
    Ok(())
}

/// Builds a literal command node.
pub fn literal(name: &str) -> Cmd {
    Cmd::literal(name)
}

/// Builds a required argument command node.
pub fn arg(name: &str, kind: ArgType) -> Cmd {
    Cmd::argument(name, kind)
}

/// Attaches a handler receiving the shared plugin state.
pub fn with_shared<F>(node: Cmd, shared: &Arc<Shared>, f: F) -> Cmd
where
    F: for<'a> Fn(&Arc<Shared>, &Invocation<'a>) -> Result<i32> + Send + Sync + 'static,
{
    let shared = Arc::clone(shared);
    node.executes(move |_this, _ctx, inv| f(&shared, inv))
}

/// Attaches a tab-completion provider receiving the shared plugin state.
pub fn with_suggest<F>(node: Cmd, shared: &Arc<Shared>, f: F) -> Cmd
where
    F: for<'a> Fn(&Arc<Shared>, &SuggestRequest<'a>) -> Vec<String> + Send + Sync + 'static,
{
    let shared = Arc::clone(shared);
    node.suggests(move |_this, _ctx, request| Ok(f(&shared, request)))
}

/// Adds online player names as tab completions.
pub fn suggest_players(node: Cmd, shared: &Arc<Shared>) -> Cmd {
    with_suggest(node, shared, |shared, request| {
        let prefix = request.remaining().to_ascii_lowercase();
        online_names(shared)
            .into_iter()
            .filter(|name| name.to_ascii_lowercase().starts_with(&prefix))
            .collect()
    })
}

/// Online players sorted case-insensitively by name.
pub fn online_names(shared: &Shared) -> Vec<String> {
    let online = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut names: Vec<String> = online.values().map(|entry| entry.name.clone()).collect();
    names.sort_by_key(|name| name.to_ascii_lowercase());
    names
}

/// The player id behind a sender, when the sender is a player.
pub fn sender_player(sender: Sender) -> Option<PlayerId> {
    match sender {
        Sender::Player(uuid) => Some(PlayerId(uuid)),
        Sender::Console | Sender::CommandBlock(..) | Sender::Entity(_) => None,
    }
}

/// Checks a permission node for the sender. Console and other non-player senders pass.
pub fn has_permission(sender: Sender, node: &str) -> bool {
    match sender {
        Sender::Player(uuid) => Player::new(uuid).has_permission(node).unwrap_or(false),
        Sender::Console | Sender::CommandBlock(..) | Sender::Entity(_) => true,
    }
}

/// Checks any of the permission nodes for the sender.
pub fn has_any_permission(sender: Sender, nodes: &[&str]) -> bool {
    nodes.iter().any(|node| has_permission(sender, node))
}

/// Checks a permission and sends `error.no_permission` on failure.
pub fn require_permission(shared: &Shared, sender: Sender, node: &str) -> bool {
    if has_permission(sender, node) {
        return true;
    }
    runtime::reply(shared, sender, "error.no_permission", &[]);
    false
}

/// Checks any permission and sends `error.no_permission` on failure.
pub fn require_any_permission(shared: &Shared, sender: Sender, nodes: &[&str]) -> bool {
    if has_any_permission(sender, nodes) {
        return true;
    }
    runtime::reply(shared, sender, "error.no_permission", &[]);
    false
}

/// Requires a player sender, sending the `AuthMe` player-only message otherwise.
pub fn require_player(
    shared: &Shared,
    sender: Sender,
    alternative: Option<&str>,
) -> Option<PlayerId> {
    if let Some(player) = sender_player(sender) {
        return Some(player);
    }
    if let Some(alternative) = alternative {
        runtime::reply(
            shared,
            sender,
            "command.player_only_alternative",
            &[("alternative", alternative)],
        );
    } else {
        runtime::reply(shared, sender, "command.player_only", &[]);
    }
    None
}

/// Finds an online player by name, case-insensitively.
pub fn find_online(shared: &Shared, name: &str) -> Option<(PlayerId, String)> {
    let online = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    online
        .iter()
        .find(|(_, entry)| entry.name.eq_ignore_ascii_case(name))
        .map(|(id, entry)| (*id, entry.name.clone()))
}

/// Finds an online player by id.
pub fn online_player(shared: &Shared, id: PlayerId) -> Option<String> {
    let online = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    online.get(&id).map(|entry| entry.name.clone())
}

/// The IP stored for an online player.
pub fn online_ip(shared: &Shared, id: PlayerId) -> Option<String> {
    let online = shared
        .online
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    online.get(&id).map(|entry| entry.ip.clone())
}

/// Sends a plain chat line to the sender.
pub fn reply_plain(sender: Sender, line: &str) {
    runtime::reply_lines(sender, &[Text::plain(line)]);
}

/// Sends rendered lines to the sender from a background or scheduled task.
pub fn respond_lines(sender: Sender, lines: Vec<Text>) {
    let _ = scheduler::run_on(Owner::Global, 0, move |_| {
        runtime::reply_lines(sender, &lines);
        Ok(())
    });
}

/// Sends a message key to the sender from a background task.
pub fn respond(shared: &Arc<Shared>, sender: Sender, key: &'static str) {
    let shared = Arc::clone(shared);
    let _ = scheduler::run_on(Owner::Global, 0, move |_| {
        runtime::reply(&shared, sender, key, &[]);
        Ok(())
    });
}

/// Sends a message key with placeholders to the sender from a background task.
pub fn respond_key(
    shared: &Arc<Shared>,
    sender: Sender,
    key: &'static str,
    placeholders: Vec<(String, String)>,
) {
    let shared = Arc::clone(shared);
    let _ = scheduler::run_on(Owner::Global, 0, move |_| {
        let pairs: Vec<(&str, &str)> = placeholders
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        runtime::reply(&shared, sender, key, &pairs);
        Ok(())
    });
}

/// Sends a plain line to the sender from a background task.
pub fn respond_plain(sender: Sender, line: String) {
    let _ = scheduler::run_on(Owner::Global, 0, move |_| {
        runtime::reply_lines(sender, &[Text::plain(&line)]);
        Ok(())
    });
}

/// Schedules background work, reporting `error.unexpected_error` when scheduling fails.
#[allow(
    clippy::needless_pass_by_value,
    reason = "lib.rs passes an Arc by value"
)]
pub fn run_async<F>(shared: Arc<Shared>, sender: Sender, work: F)
where
    F: FnOnce() + Send + 'static,
{
    if let Err(error) = scheduler::run_async(work) {
        log::warn!("failed to schedule command task: {error}");
        runtime::reply(&shared, sender, "error.unexpected_error", &[]);
    }
}

/// Replies with the validation error message.
pub fn reply_validation_error(shared: &Shared, sender: Sender, error: &ValidationError) {
    let key = error.key();
    match error {
        ValidationError::PasswordForbiddenCharacters { pattern }
        | ValidationError::InvalidNameCharacters { pattern } => {
            runtime::reply(shared, sender, key, &[("valid_chars", pattern)]);
        }
        _ => runtime::reply(shared, sender, key, &[]),
    }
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

/// Captures a player's current location in `AuthMe`'s stored location shape.
pub fn player_location(uuid: Uuid) -> Option<StoredLocation> {
    let position = Player::new(uuid).position().ok()?;
    let world = world_folder(position.world);
    Some(StoredLocation {
        x: position.pos.x,
        y: position.pos.y,
        z: position.pos.z,
        world,
        yaw: position.yaw,
        pitch: position.pitch,
    })
}

/// Resolves a player name by UUID, preferring the online entry.
pub fn name_of(shared: &Shared, uuid: Uuid) -> Option<String> {
    let id = PlayerId(uuid);
    if let Some(name) = online_player(shared, id) {
        return Some(name);
    }
    Player::new(uuid)
        .name()
        .ok()
        .filter(|name| !name.is_empty())
}
