//! Shared data model: auth rows, limbo, online players and permission node names.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use soulshale_plugin::{Location, Uuid, Vec3};

/// A player UUID with `Eq` and `Hash` (the ABI `Uuid` has neither), usable as a map key.
#[derive(Clone, Copy, Debug)]
pub struct PlayerId(pub Uuid);

impl Default for PlayerId {
    fn default() -> Self {
        Self(Uuid::NIL)
    }
}

impl PlayerId {
    pub fn uuid(self) -> Uuid {
        self.0
    }
}

impl PartialEq for PlayerId {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_u128() == other.0.to_u128()
    }
}

impl Eq for PlayerId {}

impl std::hash::Hash for PlayerId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u128(self.0.to_u128());
    }
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

pub fn uuid_to_string(uuid: Uuid) -> String {
    let value = uuid.to_u128();
    let bytes = value.to_be_bytes();
    let mut out = String::with_capacity(36);
    for (i, byte) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn uuid_from_str(text: &str) -> Option<Uuid> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    let mut hi = [0u8; 8];
    let mut lo = [0u8; 8];
    hi.copy_from_slice(&bytes[..8]);
    lo.copy_from_slice(&bytes[8..]);
    Some(Uuid::from_u128(
        (u128::from(u64::from_be_bytes(hi)) << 64) | u128::from(u64::from_be_bytes(lo)),
    ))
}

/// A location stored in the `AuthMe` database columns and persisted files.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredLocation {
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub world: String,
    pub yaw: f32,
    pub pitch: f32,
}

impl Default for StoredLocation {
    fn default() -> Self {
        Self {
            x: 0.0,
            y: 0.0,
            z: 0.0,
            world: "world".to_owned(),
            yaw: 0.0,
            pitch: 0.0,
        }
    }
}

impl StoredLocation {
    /// The `AuthMe` "no quit location" value: `(0, 0, 0, "world")`.
    pub fn is_sentinel(&self) -> bool {
        self.x == 0.0 && self.y == 0.0 && self.z == 0.0 && self.world == "world"
    }

    pub fn from_location(world_name: &str, location: &Location) -> Self {
        Self {
            x: location.pos.x,
            y: location.pos.y,
            z: location.pos.z,
            world: world_name.to_owned(),
            yaw: location.yaw,
            pitch: location.pitch,
        }
    }

    pub fn to_location(&self, world: soulshale_plugin::WorldHandle) -> Location {
        Location {
            world,
            pos: Vec3 {
                x: self.x,
                y: self.y,
                z: self.z,
            },
            yaw: self.yaw,
            pitch: self.pitch,
        }
    }
}

/// One row of the `AuthMe` `authme` table.
#[derive(Clone, Debug, PartialEq)]
pub struct PlayerAuth {
    /// Row id (`0` for an unsaved row).
    pub id: i64,
    /// Lowercase account name, the lookup key.
    pub username: String,
    pub real_name: String,
    pub password: String,
    pub salt: Option<String>,
    /// Last known IP.
    pub ip: Option<String>,
    /// Last login time in epoch milliseconds.
    pub last_login: Option<i64>,
    /// Registration time in epoch milliseconds.
    pub reg_date: i64,
    pub reg_ip: Option<String>,
    /// Stored quit location (or the sentinel).
    pub location: StoredLocation,
    pub email: Option<String>,
    /// `isLogged` column.
    pub logged: bool,
    /// `hasSession` column.
    pub has_session: bool,
    pub totp: Option<String>,
    pub player_uuid: Option<PlayerId>,
    pub premium_uuid: Option<PlayerId>,
}

/// Limbo values captured at join and restored on authentication.
#[derive(Clone, Debug, PartialEq)]
pub struct Limbo {
    /// The player's location before limbo applies.
    pub join_location: StoredLocation,
    pub allow_flight: bool,
    pub may_fly: bool,
    pub flying: bool,
    pub walk_speed: f32,
    pub fly_speed: f32,
    /// Epoch milliseconds of the last persistence.
    pub persisted_at: i64,
}

/// Which prompt the player currently needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingAuth {
    None,
    Login,
    Register,
}

/// Which post-join dialog is open, when any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogMode {
    Login,
    Register,
}

/// A player's state while online.
#[derive(Clone, Debug, PartialEq)]
pub struct OnlinePlayer {
    pub id: PlayerId,
    /// Name as the server reports it.
    pub name: String,
    pub ip: String,
    pub authenticated: bool,
    /// Client locale, once seen.
    pub locale: Option<String>,
    pub limbo: Option<Limbo>,
    /// Bumped on every join; async completions drop results from an older generation.
    pub generation: u64,
    /// Join time in epoch milliseconds (quick-command window).
    pub joined_at_ms: i64,
    /// Whether an account row existed at join.
    pub registered: bool,
    pub pending: PendingAuth,
    /// Plain, lowercase title of the currently open menu, if tracked.
    pub menu_title: Option<String>,
    pub dialog: Option<DialogMode>,
}

/// Pre-login facts captured on the login thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreLoginInfo {
    pub name: String,
    pub id: PlayerId,
    pub ip: String,
    pub hostname: Option<String>,
}

/// Permission nodes from `AuthMe`'s `plugin.yml`.
pub mod perm {
    pub const ALLOW_CHAT_BEFORE_LOGIN: &str = "authme.allowchatbeforelogin";
    pub const ALLOW_MULTIPLE_ACCOUNTS: &str = "authme.allowmultipleaccounts";
    pub const BYPASS_FORCE_SURVIVAL: &str = "authme.bypassforcesurvival";
    pub const BYPASS_PURGE: &str = "authme.bypasspurge";

    pub const PLAYER_LOGIN: &str = "authme.player.login";
    pub const PLAYER_LOGOUT: &str = "authme.player.logout";
    pub const PLAYER_REGISTER: &str = "authme.player.register";
    pub const PLAYER_UNREGISTER: &str = "authme.player.unregister";
    pub const PLAYER_CHANGE_PASSWORD: &str = "authme.player.changepassword";
    pub const PLAYER_QUICK_COMMANDS: &str = "authme.player.protection.quickcommandsprotection";
    pub const PLAYER_SEE_OWN_ACCOUNTS: &str = "authme.player.seeownaccounts";
    pub const PLAYER_CAN_BE_FORCED: &str = "authme.player.canbeforced";

    pub const ADMIN_REGISTER: &str = "authme.admin.register";
    pub const ADMIN_UNREGISTER: &str = "authme.admin.unregister";
    pub const ADMIN_FORCE_LOGIN: &str = "authme.admin.forcelogin";
    pub const ADMIN_CHANGE_PASSWORD: &str = "authme.admin.changepassword";
    pub const ADMIN_LAST_LOGIN: &str = "authme.admin.lastlogin";
    pub const ADMIN_ACCOUNTS: &str = "authme.admin.accounts";
    pub const ADMIN_SEE_OTHER_ACCOUNTS: &str = "authme.admin.seeotheraccounts";
    pub const ADMIN_GET_IP: &str = "authme.admin.getip";
    pub const ADMIN_SPAWN: &str = "authme.admin.spawn";
    pub const ADMIN_SET_SPAWN: &str = "authme.admin.setspawn";
    pub const ADMIN_FIRST_SPAWN: &str = "authme.admin.firstspawn";
    pub const ADMIN_SET_FIRST_SPAWN: &str = "authme.admin.setfirstspawn";
    pub const ADMIN_PURGE: &str = "authme.admin.purge";
    pub const ADMIN_PURGE_PLAYER: &str = "authme.admin.purgeplayer";
    pub const ADMIN_RELOAD: &str = "authme.admin.reload";
    pub const ADMIN_PURGE_LAST_POS: &str = "authme.admin.purgelastpos";
    pub const ADMIN_RESET_POS: &str = "authme.admin.resetpos";
    pub const ADMIN_ABOUT: &str = "authme.admin.about";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_round_trips() {
        let text = "a8674b3e-7c1a-4cfa-8f37-1c6e7d2b9f44";
        let uuid = uuid_from_str(text).expect("valid uuid");
        assert_eq!(uuid_to_string(uuid), text);
        assert!(uuid_from_str("not-a-uuid").is_none());
        assert!(uuid_from_str("a8674b3e7c1a4cfa8f371c6e7d2b9f44").is_some());
    }

    #[test]
    fn sentinel_detection() {
        assert!(StoredLocation::default().is_sentinel());
        let other = StoredLocation {
            y: 64.0,
            ..StoredLocation::default()
        };
        assert!(!other.is_sentinel());
        let other_world = StoredLocation {
            world: "nether".to_owned(),
            ..StoredLocation::default()
        };
        assert!(!other_world.is_sentinel());
    }
}
