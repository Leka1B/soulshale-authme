//! `config.toml`: the native settings model, defaults and validation.

use std::path::Path;

use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::hash::{HashAlgorithm, HashConfig};

macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            pub fn parse(text: &str) -> Option<Self> {
                match text.to_ascii_uppercase().as_str() {
                    $($text => Some(Self::$variant),)+
                    _ => None,
                }
            }

            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl TryFrom<String> for $name {
            type Error = String;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(&value).ok_or_else(|| format!("unknown value {value:?}"))
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.as_str().to_owned()
            }
        }
    };
}

string_enum!(
    /// `registration.type`.
    RegistrationType {
        Password => "PASSWORD",
        Email => "EMAIL",
        TwoFactor => "TWO_FACTOR",
    }
);

string_enum!(
    /// `registration.second_arg`.
    SecondArg {
        None => "NONE",
        Confirmation => "CONFIRMATION",
        EmailOptional => "EMAIL_OPTIONAL",
        EmailMandatory => "EMAIL_MANDATORY",
    }
);

string_enum!(
    /// `limbo.restore_allow_flight`.
    AllowFlightRestore {
        Restore => "RESTORE",
        Nothing => "NOTHING",
        Enable => "ENABLE",
        Disable => "DISABLE",
    }
);

string_enum!(
    /// `limbo.restore_fly_speed` and `limbo.restore_walk_speed`.
    SpeedRestore {
        Restore => "RESTORE",
        Default => "DEFAULT",
        MaxRestore => "MAX_RESTORE",
        RestoreNoZero => "RESTORE_NO_ZERO",
    }
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct Settings {
    pub database: DatabaseSettings,
    pub restrictions: RestrictionSettings,
    pub registration: RegistrationSettings,
    pub limbo: LimboSettings,
    pub sessions: SessionSettings,
    pub security: SecuritySettings,
    pub messages: MessageSettings,
    pub protection: ProtectionSettings,
    pub hooks: HooksSettings,
    pub deferred: DeferredSettings,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseSettings {
    pub path: String,
    pub caching: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RestrictionSettings {
    pub allow_chat: bool,
    pub hide_chat: bool,
    pub allow_commands: Vec<String>,
    pub max_reg_per_ip: u32,
    pub min_nickname_length: usize,
    pub max_nickname_length: usize,
    pub force_single_session: bool,
    pub force_spawn_on_join: bool,
    pub force_spawn_worlds: Vec<String>,
    pub save_quit_location: bool,
    pub allow_restricted_user: bool,
    pub allowed_restricted_users: Vec<String>,
    pub ban_unsafed_ip: bool,
    pub kick_non_registered: bool,
    pub kick_on_wrong_password: bool,
    pub teleport_unauthed_to_spawn: bool,
    pub allow_movement: bool,
    pub login_timeout: i64,
    pub register_timeout: i64,
    pub allowed_nickname_characters: String,
    pub allowed_movement_radius: u32,
    pub protect_inventory_before_login: bool,
    pub deny_tab_complete_before_login: bool,
    pub display_other_accounts: bool,
    pub spawn_priority: String,
    pub max_login_per_ip: u32,
    pub max_join_per_ip: u32,
    pub no_teleport: bool,
    pub allowed_password_characters: String,
    pub force_survival_mode: bool,
    pub unrestricted_names: Vec<String>,
    pub unrestricted_inventories: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistrationSettings {
    pub enabled: bool,
    pub message_interval: u32,
    pub force: bool,
    #[serde(rename = "type")]
    pub registration_type: RegistrationType,
    pub second_arg: SecondArg,
    pub force_kick_after_register: bool,
    pub force_login_after_register: bool,
    pub use_welcome_message: bool,
    pub broadcast_welcome_message: bool,
    pub delay_join_message: bool,
    pub custom_join_message: String,
    pub remove_join_message: bool,
    pub remove_leave_message: bool,
    pub remove_unlogged_leave_message: bool,
    pub apply_blind_effect: bool,
    pub prevent_other_case: bool,
    pub post_join_dialog: bool,
    pub dialog_show_body: bool,
    pub dialog_stack_buttons_vertically: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LimboSettings {
    pub persistence: bool,
    pub restore_allow_flight: AllowFlightRestore,
    pub restore_fly_speed: SpeedRestore,
    pub restore_walk_speed: SpeedRestore,
    pub recreate_ender_pearls: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionSettings {
    pub enabled: bool,
    pub timeout_minutes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecuritySettings {
    pub password_hash: HashAlgorithm,
    pub legacy_hashes: Vec<HashAlgorithm>,
    pub min_password_length: usize,
    pub max_password_length: usize,
    pub unsafe_passwords: Vec<String>,
    pub pbkdf2_rounds: u32,
    pub double_md5_salt_length: usize,
    pub bcrypt_log2_rounds: u32,
    pub tempban: TempbanSettings,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TempbanSettings {
    pub enable: bool,
    pub max_login_tries: u32,
    pub tempban_length_minutes: u64,
    pub minutes_before_counter_reset: u64,
    pub custom_command: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MessageSettings {
    pub language: String,
    pub per_player_locale: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct ProtectionSettings {
    pub quick_commands: QuickCommandSettings,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuickCommandSettings {
    pub deny_before_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct HooksSettings {
    pub use_essentials_motd: bool,
    pub on_join: Vec<HookEntry>,
    pub on_login: Vec<HookEntry>,
    pub on_session_login: Vec<HookEntry>,
    pub on_first_login: Vec<HookEntry>,
    pub on_register: Vec<HookEntry>,
    pub on_unregister: Vec<HookEntry>,
    pub on_logout: Vec<HookEntry>,
}

/// A hook command: a bare string (player executor, no delay) or a table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HookEntry {
    Command(String),
    Spec(HookSpec),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HookSpec {
    pub command: String,
    /// `PLAYER` (default) or `CONSOLE`.
    pub executor: String,
    pub delay: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_accounts_at_least: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_accounts_less_than: Option<u32>,
}

impl HookEntry {
    pub fn spec(&self) -> HookSpec {
        match self {
            HookEntry::Command(command) => HookSpec {
                command: command.clone(),
                ..HookSpec::default()
            },
            HookEntry::Spec(spec) => spec.clone(),
        }
    }
}

/// A deferred-feature table kept only so startup and migration can report its keys.
///
/// Values are irrelevant: any key present is reported as an unsupported setting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreservedTable {
    pub keys: Vec<String>,
}

impl Serialize for PreservedTable {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.keys.len()))?;
        for key in &self.keys {
            map.serialize_entry(key, &"")?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for PreservedTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let table = toml::Table::deserialize(deserializer)?;
        Ok(Self {
            keys: table.into_iter().map(|(key, _)| key).collect(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeferredSettings {
    pub backend: String,
    pub enable_premium: bool,
    pub email: PreservedTable,
    pub totp: PreservedTable,
    pub captcha: PreservedTable,
    pub antibot: PreservedTable,
    pub geoip: PreservedTable,
}

impl Default for DatabaseSettings {
    fn default() -> Self {
        Self {
            path: "authme.db".to_owned(),
            caching: true,
        }
    }
}

impl Default for RestrictionSettings {
    fn default() -> Self {
        Self {
            allow_chat: false,
            hide_chat: false,
            allow_commands: [
                "/login",
                "/log",
                "/l",
                "/register",
                "/reg",
                "/email",
                "/captcha",
                "/2fa",
                "/totp",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
            max_reg_per_ip: 1,
            min_nickname_length: 3,
            max_nickname_length: 16,
            force_single_session: true,
            force_spawn_on_join: false,
            force_spawn_worlds: ["world", "world_nether", "world_the_end"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            save_quit_location: false,
            allow_restricted_user: false,
            allowed_restricted_users: Vec::new(),
            ban_unsafed_ip: false,
            kick_non_registered: false,
            kick_on_wrong_password: true,
            teleport_unauthed_to_spawn: false,
            allow_movement: false,
            login_timeout: 30,
            register_timeout: 30,
            allowed_nickname_characters: "[a-zA-Z0-9_]*".to_owned(),
            allowed_movement_radius: 100,
            protect_inventory_before_login: true,
            deny_tab_complete_before_login: false,
            display_other_accounts: true,
            spawn_priority: "authme,essentials,cmi,multiverse,default".to_owned(),
            max_login_per_ip: 0,
            max_join_per_ip: 0,
            no_teleport: false,
            allowed_password_characters: "[!-~]*".to_owned(),
            force_survival_mode: false,
            unrestricted_names: Vec::new(),
            unrestricted_inventories: Vec::new(),
        }
    }
}

impl Default for RegistrationSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            message_interval: 5,
            force: true,
            registration_type: RegistrationType::Password,
            second_arg: SecondArg::Confirmation,
            force_kick_after_register: false,
            force_login_after_register: false,
            use_welcome_message: true,
            broadcast_welcome_message: false,
            delay_join_message: false,
            custom_join_message: String::new(),
            remove_join_message: false,
            remove_leave_message: false,
            remove_unlogged_leave_message: false,
            apply_blind_effect: false,
            prevent_other_case: true,
            post_join_dialog: true,
            dialog_show_body: true,
            dialog_stack_buttons_vertically: false,
        }
    }
}

impl Default for LimboSettings {
    fn default() -> Self {
        Self {
            persistence: true,
            restore_allow_flight: AllowFlightRestore::Restore,
            restore_fly_speed: SpeedRestore::RestoreNoZero,
            restore_walk_speed: SpeedRestore::RestoreNoZero,
            recreate_ender_pearls: true,
        }
    }
}

impl Default for SessionSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout_minutes: 10,
        }
    }
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            password_hash: HashAlgorithm::Sha256,
            legacy_hashes: Vec::new(),
            min_password_length: 5,
            max_password_length: 30,
            unsafe_passwords: [
                "123456",
                "password",
                "qwerty",
                "12345",
                "54321",
                "123456789",
                "help",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
            pbkdf2_rounds: 10000,
            double_md5_salt_length: 8,
            bcrypt_log2_rounds: 12,
            tempban: TempbanSettings::default(),
        }
    }
}

impl Default for TempbanSettings {
    fn default() -> Self {
        Self {
            enable: false,
            max_login_tries: 10,
            tempban_length_minutes: 480,
            minutes_before_counter_reset: 480,
            custom_command: String::new(),
        }
    }
}

impl Default for MessageSettings {
    fn default() -> Self {
        Self {
            language: "en".to_owned(),
            per_player_locale: true,
        }
    }
}

impl Default for QuickCommandSettings {
    fn default() -> Self {
        Self {
            deny_before_ms: 1000,
        }
    }
}

impl Default for DeferredSettings {
    fn default() -> Self {
        Self {
            backend: "SQLITE".to_owned(),
            enable_premium: false,
            email: PreservedTable::default(),
            totp: PreservedTable::default(),
            captcha: PreservedTable::default(),
            antibot: PreservedTable::default(),
            geoip: PreservedTable::default(),
        }
    }
}

impl Settings {
    /// The embedded default `config.toml`.
    pub const DEFAULT_TOML: &'static str = include_str!("../config.toml");

    /// Parses `config.toml`. Unknown keys are ignored.
    pub fn parse_toml(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    /// Loads `config.toml` from `path`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse_toml(&text)
    }

    /// Checks the settings; returns warnings for accepted-but-ignored options.
    pub fn validate(&self) -> Result<Vec<String>, String> {
        if self.database.path.trim().is_empty() {
            return Err("database.path must not be empty".to_owned());
        }
        if !self.uses_sqlite() {
            return Err(format!(
                "deferred.backend {:?} is not supported; only SQLITE is available",
                self.deferred.backend
            ));
        }
        if self.security.min_password_length > self.security.max_password_length {
            return Err(
                "security.min_password_length is greater than security.max_password_length"
                    .to_owned(),
            );
        }
        if self.restrictions.min_nickname_length > self.restrictions.max_nickname_length {
            return Err(
                "restrictions.min_nickname_length is greater than restrictions.max_nickname_length"
                    .to_owned(),
            );
        }
        if regex::Regex::new(&self.restrictions.allowed_nickname_characters).is_err() {
            return Err("restrictions.allowed_nickname_characters is not a valid regex".to_owned());
        }
        if regex::Regex::new(&self.restrictions.allowed_password_characters).is_err() {
            return Err("restrictions.allowed_password_characters is not a valid regex".to_owned());
        }
        if self.messages.language.trim().is_empty() {
            return Err("messages.language must not be empty".to_owned());
        }
        Ok(self.feature_warnings())
    }

    /// Non-fatal warnings for accepted, ignored or unsupported settings.
    pub fn feature_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.deferred.enable_premium {
            warnings
                .push("deferred.enable_premium is not supported; premium is disabled".to_owned());
        }
        for (name, table) in [
            ("email", &self.deferred.email),
            ("totp", &self.deferred.totp),
            ("captcha", &self.deferred.captcha),
            ("antibot", &self.deferred.antibot),
            ("geoip", &self.deferred.geoip),
        ] {
            if !table.keys.is_empty() {
                warnings.push(format!(
                    "deferred.{name} settings ({}) are not supported; ignored",
                    table.keys.join(", ")
                ));
            }
        }
        if self.restrictions.hide_chat {
            warnings.push(
                "restrictions.hide_chat is not supported; chat filtering is disabled".to_owned(),
            );
        }
        if self.registration.registration_type != RegistrationType::Password {
            warnings.push(format!(
                "registration.type {:?} is not supported; registration is disabled",
                self.registration.registration_type.as_str()
            ));
        }
        if matches!(
            self.registration.second_arg,
            SecondArg::EmailOptional | SecondArg::EmailMandatory
        ) {
            warnings.push(format!(
                "registration.second_arg {:?} is not supported; treated as NONE",
                self.registration.second_arg.as_str()
            ));
        }
        if self.registration.delay_join_message && self.registration.custom_join_message.is_empty()
        {
            warnings.push("registration.delay_join_message has no custom_join_message; original join message delayed".to_owned());
        }
        if !self.security.password_hash.is_supported() {
            warnings.push(format!(
                "security.password_hash {:?} is not supported; password login and registration are disabled",
                self.security.password_hash.as_str()
            ));
        }
        for algo in &self.security.legacy_hashes {
            if !algo.is_supported() {
                warnings.push(format!(
                    "security.legacy_hashes {} is not supported; skipped",
                    algo.as_str()
                ));
            }
        }
        if self.security.pbkdf2_rounds == 0 {
            warnings.push("security.pbkdf2_rounds is 0; using 1".to_owned());
        }
        if self.security.bcrypt_log2_rounds < 4 || self.security.bcrypt_log2_rounds > 31 {
            warnings.push("security.bcrypt_log2_rounds must be 4..=31; clamped".to_owned());
        }
        warnings
    }

    /// Whether the configured backend is the supported SQLite backend.
    pub fn uses_sqlite(&self) -> bool {
        self.deferred.backend.eq_ignore_ascii_case("SQLITE")
    }

    /// Case-insensitive membership test for `restrictions.unrestricted_names`.
    pub fn is_unrestricted_name(&self, name: &str) -> bool {
        self.restrictions
            .unrestricted_names
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(name))
    }

    /// Case-insensitive membership test for `restrictions.unrestricted_inventories`.
    pub fn is_unrestricted_inventory(&self, title: &str) -> bool {
        self.restrictions
            .unrestricted_inventories
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(title))
    }

    /// Serializes the settings as `config.toml` text.
    pub fn to_toml_string(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| e.to_string())
    }

    /// Whether registration and password login may create or verify hashes.
    pub fn password_hashing_enabled(&self) -> bool {
        self.security.password_hash.is_supported()
    }

    /// Whether `/register` is open.
    pub fn registration_enabled(&self) -> bool {
        self.registration.enabled
            && self.registration.registration_type == RegistrationType::Password
            && self.password_hashing_enabled()
    }

    /// Effective second-argument rule: unsupported email forms behave as `NONE`.
    pub fn second_arg_behavior(&self) -> SecondArg {
        match self.registration.second_arg {
            SecondArg::Confirmation => SecondArg::Confirmation,
            SecondArg::None | SecondArg::EmailOptional | SecondArg::EmailMandatory => {
                SecondArg::None
            }
        }
    }

    pub fn hash_config(&self) -> HashConfig {
        HashConfig {
            pbkdf2_rounds: self.security.pbkdf2_rounds.max(1),
            double_md5_salt_length: self.security.double_md5_salt_length,
            bcrypt_log2_rounds: self.security.bcrypt_log2_rounds.clamp(4, 31),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_toml_matches_defaults() {
        let parsed = Settings::parse_toml(Settings::DEFAULT_TOML).expect("default config parses");
        assert_eq!(parsed, Settings::default());
        assert_eq!(parsed.validate().expect("default config valid").len(), 0);
    }

    #[test]
    fn rejects_non_sqlite_backend() {
        let mut config = Settings::default();
        config.deferred.backend = "MYSQL".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn warns_on_deferred_features() {
        let mut config = Settings::default();
        config.deferred.enable_premium = true;
        config.restrictions.hide_chat = true;
        config.security.legacy_hashes = vec![HashAlgorithm::Custom, HashAlgorithm::Md5];
        let warnings = config.validate().expect("valid");
        assert_eq!(warnings.len(), 3);
    }

    #[test]
    fn unsupported_hashes_disable_hashing() {
        let mut config = Settings::default();
        config.security.password_hash = HashAlgorithm::Custom;
        assert!(!config.password_hashing_enabled());
        assert!(!config.registration_enabled());
        assert_eq!(config.validate().expect("valid").len(), 1);
    }

    #[test]
    fn hook_entries_parse_bare_string_and_table() {
        let text = r#"
[hooks]
on_login = [
  "say hi",
  { command = "give %p diamond 1", executor = "CONSOLE", delay = 20, if_accounts_at_least = 2 },
]
"#;
        let config = Settings::parse_toml(text).expect("parses");
        assert_eq!(config.hooks.on_login.len(), 2);
        assert_eq!(config.hooks.on_login[0].spec().command, "say hi");
        let spec = config.hooks.on_login[1].spec();
        assert_eq!(spec.command, "give %p diamond 1");
        assert_eq!(spec.executor, "CONSOLE");
        assert_eq!(spec.delay, 20);
        assert_eq!(spec.if_accounts_at_least, Some(2));
        assert_eq!(spec.if_accounts_less_than, None);
    }

    #[test]
    fn enum_names_are_case_insensitive() {
        assert_eq!(
            RegistrationType::parse("password"),
            Some(RegistrationType::Password)
        );
        assert_eq!(SecondArg::parse("none"), Some(SecondArg::None));
        assert_eq!(
            AllowFlightRestore::parse("restore"),
            Some(AllowFlightRestore::Restore)
        );
        assert_eq!(
            SpeedRestore::parse("restore_no_zero"),
            Some(SpeedRestore::RestoreNoZero)
        );
    }
}
