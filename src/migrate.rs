//! Legacy `plugins/AuthMe/` migration into the native `plugins/authme/` layout (slice 1B).

use std::fs;
use std::path::Path;

use yaml_rust2::{Yaml, YamlLoader};

use crate::settings::{
    AllowFlightRestore, HookEntry, HookSpec, HooksSettings, RegistrationType, SecondArg, Settings,
    SpeedRestore,
};

macro_rules! mapped {
    ($reader:expr, $path:literal => $target:expr) => {
        if let Some(value) = $reader.get($path)? {
            $target = value;
        }
    };
}

/// Result of [`prepare`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationOutcome {
    /// `config.toml` already existed; the legacy folder was ignored.
    pub already_initialized: bool,
    /// `config.toml` was generated from the legacy `config.yml`.
    pub migrated_from_legacy: bool,
    /// Embedded default `config.toml` was written because no legacy config existed.
    pub wrote_default_config: bool,
    /// Relative paths copied from the legacy folder into the data folder.
    pub copied_files: Vec<String>,
    /// Non-fatal warnings produced while validating migrated settings.
    pub warnings: Vec<String>,
}

/// Parsed legacy `config.yml` together with migration bookkeeping.
#[derive(Clone, Debug)]
pub struct LegacyConfig {
    pub settings: Settings,
    /// SQLite file name (`DataSource.mySQLDatabase` + `.db`), e.g. `authme.db`.
    pub database_file: String,
    /// Legacy leaf keys with no native representation, sorted.
    pub unmapped_keys: Vec<String>,
    /// Deferred features enabled in the legacy config.
    pub deferred_features: Vec<String>,
}

/// Initializes `data_dir` on first start, migrating `legacy_dir` when present.
///
/// When `data_dir/config.toml` exists nothing is read or written. Otherwise a legacy
/// `config.yml` is mapped to `config.toml` (or the embedded default is written when
/// absent), then legacy database, `spawn.yml`, `welcome.txt` and `messages/*.yml` files
/// are copied when their destination does not exist. Legacy files are never modified.
pub fn prepare(data_dir: &Path, legacy_dir: &Path) -> Result<MigrationOutcome, String> {
    let config_path = data_dir.join("config.toml");
    if config_path.exists() {
        return Ok(MigrationOutcome {
            already_initialized: true,
            ..MigrationOutcome::default()
        });
    }
    fs::create_dir_all(data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))?;

    let legacy_config_path = legacy_dir.join("config.yml");
    let mut outcome = MigrationOutcome::default();
    let mut legacy_report: Option<(LegacyConfig, String)> = None;

    if legacy_config_path.is_file() {
        let text = fs::read_to_string(&legacy_config_path)
            .map_err(|e| format!("{}: {e}", legacy_config_path.display()))?;
        let mut legacy = parse_legacy_config(&text)?;
        let commands_path = legacy_dir.join("commands.yml");
        if commands_path.is_file() {
            let commands = fs::read_to_string(&commands_path)
                .map_err(|e| format!("{}: {e}", commands_path.display()))?;
            let hooks = parse_commands_yml(&commands)?;
            legacy.settings.hooks.on_join = hooks.on_join;
            legacy.settings.hooks.on_login = hooks.on_login;
            legacy.settings.hooks.on_session_login = hooks.on_session_login;
            legacy.settings.hooks.on_first_login = hooks.on_first_login;
            legacy.settings.hooks.on_register = hooks.on_register;
            legacy.settings.hooks.on_unregister = hooks.on_unregister;
            legacy.settings.hooks.on_logout = hooks.on_logout;
        }
        let toml = legacy.settings.to_toml_string()?;
        outcome.migrated_from_legacy = true;
        outcome.warnings = legacy.settings.feature_warnings();
        legacy_report = Some((legacy, toml));
    }

    let database_file = legacy_report.as_ref().map_or_else(
        || "authme.db".to_owned(),
        |(legacy, _)| legacy.database_file.clone(),
    );
    copy_legacy_files(
        data_dir,
        legacy_dir,
        &database_file,
        &mut outcome.copied_files,
    )?;

    if let Some((legacy, toml)) = &legacy_report {
        let report = render_report(legacy_dir, legacy, &outcome.copied_files);
        let report_path = data_dir.join("MIGRATION-REPORT.txt");
        fs::write(&report_path, report).map_err(|e| format!("{}: {e}", report_path.display()))?;
        // Write config.toml last so a failed copy is retried on the next start.
        fs::write(&config_path, toml).map_err(|e| format!("{}: {e}", config_path.display()))?;
    } else {
        fs::write(&config_path, Settings::DEFAULT_TOML)
            .map_err(|e| format!("{}: {e}", config_path.display()))?;
        outcome.wrote_default_config = true;
    }
    Ok(outcome)
}

fn copy_legacy_files(
    data_dir: &Path,
    legacy_dir: &Path,
    database_file: &str,
    copied: &mut Vec<String>,
) -> Result<(), String> {
    copy_one(legacy_dir, data_dir, database_file, copied)?;
    copy_one(legacy_dir, data_dir, "spawn.yml", copied)?;
    copy_one(legacy_dir, data_dir, "welcome.txt", copied)?;

    let messages_dir = legacy_dir.join("messages");
    if messages_dir.is_dir() {
        let entries =
            fs::read_dir(&messages_dir).map_err(|e| format!("{}: {e}", messages_dir.display()))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", messages_dir.display()))?;
            if !entry.file_type().map_err(|e| e.to_string())?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.ends_with(".yml") {
                names.push(name.to_owned());
            }
        }
        names.sort();
        for name in names {
            copy_one(legacy_dir, data_dir, &format!("messages/{name}"), copied)?;
        }
    }
    Ok(())
}

fn copy_one(
    legacy_dir: &Path,
    data_dir: &Path,
    relative: &str,
    copied: &mut Vec<String>,
) -> Result<(), String> {
    let source = legacy_dir.join(relative);
    if !source.is_file() {
        return Ok(());
    }
    let destination = data_dir.join(relative);
    if destination.exists() {
        return Ok(());
    }
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    fs::copy(&source, &destination).map_err(|e| {
        format!(
            "copy {} -> {}: {e}",
            source.display(),
            destination.display()
        )
    })?;
    copied.push(relative.to_owned());
    Ok(())
}

/// Renders the `MIGRATION-REPORT.txt` contents.
pub fn render_report(legacy_dir: &Path, legacy: &LegacyConfig, copied: &[String]) -> String {
    let mut out = String::new();
    out.push_str("AuthMeReloaded migration report\n");
    out.push_str("===============================\n");
    push_field(
        &mut out,
        "Legacy folder: ",
        &legacy_dir.display().to_string(),
    );
    out.push_str("Native config: config.toml\n\n");

    push_list(
        &mut out,
        "Unmapped keys (not represented in config.toml):",
        &legacy.unmapped_keys,
    );
    let mut features = legacy.deferred_features.clone();
    features.sort();
    push_list(
        &mut out,
        "\nEnabled deferred features (not available in this plugin):",
        &features,
    );
    push_list(&mut out, "\nCopied files:", copied);
    out
}

fn push_field(out: &mut String, label: &str, value: &str) {
    out.push_str(label);
    out.push_str(value);
    out.push('\n');
}

fn push_list(out: &mut String, title: &str, items: &[String]) {
    out.push_str(title);
    out.push('\n');
    if items.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    for item in items {
        out.push_str("  - ");
        out.push_str(item);
        out.push('\n');
    }
}

fn map_restrictions(r: &mut LegacyReader<'_>, settings: &mut Settings) -> Result<(), String> {
    // restrictions
    mapped!(r, "settings.restrictions.allowChat" => settings.restrictions.allow_chat);
    mapped!(r, "settings.restrictions.hideChat" => settings.restrictions.hide_chat);
    mapped!(r, "settings.restrictions.allowCommands" => settings.restrictions.allow_commands);
    mapped!(r, "settings.restrictions.maxRegPerIp" => settings.restrictions.max_reg_per_ip);
    mapped!(r, "settings.restrictions.minNicknameLength" => settings.restrictions.min_nickname_length);
    mapped!(r, "settings.restrictions.maxNicknameLength" => settings.restrictions.max_nickname_length);
    mapped!(r, "settings.restrictions.ForceSingleSession" => settings.restrictions.force_single_session);
    mapped!(r, "settings.restrictions.ForceSpawnLocOnJoin.enabled" => settings.restrictions.force_spawn_on_join);
    mapped!(r, "settings.restrictions.ForceSpawnLocOnJoin.worlds" => settings.restrictions.force_spawn_worlds);
    mapped!(r, "settings.restrictions.SaveQuitLocation" => settings.restrictions.save_quit_location);
    mapped!(r, "settings.restrictions.AllowRestrictedUser" => settings.restrictions.allow_restricted_user);
    mapped!(r, "settings.restrictions.AllowedRestrictedUser" => settings.restrictions.allowed_restricted_users);
    mapped!(r, "settings.restrictions.banUnsafedIP" => settings.restrictions.ban_unsafed_ip);
    mapped!(r, "settings.restrictions.kickNonRegistered" => settings.restrictions.kick_non_registered);
    mapped!(r, "settings.restrictions.kickOnWrongPassword" => settings.restrictions.kick_on_wrong_password);
    mapped!(r, "settings.restrictions.teleportUnAuthedToSpawn" => settings.restrictions.teleport_unauthed_to_spawn);
    mapped!(r, "settings.restrictions.allowMovement" => settings.restrictions.allow_movement);
    mapped!(r, "settings.restrictions.loginTimeout" => settings.restrictions.login_timeout);
    mapped!(r, "settings.restrictions.registerTimeout" => settings.restrictions.register_timeout);
    mapped!(r, "settings.restrictions.allowedNicknameCharacters" => settings.restrictions.allowed_nickname_characters);
    mapped!(r, "settings.restrictions.allowedMovementRadius" => settings.restrictions.allowed_movement_radius);
    mapped!(r, "settings.restrictions.ProtectInventoryBeforeLogIn" => settings.restrictions.protect_inventory_before_login);
    mapped!(r, "settings.restrictions.DenyTabCompleteBeforeLogin" => settings.restrictions.deny_tab_complete_before_login);
    mapped!(r, "settings.restrictions.displayOtherAccounts" => settings.restrictions.display_other_accounts);
    mapped!(r, "settings.restrictions.spawnPriority" => settings.restrictions.spawn_priority);
    mapped!(r, "settings.restrictions.maxLoginPerIp" => settings.restrictions.max_login_per_ip);
    mapped!(r, "settings.restrictions.maxJoinPerIp" => settings.restrictions.max_join_per_ip);
    mapped!(r, "settings.restrictions.noTeleport" => settings.restrictions.no_teleport);
    mapped!(r, "settings.restrictions.allowedPasswordCharacters" => settings.restrictions.allowed_password_characters);
    mapped!(r, "settings.unrestrictions.UnrestrictedName" => settings.restrictions.unrestricted_names);
    mapped!(r, "settings.unrestrictions.UnrestrictedInventories" => settings.restrictions.unrestricted_inventories);

    Ok(())
}

fn map_registration(r: &mut LegacyReader<'_>, settings: &mut Settings) -> Result<(), String> {
    // registration
    mapped!(r, "settings.registration.enabled" => settings.registration.enabled);
    mapped!(r, "settings.registration.messageInterval" => settings.registration.message_interval);
    mapped!(r, "settings.registration.force" => settings.registration.force);
    if let Some(value) = r.get::<String>("settings.registration.type")? {
        settings.registration.registration_type = RegistrationType::parse(&value)
            .ok_or_else(|| format!("settings.registration.type: unknown value {value:?}"))?;
    }
    if let Some(value) = r.get::<String>("settings.registration.secondArg")? {
        settings.registration.second_arg = SecondArg::parse(&value)
            .ok_or_else(|| format!("settings.registration.secondArg: unknown value {value:?}"))?;
    }
    mapped!(r, "settings.registration.forceKickAfterRegister" => settings.registration.force_kick_after_register);
    mapped!(r, "settings.registration.forceLoginAfterRegister" => settings.registration.force_login_after_register);
    mapped!(r, "settings.registration.dialog.showBody" => settings.registration.dialog_show_body);
    mapped!(r, "settings.registration.dialog.stackButtonsVertically" => settings.registration.dialog_stack_buttons_vertically);
    mapped!(r, "settings.registration.dialog.postJoin.enable" => settings.registration.post_join_dialog);

    Ok(())
}

fn map_security(r: &mut LegacyReader<'_>, settings: &mut Settings) -> Result<(), String> {
    // security
    if let Some(value) = r.get::<String>("settings.security.passwordHash")? {
        settings.security.password_hash = parse_hash(&value, "settings.security.passwordHash")?;
    }
    if let Some(values) = r.get::<Vec<String>>("settings.security.legacyHashes")? {
        let mut hashes = Vec::with_capacity(values.len());
        for value in values {
            hashes.push(parse_hash(&value, "settings.security.legacyHashes")?);
        }
        settings.security.legacy_hashes = hashes;
    }
    mapped!(r, "settings.security.minPasswordLength" => settings.security.min_password_length);
    mapped!(r, "settings.security.passwordMaxLength" => settings.security.max_password_length);
    mapped!(r, "settings.security.unsafePasswords" => settings.security.unsafe_passwords);
    mapped!(r, "settings.security.pbkdf2Rounds" => settings.security.pbkdf2_rounds);
    mapped!(r, "settings.security.doubleMD5SaltLength" => settings.security.double_md5_salt_length);
    mapped!(r, "ExternalBoardOptions.bCryptLog2Round" => settings.security.bcrypt_log2_rounds);

    mapped!(r, "Security.tempban.enableTempban" => settings.security.tempban.enable);
    mapped!(r, "Security.tempban.maxLoginTries" => settings.security.tempban.max_login_tries);
    mapped!(r, "Security.tempban.tempbanLength" => settings.security.tempban.tempban_length_minutes);
    mapped!(r, "Security.tempban.minutesBeforeCounterReset" => settings.security.tempban.minutes_before_counter_reset);
    mapped!(r, "Security.tempban.customCommand" => settings.security.tempban.custom_command);

    Ok(())
}

fn map_limbo(r: &mut LegacyReader<'_>, settings: &mut Settings) -> Result<(), String> {
    // limbo
    if let Some(value) = r.node("limbo.persistence") {
        match value {
            Yaml::Boolean(enabled) => settings.limbo.persistence = *enabled,
            Yaml::Hash(_) => {
                if let Some(kind) = r.get::<String>("limbo.persistence.type")? {
                    settings.limbo.persistence = !kind.eq_ignore_ascii_case("DISABLED");
                }
            }
            Yaml::Null => {}
            _ => return Err("limbo.persistence: expected a boolean or mapping".to_owned()),
        }
    }
    if let Some(value) = r.get::<String>("limbo.restoreAllowFlight")? {
        settings.limbo.restore_allow_flight = AllowFlightRestore::parse(&value)
            .ok_or_else(|| format!("limbo.restoreAllowFlight: unknown value {value:?}"))?;
    }
    if let Some(value) = r.get::<String>("limbo.restoreFlySpeed")? {
        settings.limbo.restore_fly_speed = SpeedRestore::parse(&value)
            .ok_or_else(|| format!("limbo.restoreFlySpeed: unknown value {value:?}"))?;
    }
    if let Some(value) = r.get::<String>("limbo.restoreWalkSpeed")? {
        settings.limbo.restore_walk_speed = SpeedRestore::parse(&value)
            .ok_or_else(|| format!("limbo.restoreWalkSpeed: unknown value {value:?}"))?;
    }
    mapped!(r, "limbo.recreateEnderPearls" => settings.limbo.recreate_ender_pearls);

    Ok(())
}

/// Parses a legacy `AuthMe` `config.yml` into native settings and migration metadata.
pub fn parse_legacy_config(text: &str) -> Result<LegacyConfig, String> {
    let docs =
        YamlLoader::load_from_str(text).map_err(|e| format!("config.yml: invalid YAML: {e}"))?;
    let Some(root) = docs.first() else {
        return Ok(LegacyConfig {
            settings: Settings::default(),
            database_file: "authme.db".to_owned(),
            unmapped_keys: Vec::new(),
            deferred_features: Vec::new(),
        });
    };
    if root.as_hash().is_none() {
        return Err("config.yml: root must be a mapping".to_owned());
    }

    let mut r = LegacyReader {
        root,
        consumed: Vec::new(),
    };
    let mut settings = Settings::default();
    let mut database_file = "authme.db".to_owned();

    // DataSource
    if let Some(backend) = r.get::<String>("DataSource.backend")? {
        settings.deferred.backend = backend.to_ascii_uppercase();
    }
    mapped!(&mut r, "DataSource.caching" => settings.database.caching);
    if let Some(name) = r.get::<String>("DataSource.mySQLDatabase")? {
        let name = name.trim();
        if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
            return Err(format!(
                "DataSource.mySQLDatabase: invalid database name {name:?}"
            ));
        }
        database_file = format!("{name}.db");
        settings.database.path.clone_from(&database_file);
    }

    // sessions, messages
    mapped!(&mut r, "settings.sessions.enabled" => settings.sessions.enabled);
    mapped!(&mut r, "settings.sessions.timeout" => settings.sessions.timeout_minutes);
    mapped!(&mut r, "settings.messagesLanguage" => settings.messages.language);
    mapped!(&mut r, "settings.perPlayerLocale" => settings.messages.per_player_locale);

    // join/welcome behavior
    mapped!(&mut r, "settings.useWelcomeMessage" => settings.registration.use_welcome_message);
    mapped!(&mut r, "settings.broadcastWelcomeMessage" => settings.registration.broadcast_welcome_message);
    mapped!(&mut r, "settings.delayJoinMessage" => settings.registration.delay_join_message);
    mapped!(&mut r, "settings.customJoinMessage" => settings.registration.custom_join_message);
    mapped!(&mut r, "settings.removeJoinMessage" => settings.registration.remove_join_message);
    mapped!(&mut r, "settings.removeLeaveMessage" => settings.registration.remove_leave_message);
    mapped!(&mut r, "settings.removeUnloggedLeaveMessage" => settings.registration.remove_unlogged_leave_message);
    mapped!(&mut r, "settings.applyBlindEffect" => settings.registration.apply_blind_effect);
    mapped!(&mut r, "settings.preventOtherCase" => settings.registration.prevent_other_case);
    mapped!(&mut r, "settings.GameMode.ForceSurvivalMode" => settings.restrictions.force_survival_mode);
    mapped!(&mut r, "settings.enablePremium" => settings.deferred.enable_premium);

    map_restrictions(&mut r, &mut settings)?;

    map_registration(&mut r, &mut settings)?;

    map_security(&mut r, &mut settings)?;

    map_limbo(&mut r, &mut settings)?;

    mapped!(&mut r, "Protection.quickCommands.denyCommandsBeforeMilliseconds" => settings.protection.quick_commands.deny_before_ms);
    mapped!(&mut r, "Hooks.useEssentialsMotd" => settings.hooks.use_essentials_motd);

    let (deferred_features, consumed_deferred) = detect_deferred(&settings, root);
    r.consumed.extend(consumed_deferred);

    let unmapped_keys = collect_unmapped(root, &r.consumed);
    Ok(LegacyConfig {
        settings,
        database_file,
        unmapped_keys,
        deferred_features,
    })
}

fn parse_hash(value: &str, path: &str) -> Result<crate::hash::HashAlgorithm, String> {
    crate::hash::HashAlgorithm::parse(value)
        .ok_or_else(|| format!("{path}: unknown hash algorithm {value:?}"))
}

fn detect_deferred(settings: &Settings, root: &Yaml) -> (Vec<String>, Vec<String>) {
    let mut features = Vec::new();
    let mut consumed = Vec::new();

    if settings.deferred.enable_premium {
        features.push("premium (settings.enablePremium = true)".to_owned());
    }
    if !settings.uses_sqlite() {
        features.push(format!(
            "mysql/mariadb/postgresql (DataSource.backend = {})",
            settings.deferred.backend
        ));
    }
    if find(root, "MySQL").is_some() {
        consumed.push("MySQL".to_owned());
        if bool_at(root, "MySQL.use") == Some(true) {
            features.push("mysql (MySQL.use = true)".to_owned());
        }
    }

    if let Some(value) = find(root, "Email") {
        consumed.push("Email".to_owned());
        if has_nonempty(value) {
            features.push("email (Email.* settings)".to_owned());
        }
    }
    if settings.registration.registration_type == RegistrationType::Email {
        features.push("email (settings.registration.type = EMAIL)".to_owned());
    }
    if settings.registration.registration_type == RegistrationType::TwoFactor {
        features.push("totp (settings.registration.type = TWO_FACTOR)".to_owned());
    }
    if matches!(
        settings.registration.second_arg,
        SecondArg::EmailOptional | SecondArg::EmailMandatory
    ) {
        features.push(format!(
            "email (settings.registration.secondArg = {})",
            settings.registration.second_arg.as_str()
        ));
    }

    let mut captcha = false;
    for prefix in ["Security.captcha", "settings.security.captcha"] {
        if let Some(value) = find(root, prefix) {
            consumed.push(prefix.to_owned());
            if bool_at(value, "useCaptcha") == Some(true) {
                captcha = true;
            }
        }
    }
    if captcha {
        features.push("captcha (useCaptcha = true)".to_owned());
    }

    let deferred_blocks: [(&str, &[&str]); 4] = [
        ("totp", &["Totp", "TOTP"]),
        ("antibot", &["AntiBot", "settings.security.antibot"]),
        (
            "geoip",
            &["GeoIP", "settings.geoip", "settings.security.geoip"],
        ),
        ("backups", &["Backup"]),
    ];
    for (name, paths) in deferred_blocks {
        for path in paths {
            if let Some(value) = find(root, path) {
                consumed.push((*path).to_owned());
                if has_nonempty(value) {
                    features.push(format!("{name} ({path}.* settings)"));
                }
            }
        }
    }

    if let Some(value) = find(root, "settings.registration.dialog.preJoin") {
        consumed.push("settings.registration.dialog.preJoin".to_owned());
        if bool_at(value, "enable") == Some(true) {
            features.push(
                "pre-join dialog (settings.registration.dialog.preJoin.enable = true)".to_owned(),
            );
        }
    }
    (features, consumed)
}

fn find<'a>(root: &'a Yaml, path: &str) -> Option<&'a Yaml> {
    let mut node = root;
    for part in path.split('.') {
        let hash = node.as_hash()?;
        node = hash.get(&Yaml::String(part.to_owned()))?;
    }
    Some(node)
}

fn has_nonempty(value: &Yaml) -> bool {
    match value {
        Yaml::String(s) => !s.trim().is_empty(),
        Yaml::Integer(_) | Yaml::Real(_) => true,
        Yaml::Boolean(b) => *b,
        Yaml::Array(items) => items.iter().any(has_nonempty),
        Yaml::Hash(hash) => hash.values().any(has_nonempty),
        _ => false,
    }
}

fn bool_at(root: &Yaml, path: &str) -> Option<bool> {
    find(root, path).and_then(|value| match value {
        Yaml::Boolean(b) => Some(*b),
        Yaml::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Yaml::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    })
}

fn collect_leaf_paths(value: &Yaml, prefix: &str, out: &mut Vec<String>) {
    match value {
        Yaml::Hash(hash) if !hash.is_empty() => {
            for (key, child) in hash {
                let Some(name) = key.as_str() else {
                    continue;
                };
                let path = if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}.{name}")
                };
                collect_leaf_paths(child, &path, out);
            }
        }
        _ => {
            if !prefix.is_empty() {
                out.push(prefix.to_owned());
            }
        }
    }
}

fn collect_unmapped(root: &Yaml, consumed: &[String]) -> Vec<String> {
    let mut paths = Vec::new();
    collect_leaf_paths(root, "", &mut paths);
    let covered = |path: &str| {
        consumed.iter().any(|prefix| {
            path == prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    };
    paths.retain(|path| !covered(path));
    paths.sort();
    paths.dedup();
    paths
}

struct LegacyReader<'a> {
    root: &'a Yaml,
    consumed: Vec<String>,
}

trait LegacyValue: Sized {
    fn from_yaml(value: &Yaml) -> Option<Self>;
}

impl LegacyValue for bool {
    fn from_yaml(value: &Yaml) -> Option<Self> {
        match value {
            Yaml::Boolean(b) => Some(*b),
            Yaml::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
            Yaml::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }
}

fn scalar_string(value: &Yaml) -> Option<String> {
    match value {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Boolean(b) => Some(b.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        _ => None,
    }
}

impl LegacyValue for String {
    fn from_yaml(value: &Yaml) -> Option<Self> {
        scalar_string(value)
    }
}

fn yaml_i64(value: &Yaml) -> Option<i64> {
    match value {
        Yaml::Integer(i) => Some(*i),
        Yaml::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

impl LegacyValue for i64 {
    fn from_yaml(value: &Yaml) -> Option<Self> {
        yaml_i64(value)
    }
}

macro_rules! unsigned_value {
    ($($type:ty),+) => {$(
        impl LegacyValue for $type {
            fn from_yaml(value: &Yaml) -> Option<Self> {
                let number = yaml_i64(value)?;
                <$type>::try_from(number).ok()
            }
        }
    )+};
}

unsigned_value!(u32, u64, usize);

impl LegacyValue for Vec<String> {
    fn from_yaml(value: &Yaml) -> Option<Self> {
        match value {
            Yaml::Null => Some(Vec::new()),
            Yaml::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(scalar_string(item)?);
                }
                Some(out)
            }
            other => scalar_string(other).map(|s| vec![s]),
        }
    }
}

impl LegacyReader<'_> {
    fn node(&mut self, path: &str) -> Option<&Yaml> {
        self.consumed.push((*path).to_owned());
        find(self.root, path)
    }

    fn get<T: LegacyValue>(&mut self, path: &str) -> Result<Option<T>, String> {
        let Some(value) = self.node(path) else {
            return Ok(None);
        };
        if value.is_null() {
            return Ok(None);
        }
        T::from_yaml(value)
            .map(Some)
            .ok_or_else(|| format!("{path}: unexpected value {value:?}"))
    }
}

/// Parses a legacy `commands.yml` into hook entries.
///
/// `use_essentials_motd` stays at its default; [`prepare`] copies only the hook lists
/// onto the migrated settings.
pub fn parse_commands_yml(text: &str) -> Result<HooksSettings, String> {
    let docs =
        YamlLoader::load_from_str(text).map_err(|e| format!("commands.yml: invalid YAML: {e}"))?;
    let Some(root) = docs.first() else {
        return Ok(HooksSettings::default());
    };
    if root.is_null() {
        return Ok(HooksSettings::default());
    }
    let hash = root
        .as_hash()
        .ok_or_else(|| "commands.yml: root must be a mapping".to_owned())?;
    let mut hooks = HooksSettings::default();
    for (key, value) in hash {
        let Some(event) = key.as_str() else {
            continue;
        };
        let entries = match event {
            "onJoin" => &mut hooks.on_join,
            "onLogin" => &mut hooks.on_login,
            "onSessionLogin" => &mut hooks.on_session_login,
            "onFirstLogin" => &mut hooks.on_first_login,
            "onRegister" => &mut hooks.on_register,
            "onUnregister" => &mut hooks.on_unregister,
            "onLogout" => &mut hooks.on_logout,
            _ => continue,
        };
        if value.is_null() {
            continue;
        }
        let entries_hash = value
            .as_hash()
            .ok_or_else(|| format!("commands.yml: {event} must be a mapping"))?;
        for (name, spec) in entries_hash {
            let name = name.as_str().unwrap_or("?");
            let spec_hash = spec
                .as_hash()
                .ok_or_else(|| format!("commands.yml: {event}.{name} must be a mapping"))?;
            let command = spec_hash
                .get(&Yaml::String("command".to_owned()))
                .and_then(Yaml::as_str)
                .ok_or_else(|| format!("commands.yml: {event}.{name}.command is required"))?;
            let executor = match spec_hash
                .get(&Yaml::String("executor".to_owned()))
                .and_then(Yaml::as_str)
            {
                Some(value) if value.eq_ignore_ascii_case("CONSOLE") => "CONSOLE".to_owned(),
                Some(value) if value.eq_ignore_ascii_case("PLAYER") => "PLAYER".to_owned(),
                Some(value) => {
                    return Err(format!(
                        "commands.yml: {event}.{name}.executor has unknown value {value:?}"
                    ));
                }
                None => "PLAYER".to_owned(),
            };
            let delay = match spec_hash.get(&Yaml::String("delay".to_owned())) {
                Some(value) if !value.is_null() => {
                    LegacyValue::from_yaml(value).ok_or_else(|| {
                        format!("commands.yml: {event}.{name}.delay must be a non-negative number")
                    })?
                }
                _ => 0,
            };
            let if_accounts_at_least = optional_u32(
                spec_hash.get(&Yaml::String("ifNumberOfAccountsAtLeast".to_owned())),
                &format!("commands.yml: {event}.{name}.ifNumberOfAccountsAtLeast"),
            )?;
            let if_accounts_less_than = optional_u32(
                spec_hash.get(&Yaml::String("ifNumberOfAccountsLessThan".to_owned())),
                &format!("commands.yml: {event}.{name}.ifNumberOfAccountsLessThan"),
            )?;
            entries.push(HookEntry::Spec(HookSpec {
                command: command.to_owned(),
                executor,
                delay,
                if_accounts_at_least,
                if_accounts_less_than,
            }));
        }
    }
    Ok(hooks)
}

fn optional_u32(value: Option<&Yaml>, path: &str) -> Result<Option<u32>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    u32::from_yaml(value)
        .map(Some)
        .ok_or_else(|| format!("{path}: expected a non-negative integer"))
}
