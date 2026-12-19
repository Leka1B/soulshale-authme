#![allow(
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::bool_comparison,
    clippy::assert_is_empty,
    clippy::manual_assert_eq,
    reason = "integration tests assert on fixture data"
)]

//! Tests for config migration and the message catalog (slice 1B).

use std::fs;
use std::path::{Path, PathBuf};

use soulshale_authmereloaded::hash::HashAlgorithm;
use soulshale_authmereloaded::messages::{
    Catalog, legacy_colors_to_markup, locale_code, render_lines, render_plain, render_welcome,
    strip_legacy_colors, text_plain,
};
use soulshale_authmereloaded::migrate::{parse_commands_yml, parse_legacy_config, prepare};
use soulshale_authmereloaded::settings::{
    AllowFlightRestore, HooksSettings, RegistrationType, SecondArg, Settings, SpeedRestore,
};
use soulshale_plugin::Text;
use tempfile::TempDir;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("legacy")
        .join("AuthMe")
}

fn copy_dir(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create destination");
    for entry in fs::read_dir(source).expect("read source dir") {
        let entry = entry.expect("entry");
        let target = destination.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy file");
        }
    }
}

fn snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| entry.expect("entry"))
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            if entry.file_type().expect("kind").is_dir() {
                walk(root, &path, out);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .expect("relative")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((relative, fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

fn plain(text: &Text) -> String {
    let value: serde_json::Value = serde_json::from_str(text.as_str()).expect("Text::mini JSON");
    let mut out = String::new();
    if let Some(parts) = value.as_array() {
        for part in parts {
            if let Some(fragment) = part.get("text").and_then(serde_json::Value::as_str) {
                out.push_str(fragment);
            }
        }
    }
    out
}

fn lines_plain(lines: &[Text]) -> Vec<String> {
    lines.iter().map(plain).collect()
}

fn component_with_text(text: &Text, needle: &str) -> serde_json::Value {
    let value: serde_json::Value = serde_json::from_str(text.as_str()).expect("Text::mini JSON");
    value
        .as_array()
        .expect("array component")
        .iter()
        .find(|part| {
            part.get("text")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|fragment| fragment.contains(needle))
        })
        .expect("component containing text")
        .clone()
}

#[test]
fn migration_maps_fixture_copies_files_and_reports() {
    let tmp = TempDir::new().expect("tempdir");
    let legacy = tmp.path().join("legacy").join("AuthMe");
    let data = tmp.path().join("plugins").join("authme");
    copy_dir(&fixture_dir(), &legacy);
    let before = snapshot(&legacy);

    let outcome = prepare(&data, &legacy).expect("prepare");
    assert!(outcome.migrated_from_legacy);
    assert!(!outcome.already_initialized);
    assert!(!outcome.wrote_default_config);
    assert_eq!(
        outcome.copied_files,
        vec![
            "authme.db",
            "spawn.yml",
            "welcome.txt",
            "messages/messages_en.yml"
        ]
    );
    assert_eq!(outcome.warnings.len(), 1);
    assert!(outcome.warnings[0].contains("premium"));

    let settings = Settings::load(&data.join("config.toml")).expect("load migrated config");
    assert_eq!(settings.messages.language, "de");
    assert!(!settings.messages.per_player_locale);
    assert!(settings.sessions.enabled);
    assert_eq!(settings.sessions.timeout_minutes, 15);
    assert_eq!(settings.deferred.backend, "SQLITE");
    assert!(settings.deferred.enable_premium);
    assert_eq!(settings.database.path, "authme.db");
    assert!(settings.database.caching);

    assert!(settings.restrictions.allow_chat);
    assert!(!settings.restrictions.hide_chat);
    assert_eq!(
        settings.restrictions.allow_commands,
        vec![
            "/login",
            "/register",
            "/l",
            "/reg",
            "/email",
            "/captcha",
            "/2fa"
        ]
    );
    assert_eq!(settings.restrictions.max_reg_per_ip, 2);
    assert_eq!(settings.restrictions.min_nickname_length, 3);
    assert_eq!(settings.restrictions.max_nickname_length, 16);
    assert!(!settings.restrictions.force_single_session);
    assert!(settings.restrictions.force_spawn_on_join);
    assert_eq!(
        settings.restrictions.force_spawn_worlds,
        vec!["world", "world_nether"]
    );
    assert!(settings.restrictions.save_quit_location);
    assert!(settings.restrictions.allow_restricted_user);
    assert_eq!(
        settings.restrictions.allowed_restricted_users,
        vec!["admin;127.0.0.1"]
    );
    assert!(settings.restrictions.ban_unsafed_ip);
    assert!(!settings.restrictions.kick_non_registered);
    assert!(!settings.restrictions.kick_on_wrong_password);
    assert!(settings.restrictions.teleport_unauthed_to_spawn);
    assert!(settings.restrictions.allow_movement);
    assert_eq!(settings.restrictions.login_timeout, 60);
    assert_eq!(settings.restrictions.register_timeout, 90);
    assert_eq!(
        settings.restrictions.allowed_nickname_characters,
        "[a-zA-Z0-9_]*"
    );
    assert_eq!(settings.restrictions.allowed_movement_radius, 50);
    assert!(!settings.restrictions.protect_inventory_before_login);
    assert!(settings.restrictions.deny_tab_complete_before_login);
    assert!(!settings.restrictions.display_other_accounts);
    assert_eq!(
        settings.restrictions.spawn_priority,
        "authme,essentials,default"
    );
    assert_eq!(settings.restrictions.max_login_per_ip, 3);
    assert_eq!(settings.restrictions.max_join_per_ip, 4);
    assert!(settings.restrictions.no_teleport);
    assert_eq!(settings.restrictions.allowed_password_characters, "[!-~]*");
    assert_eq!(settings.restrictions.unrestricted_names, vec!["builder"]);
    assert_eq!(
        settings.restrictions.unrestricted_inventories,
        vec!["chest"]
    );

    assert!(settings.registration.use_welcome_message == false);
    assert!(settings.registration.broadcast_welcome_message);
    assert!(settings.registration.delay_join_message);
    assert_eq!(
        settings.registration.custom_join_message,
        "Welcome %p to the server!"
    );
    assert!(settings.registration.remove_join_message);
    assert!(settings.registration.remove_leave_message);
    assert!(settings.registration.remove_unlogged_leave_message);
    assert!(settings.registration.apply_blind_effect);
    assert!(!settings.registration.prevent_other_case);
    assert_eq!(
        settings.registration.registration_type,
        RegistrationType::Password
    );
    assert_eq!(settings.registration.second_arg, SecondArg::None);
    assert!(settings.registration.force_kick_after_register);
    assert!(settings.registration.force_login_after_register);
    assert!(!settings.registration.dialog_show_body);
    assert!(settings.registration.dialog_stack_buttons_vertically);
    assert!(!settings.registration.post_join_dialog);
    assert!(settings.restrictions.force_survival_mode);

    assert_eq!(settings.security.password_hash, HashAlgorithm::Sha256);
    assert_eq!(
        settings.security.legacy_hashes,
        vec![
            HashAlgorithm::Md5,
            HashAlgorithm::Bcrypt,
            HashAlgorithm::Sha1
        ]
    );
    assert_eq!(settings.security.min_password_length, 6);
    assert_eq!(settings.security.max_password_length, 24);
    assert_eq!(
        settings.security.unsafe_passwords,
        vec!["password", "qwerty"]
    );
    assert_eq!(settings.security.pbkdf2_rounds, 20000);
    assert_eq!(settings.security.double_md5_salt_length, 8);
    assert_eq!(settings.security.bcrypt_log2_rounds, 11);
    assert!(settings.security.tempban.enable);
    assert_eq!(settings.security.tempban.max_login_tries, 5);
    assert_eq!(settings.security.tempban.tempban_length_minutes, 10);
    assert_eq!(settings.security.tempban.minutes_before_counter_reset, 30);
    assert_eq!(
        settings.security.tempban.custom_command,
        "kick %p Tempbanned"
    );

    assert!(settings.limbo.persistence);
    assert_eq!(
        settings.limbo.restore_allow_flight,
        AllowFlightRestore::Enable
    );
    assert_eq!(settings.limbo.restore_fly_speed, SpeedRestore::Default);
    assert_eq!(settings.limbo.restore_walk_speed, SpeedRestore::MaxRestore);
    assert!(!settings.limbo.recreate_ender_pearls);
    assert_eq!(settings.protection.quick_commands.deny_before_ms, 2500);
    assert!(settings.hooks.use_essentials_motd);

    let report = fs::read_to_string(data.join("MIGRATION-REPORT.txt")).expect("report");
    for expected in [
        "DataSource.mySQLHost",
        "DataSource.mySQLPort",
        "DataSource.mySQLTablename",
        "Protection.enableProtection",
        "settings.registration.dialog.showForgotPasswordButton",
        "premium",
        "captcha",
        "email",
        "messages/messages_en.yml",
    ] {
        assert!(
            report.contains(expected),
            "report missing {expected}:\n{report}"
        );
    }
    assert!(!report.contains("settings.restrictions.allowChat"));

    for file in [
        "authme.db",
        "spawn.yml",
        "welcome.txt",
        "messages/messages_en.yml",
    ] {
        assert_eq!(
            fs::read(data.join(file)).expect("migrated file"),
            fs::read(legacy.join(file)).expect("legacy file"),
            "content mismatch for {file}"
        );
    }
    assert_eq!(snapshot(&legacy), before, "legacy source must be untouched");

    let config_before = fs::read(data.join("config.toml")).expect("config");
    let report_before = fs::read(data.join("MIGRATION-REPORT.txt")).expect("report");
    let second = prepare(&data, &legacy).expect("second prepare");
    assert!(second.already_initialized);
    assert!(!second.migrated_from_legacy);
    assert!(second.copied_files.is_empty());
    assert_eq!(
        fs::read(data.join("config.toml")).expect("config"),
        config_before
    );
    assert_eq!(
        fs::read(data.join("MIGRATION-REPORT.txt")).expect("report"),
        report_before
    );
    assert_eq!(snapshot(&legacy), before);
}

#[test]
fn migration_writes_embedded_default_without_legacy() {
    let tmp = TempDir::new().expect("tempdir");
    let legacy = tmp.path().join("missing-legacy");
    let data = tmp.path().join("data");
    let outcome = prepare(&data, &legacy).expect("prepare");
    assert!(outcome.wrote_default_config);
    assert!(!outcome.migrated_from_legacy);
    assert!(!outcome.already_initialized);
    assert!(outcome.copied_files.is_empty());
    assert_eq!(
        fs::read_to_string(data.join("config.toml")).expect("config"),
        Settings::DEFAULT_TOML
    );
    assert!(!data.join("MIGRATION-REPORT.txt").exists());
    let settings = Settings::load(&data.join("config.toml")).expect("load default");
    assert_eq!(settings, Settings::default());
}

#[test]
fn migration_ignores_legacy_when_config_exists() {
    let tmp = TempDir::new().expect("tempdir");
    let legacy = tmp.path().join("legacy");
    let data = tmp.path().join("data");
    copy_dir(&fixture_dir(), &legacy);
    fs::create_dir_all(&data).expect("data dir");
    let custom = "[messages]\nlanguage = \"fr\"\n";
    fs::write(data.join("config.toml"), custom).expect("pre-existing config");

    let outcome = prepare(&data, &legacy).expect("prepare");
    assert!(outcome.already_initialized);
    assert!(!outcome.migrated_from_legacy);
    assert!(outcome.copied_files.is_empty());
    assert_eq!(
        fs::read_to_string(data.join("config.toml")).expect("config"),
        custom
    );
    assert!(!data.join("authme.db").exists());
    assert!(!data.join("MIGRATION-REPORT.txt").exists());
}

#[test]
fn migration_copies_custom_database_name_and_keeps_existing_destinations() {
    let tmp = TempDir::new().expect("tempdir");
    let legacy = tmp.path().join("legacy");
    let data = tmp.path().join("data");
    fs::create_dir_all(&legacy).expect("legacy dir");
    fs::write(
        legacy.join("config.yml"),
        "DataSource:\n  backend: SQLITE\n  mySQLDatabase: customdb\n",
    )
    .expect("legacy config");
    fs::write(legacy.join("customdb.db"), b"legacy-db").expect("legacy db");
    fs::write(legacy.join("welcome.txt"), "legacy welcome").expect("legacy welcome");
    fs::create_dir_all(&data).expect("data dir");
    fs::write(data.join("welcome.txt"), "custom welcome").expect("existing welcome");

    let outcome = prepare(&data, &legacy).expect("prepare");
    assert_eq!(outcome.copied_files, vec!["customdb.db"]);
    let settings = Settings::load(&data.join("config.toml")).expect("config");
    assert_eq!(settings.database.path, "customdb.db");
    assert_eq!(
        fs::read(data.join("customdb.db")).expect("db"),
        b"legacy-db"
    );
    assert_eq!(
        fs::read_to_string(data.join("welcome.txt")).expect("welcome"),
        "custom welcome"
    );
}

#[test]
fn migration_parses_commands_yml_hooks() {
    let tmp = TempDir::new().expect("tempdir");
    let legacy = tmp.path().join("legacy");
    let data = tmp.path().join("data");
    fs::create_dir_all(&legacy).expect("legacy dir");
    fs::write(
        legacy.join("config.yml"),
        "Hooks:\n  useEssentialsMotd: true\n",
    )
    .expect("legacy config");
    let commands = r"
onJoin:
  welcome:
    command: 'msg %p Welcome!'
    executor: CONSOLE
    delay: 20
onLogin:
  first:
    command: 'rules'
  limited:
    command: 'broadcast %p alt check'
    ifNumberOfAccountsAtLeast: 2
    ifNumberOfAccountsLessThan: 5
onSessionLogin: {}
onFirstLogin: {}
onRegister: {}
onUnregister: {}
onLogout: {}
";
    fs::write(legacy.join("commands.yml"), commands).expect("commands");

    let parsed = parse_commands_yml(commands).expect("parse commands");
    assert_eq!(parsed.on_join.len(), 1);
    assert_eq!(parsed.on_login.len(), 2);
    assert_eq!(parsed.on_login[0].spec().command, "rules");
    assert_eq!(parsed.on_login[0].spec().executor, "PLAYER");
    assert_eq!(parsed.on_login[0].spec().delay, 0);
    assert_eq!(parsed.on_login[1].spec().if_accounts_at_least, Some(2));
    assert_eq!(parsed.on_login[1].spec().if_accounts_less_than, Some(5));

    let fixture = fs::read_to_string(fixture_dir().join("commands.yml")).expect("fixture commands");
    assert_eq!(
        parse_commands_yml(&fixture).expect("fixture commands parse"),
        HooksSettings::default()
    );

    prepare(&data, &legacy).expect("prepare");
    let settings = Settings::load(&data.join("config.toml")).expect("config");
    assert!(settings.hooks.use_essentials_motd);
    let join = settings.hooks.on_join[0].spec();
    assert_eq!(join.command, "msg %p Welcome!");
    assert_eq!(join.executor, "CONSOLE");
    assert_eq!(join.delay, 20);
    let limited = &settings.hooks.on_login[1].spec();
    assert_eq!(limited.command, "broadcast %p alt check");
    assert_eq!(limited.if_accounts_at_least, Some(2));
    assert_eq!(limited.if_accounts_less_than, Some(5));
}

#[test]
fn legacy_config_rejects_unknown_enum_values() {
    assert!(parse_legacy_config("settings:\n  registration:\n    type: BOGUS\n").is_err());
    assert!(parse_legacy_config("settings:\n  security:\n    passwordHash: BOGUS\n").is_err());
    assert!(parse_legacy_config("limbo:\n  restoreFlySpeed: BOGUS\n").is_err());
    assert!(parse_legacy_config(": invalid: [").is_err());
}

#[test]
fn locale_codes_map_client_locales() {
    assert_eq!(locale_code("pt_BR"), Some("br".to_owned()));
    assert_eq!(locale_code("zh_cn"), Some("zhcn".to_owned()));
    assert_eq!(locale_code("zh_TW"), Some("zhtw".to_owned()));
    assert_eq!(locale_code("zh_hk"), Some("zhhk".to_owned()));
    assert_eq!(locale_code("fr_FR"), Some("fr".to_owned()));
    assert_eq!(locale_code("de"), Some("de".to_owned()));
    assert_eq!(locale_code("  "), None);
}

#[test]
fn catalog_renders_representative_english_messages() {
    let tmp = TempDir::new().expect("tempdir");
    let catalog = Catalog::new(Some(tmp.path()), "en", true);

    let success = catalog.render("registration.success", None, &[]);
    assert_eq!(lines_plain(&success), vec!["Successfully registered!"]);
    let component = component_with_text(&success[0], "Successfully registered!");
    assert_eq!(
        component.get("color").and_then(|v| v.as_str()),
        Some("dark_green")
    );

    assert_eq!(
        lines_plain(&catalog.render("login.wrong_password", None, &[])),
        vec!["Wrong password!"]
    );
    assert_eq!(
        lines_plain(&catalog.render("error.no_permission", None, &[])),
        vec!["You don't have the permission to perform this action!"]
    );
    assert_eq!(
        lines_plain(&catalog.render(
            "on_join_validation.characters_in_name",
            None,
            &[("valid_chars", "[a-zA-Z0-9_]*")]
        )),
        vec!["Your username contains illegal characters. Allowed chars: [a-zA-Z0-9_]*"]
    );
    assert_eq!(
        lines_plain(&catalog.render("dialog.login.title", None, &[])),
        vec!["Login"]
    );
    assert_eq!(
        lines_plain(&catalog.render(
            "error.max_registration",
            None,
            &[
                ("reg_count", "2"),
                ("max_acc", "3"),
                ("reg_names", "alice,bob")
            ]
        )),
        vec![
            "You have exceeded the maximum number of registrations (2/3 alice,bob) for your connection!"
        ]
    );
    assert_eq!(
        lines_plain(&catalog.render(
            "misc.accounts_owned_other",
            None,
            &[("name", "Alex"), ("count", "2")]
        )),
        vec!["The player Alex has 2 accounts:"]
    );

    // Lazy export: the requested English file was written for customization.
    let exported = tmp.path().join("messages").join("messages_en.yml");
    assert!(exported.is_file());
    assert_eq!(
        fs::read_to_string(&exported).expect("exported"),
        include_str!("../assets/messages/messages_en.yml")
    );
}

#[test]
fn catalog_help_lookup_exports_help_file() {
    let tmp = TempDir::new().expect("tempdir");
    let catalog = Catalog::new(Some(tmp.path()), "en", true);
    assert_eq!(
        catalog.help("common.header", None).as_deref(),
        Some("==========[ AuthMeReloaded HELP ]==========")
    );
    assert_eq!(
        catalog
            .help("commands.authme.register.description", None)
            .as_deref(),
        Some("Register a player")
    );
    assert!(catalog.has_help("section.command", Some("de")));
    assert_eq!(
        catalog
            .help("commands.authme.register.description", Some("de"))
            .as_deref(),
        Some("Registriert einen Benutzer")
    );
    assert_eq!(catalog.help("no.such.help.key", None), None);
    assert_eq!(
        catalog.help_or_error("no.such.help.key", None),
        "Error retrieving message 'no.such.help.key'"
    );
    assert!(tmp.path().join("messages").join("help_en.yml").is_file());
    assert!(tmp.path().join("messages").join("help_de.yml").is_file());
}

#[test]
fn placeholders_are_single_pass_and_nl_splits_lines() {
    // A value that looks like another placeholder must not be expanded again.
    let lines = render_lines(
        "You should join using username %valid, not %invalid.",
        &[("valid", "%invalid"), ("invalid", "Bob")],
    );
    assert_eq!(
        lines_plain(&lines),
        vec!["You should join using username %invalid, not Bob."]
    );

    // AuthMe style tags without a closing percent and global %tag% style both work.
    let lines = render_lines(
        "Hello %username%, ip %ip and %valid_chars%",
        &[
            ("username%", "Alex"),
            ("ip", "1.2.3.4"),
            ("valid_chars", "[a-z]"),
        ],
    );
    assert_eq!(
        lines_plain(&lines),
        vec!["Hello Alex, ip 1.2.3.4 and [a-z]"]
    );

    let lines = render_lines("&aLine one%nl%&cLine two", &[]);
    assert_eq!(lines_plain(&lines), vec!["Line one", "Line two"]);
    assert_eq!(
        component_with_text(&lines[0], "Line one")
            .get("color")
            .and_then(|v| v.as_str()),
        Some("green")
    );
    assert_eq!(
        component_with_text(&lines[1], "Line two")
            .get("color")
            .and_then(|v| v.as_str()),
        Some("red")
    );

    assert!(render_lines("", &[]).is_empty());
}

#[test]
fn plain_text_strips_legacy_codes_and_placeholders() {
    assert_eq!(
        strip_legacy_colors("&aHi &lbold&r &#ff8800hex &z <tag> \\"),
        "Hi bold hex &z <tag> \\"
    );
    assert_eq!(
        render_plain("&6Login %name%", &[("%name%", "Alex")]),
        "Login Alex"
    );
    assert_eq!(
        render_plain("&cLine&r %a% %b%", &[("%a%", "x"), ("%b%", "y")]),
        "Line x y"
    );
    let catalog = Catalog::default();
    assert_eq!(
        catalog.plain_message("command.player_only", None, &[]),
        "This command is only for players."
    );
    assert_eq!(
        catalog.plain_message("dialog.login.title", None, &[]),
        "Login"
    );
}

#[test]
fn text_plain_extracts_visible_text_from_json_and_plain_text() {
    assert_eq!(text_plain(&Text::plain("already plain")), "already plain");
    assert_eq!(
        text_plain(&Text::json(r#"{"text":"a","extra":[{"text":"b"}]}"#)),
        "ab"
    );
    assert_eq!(
        text_plain(&Text::mini("<gold>Login</gold> <b>now</b>")),
        "Login now"
    );
    let catalog = Catalog::default();
    let lines = catalog.render(
        "misc.accounts_owned_other",
        None,
        &[("%name%", "Alex \"A\""), ("%count%", "3")],
    );
    let joined = lines.iter().map(text_plain).collect::<Vec<_>>().join("\n");
    assert_eq!(joined, "The player Alex \"A\" has 3 accounts:");
    assert!(!joined.trim_start().starts_with('['));
    assert!(!joined.contains("\"text\""));
}

#[test]
fn legacy_colors_translate_codes_and_hex() {
    let markup = legacy_colors_to_markup("&aHi &lbold&r &#ff8800hex &z <tag> \\");
    assert!(markup.contains("<reset><green>"));
    assert!(markup.contains("<bold>"));
    assert!(markup.contains("<reset><#ff8800>"));
    assert!(markup.contains("\\<tag>"));
    assert!(markup.contains("&z"));

    let lines = render_lines("&cWrong &lpassword!&r ok", &[]);
    let value: serde_json::Value = serde_json::from_str(lines[0].as_str()).expect("JSON");
    let parts = value.as_array().expect("array");
    let red = parts
        .iter()
        .find(|part| part.get("text").and_then(|v| v.as_str()) == Some("Wrong "))
        .expect("red part");
    assert_eq!(red.get("color").and_then(|v| v.as_str()), Some("red"));
    let bold = parts
        .iter()
        .find(|part| part.get("text").and_then(|v| v.as_str()) == Some("password!"))
        .expect("bold part");
    assert_eq!(
        bold.get("bold").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    let reset = parts
        .iter()
        .find(|part| part.get("text").and_then(|v| v.as_str()) == Some(" ok"))
        .expect("reset part");
    assert!(reset.get("color").is_none());
    assert!(reset.get("bold").is_none());
}

#[test]
fn catalog_locale_fallback_chain_and_lazy_export() {
    let tmp = TempDir::new().expect("tempdir");
    let messages = tmp.path().join("messages");
    fs::create_dir_all(&messages).expect("messages dir");
    fs::write(
        messages.join("messages_fr.yml"),
        "login:\n  success: 'Connexion reussie (custom fr)'\ncustom:\n  only_fr: 'bonjour'\n",
    )
    .expect("fr");
    fs::write(
        messages.join("messages_de.yml"),
        "login:\n  success: 'Anmeldung erfolgreich (custom de)'\ncustom:\n  de_only: 'hallo'\n",
    )
    .expect("de");
    let catalog = Catalog::new(Some(tmp.path()), "de", true);

    // Requested player locale wins.
    assert_eq!(
        lines_plain(&catalog.render("login.success", Some("fr_FR"), &[])),
        vec!["Connexion reussie (custom fr)"]
    );
    assert_eq!(
        lines_plain(&catalog.render("custom.only_fr", Some("fr"), &[])),
        vec!["bonjour"]
    );
    // Missing in requested locale -> server language.
    assert_eq!(
        lines_plain(&catalog.render("custom.de_only", Some("fr"), &[])),
        vec!["hallo"]
    );
    assert_eq!(
        lines_plain(&catalog.render("login.success", None, &[])),
        vec!["Anmeldung erfolgreich (custom de)"]
    );
    // Missing in requested and server -> embedded English.
    assert_eq!(
        lines_plain(&catalog.render("login.wrong_password", Some("fr"), &[])),
        vec!["Wrong password!"]
    );
    // Missing everywhere -> logged once, error text rendered.
    assert_eq!(
        lines_plain(&catalog.render("no.such.key", Some("fr"), &[])),
        vec!["Error retrieving message 'no.such.key'"]
    );
    assert_eq!(
        catalog.message("no.such.key", Some("fr")),
        "Error retrieving message 'no.such.key'"
    );

    // Unknown requested locale falls back to the server file and exports on demand.
    let export_tmp = TempDir::new().expect("tempdir");
    let export_catalog = Catalog::new(Some(export_tmp.path()), "en", true);
    assert_eq!(
        lines_plain(&export_catalog.render("login.success", Some("zz_ZZ"), &[])),
        vec!["Successful login!"]
    );
    assert!(
        export_tmp
            .path()
            .join("messages")
            .join("messages_zz.yml")
            .exists()
            == false
    );
    assert_eq!(
        lines_plain(&export_catalog.render("login.success", Some("pl_PL"), &[])),
        vec!["Hasło zaakceptowane!"]
    );
    assert!(
        export_tmp
            .path()
            .join("messages")
            .join("messages_pl.yml")
            .is_file()
    );

    // per_player_locale = false ignores the player locale.
    let server_only = Catalog::new(Some(tmp.path()), "de", false);
    assert_eq!(
        lines_plain(&server_only.render("login.success", Some("fr_FR"), &[])),
        vec!["Anmeldung erfolgreich (custom de)"]
    );
}

#[test]
fn welcome_rendering_replaces_tags_and_colors() {
    let text = include_str!("../assets/welcome.txt");
    let lines = render_welcome(text, &[("{PLAYER}", "Alex"), ("{SERVER}", "%ONLINE%")]);
    assert_eq!(
        lines_plain(&lines),
        vec![
            "Welcome Alex on %ONLINE% server",
            "",
            "This server uses AuthMeReloaded protection!"
        ]
    );

    // Tags values are not recursively expanded and colors are converted.
    let lines = render_welcome("&6Welcome {PLAYER}\n&aDone", &[("PLAYER", "{SERVER}")]);
    assert_eq!(lines_plain(&lines), vec!["Welcome {SERVER}", "Done"]);
    assert_eq!(
        component_with_text(&lines[0], "Welcome")
            .get("color")
            .and_then(|v| v.as_str()),
        Some("gold")
    );
    assert_eq!(
        component_with_text(&lines[1], "Done")
            .get("color")
            .and_then(|v| v.as_str()),
        Some("green")
    );
}
