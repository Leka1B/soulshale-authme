//! Help command, help metadata and help formatting.

use std::fmt::Write as _;
use std::sync::Arc;

use soulshale_plugin::prelude::*;
use soulshale_plugin::{ArgType, Sender};

use crate::messages;
use crate::runtime::{self, Shared};

use super::{Cmd, arg, has_permission, literal, sender_player, with_shared};

/// Default permission category for a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelpDefault {
    Allowed,
    OpOnly,
    NotAllowed,
}

impl HelpDefault {
    fn key(self) -> &'static str {
        match self {
            Self::Allowed => "common.defaultPermissions.allowed",
            Self::OpOnly => "common.defaultPermissions.opOnly",
            Self::NotAllowed => "common.defaultPermissions.notAllowed",
        }
    }

    fn fallback(self) -> &'static str {
        match self {
            Self::Allowed => "Everyone is allowed to execute this command",
            Self::OpOnly => "Only OP's are allowed to execute this command",
            Self::NotAllowed => "No one is allowed to execute this command",
        }
    }
}

/// One command argument shown in the help output.
#[derive(Clone, Copy, Debug)]
pub struct HelpArgInfo {
    pub name: &'static str,
    pub optional: bool,
}

/// Help metadata for one command.
#[derive(Clone, Copy, Debug)]
pub struct HelpInfo {
    /// Canonical dotted path (`authme.register`, `login`).
    pub path: &'static str,
    /// Canonical label path (`["authme", "register"]`).
    pub labels: &'static [&'static str],
    /// All accepted labels, the canonical one first.
    pub all_labels: &'static [&'static str],
    pub description: &'static str,
    pub detailed: &'static str,
    pub args: &'static [HelpArgInfo],
    pub permission: Option<&'static str>,
    pub default: HelpDefault,
    pub parent: Option<&'static str>,
}

const PASSWORD: &[HelpArgInfo] = &[HelpArgInfo {
    name: "password",
    optional: false,
}];
const REGISTER_ARGS: &[HelpArgInfo] = &[
    HelpArgInfo {
        name: "password",
        optional: false,
    },
    HelpArgInfo {
        name: "verifyPassword",
        optional: true,
    },
];
const CHANGE_PASSWORD_ARGS: &[HelpArgInfo] = &[
    HelpArgInfo {
        name: "oldPassword",
        optional: false,
    },
    HelpArgInfo {
        name: "newPassword",
        optional: false,
    },
];
const PLAYER_ARG: &[HelpArgInfo] = &[HelpArgInfo {
    name: "player",
    optional: false,
}];
const OPTIONAL_PLAYER_ARG: &[HelpArgInfo] = &[HelpArgInfo {
    name: "player",
    optional: true,
}];
const ADMIN_REGISTER_ARGS: &[HelpArgInfo] = &[
    HelpArgInfo {
        name: "player",
        optional: false,
    },
    HelpArgInfo {
        name: "password",
        optional: false,
    },
];
const DAYS_ARG: &[HelpArgInfo] = &[HelpArgInfo {
    name: "days",
    optional: false,
}];
const PURGE_PLAYER_ARGS: &[HelpArgInfo] = &[
    HelpArgInfo {
        name: "player",
        optional: false,
    },
    HelpArgInfo {
        name: "options",
        optional: true,
    },
];
const RESETPOS_ARGS: &[HelpArgInfo] = &[HelpArgInfo {
    name: "player/*",
    optional: true,
}];
const HELP_QUERY_ARG: &[HelpArgInfo] = &[HelpArgInfo {
    name: "query",
    optional: true,
}];

const HELP_COMMANDS: &[HelpInfo] = &[
    HelpInfo {
        path: "authme",
        labels: &["authme"],
        all_labels: &["authme"],
        description: "AuthMe op commands",
        detailed: "The main AuthMeReloaded command. The root for all admin commands.",
        args: &[],
        permission: None,
        default: HelpDefault::Allowed,
        parent: None,
    },
    HelpInfo {
        path: "login",
        labels: &["login"],
        all_labels: &["login", "l", "log"],
        description: "Login command",
        detailed: "Command to log in using AuthMeReloaded. Use /login <password>.",
        args: PASSWORD,
        permission: Some(crate::model::perm::PLAYER_LOGIN),
        default: HelpDefault::Allowed,
        parent: None,
    },
    HelpInfo {
        path: "logout",
        labels: &["logout"],
        all_labels: &["logout"],
        description: "Logout command",
        detailed: "Command to log out of your account.",
        args: &[],
        permission: Some(crate::model::perm::PLAYER_LOGOUT),
        default: HelpDefault::Allowed,
        parent: None,
    },
    HelpInfo {
        path: "register",
        labels: &["register"],
        all_labels: &["register", "reg"],
        description: "Register command",
        detailed: "Command to register an account on the server.",
        args: REGISTER_ARGS,
        permission: Some(crate::model::perm::PLAYER_REGISTER),
        default: HelpDefault::Allowed,
        parent: None,
    },
    HelpInfo {
        path: "unregister",
        labels: &["unregister"],
        all_labels: &["unregister", "unreg"],
        description: "Unregister command",
        detailed: "Command to unregister your account.",
        args: PASSWORD,
        permission: Some(crate::model::perm::PLAYER_UNREGISTER),
        default: HelpDefault::Allowed,
        parent: None,
    },
    HelpInfo {
        path: "changepassword",
        labels: &["changepassword"],
        all_labels: &["changepassword", "changepass", "cp"],
        description: "Change password command",
        detailed: "Command to change your account password.",
        args: CHANGE_PASSWORD_ARGS,
        permission: Some(crate::model::perm::PLAYER_CHANGE_PASSWORD),
        default: HelpDefault::Allowed,
        parent: None,
    },
    HelpInfo {
        path: "help",
        labels: &["help"],
        all_labels: &["help", "hlp", "h", "sos", "?"],
        description: "Show help",
        detailed: "Shows the AuthMeReloaded help or the help of a command.",
        args: HELP_QUERY_ARG,
        permission: None,
        default: HelpDefault::Allowed,
        parent: None,
    },
    HelpInfo {
        path: "authme.register",
        labels: &["authme", "register"],
        all_labels: &["register", "reg", "r"],
        description: "Register a player",
        detailed: "Registers a player with the given password.",
        args: ADMIN_REGISTER_ARGS,
        permission: Some(crate::model::perm::ADMIN_REGISTER),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.unregister",
        labels: &["authme", "unregister"],
        all_labels: &["unregister", "unreg", "unr"],
        description: "Unregister a player",
        detailed: "Unregisters the given player.",
        args: PLAYER_ARG,
        permission: Some(crate::model::perm::ADMIN_UNREGISTER),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.forcelogin",
        labels: &["authme", "forcelogin"],
        all_labels: &["forcelogin", "login"],
        description: "Force a player to login",
        detailed: "Forcibly logs in a player. Without a player argument, logs in yourself.",
        args: OPTIONAL_PLAYER_ARG,
        permission: Some(crate::model::perm::ADMIN_FORCE_LOGIN),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.password",
        labels: &["authme", "password"],
        all_labels: &["password", "changepassword", "changepass", "cp"],
        description: "Change a player's password",
        detailed: "Changes the password of the given player.",
        args: ADMIN_REGISTER_ARGS,
        permission: Some(crate::model::perm::ADMIN_CHANGE_PASSWORD),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.lastlogin",
        labels: &["authme", "lastlogin"],
        all_labels: &["lastlogin", "ll"],
        description: "Show the last login",
        detailed: "Shows when a player last logged in.",
        args: OPTIONAL_PLAYER_ARG,
        permission: Some(crate::model::perm::ADMIN_LAST_LOGIN),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.accounts",
        labels: &["authme", "accounts"],
        all_labels: &["accounts", "account"],
        description: "Show the accounts of an IP",
        detailed: "Shows all accounts registered with the IP of the given player.",
        args: OPTIONAL_PLAYER_ARG,
        permission: Some(crate::model::perm::ADMIN_ACCOUNTS),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.getip",
        labels: &["authme", "getip"],
        all_labels: &["getip", "ip"],
        description: "Show a player's IP",
        detailed: "Shows the IP address of the given player.",
        args: PLAYER_ARG,
        permission: Some(crate::model::perm::ADMIN_GET_IP),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.spawn",
        labels: &["authme", "spawn"],
        all_labels: &["spawn", "home"],
        description: "Teleport to the spawn",
        detailed: "Teleports you to the configured AuthMe spawn.",
        args: &[],
        permission: Some(crate::model::perm::ADMIN_SPAWN),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.setspawn",
        labels: &["authme", "setspawn"],
        all_labels: &["setspawn", "chgspawn"],
        description: "Set the spawn",
        detailed: "Sets the AuthMe spawn to your current location.",
        args: &[],
        permission: Some(crate::model::perm::ADMIN_SET_SPAWN),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.firstspawn",
        labels: &["authme", "firstspawn"],
        all_labels: &["firstspawn", "firsthome"],
        description: "Teleport to the first spawn",
        detailed: "Teleports you to the configured AuthMe first spawn.",
        args: &[],
        permission: Some(crate::model::perm::ADMIN_FIRST_SPAWN),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.setfirstspawn",
        labels: &["authme", "setfirstspawn"],
        all_labels: &["setfirstspawn", "chgfirstspawn"],
        description: "Set the first spawn",
        detailed: "Sets the AuthMe first spawn to your current location.",
        args: &[],
        permission: Some(crate::model::perm::ADMIN_SET_FIRST_SPAWN),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.purge",
        labels: &["authme", "purge"],
        all_labels: &["purge", "delete"],
        description: "Purge inactive players",
        detailed: "Purges players who have not logged in for the given number of days.",
        args: DAYS_ARG,
        permission: Some(crate::model::perm::ADMIN_PURGE),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.purgeplayer",
        labels: &["authme", "purgeplayer"],
        all_labels: &["purgeplayer"],
        description: "Purge a player",
        detailed: "Purges the database entry of the given player.",
        args: PURGE_PLAYER_ARGS,
        permission: Some(crate::model::perm::ADMIN_PURGE_PLAYER),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.resetpos",
        labels: &["authme", "resetpos"],
        all_labels: &[
            "resetpos",
            "purgelastposition",
            "purgelastpos",
            "resetposition",
            "resetlastposition",
            "resetlastpos",
        ],
        description: "Reset last position",
        detailed: "Resets the stored last position of a player or of all players.",
        args: RESETPOS_ARGS,
        permission: Some(crate::model::perm::ADMIN_PURGE_LAST_POS),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.reload",
        labels: &["authme", "reload"],
        all_labels: &["reload", "rld"],
        description: "Reload the plugin",
        detailed: "Reloads the configuration, messages and spawn files.",
        args: &[],
        permission: Some(crate::model::perm::ADMIN_RELOAD),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.version",
        labels: &["authme", "version"],
        all_labels: &["version", "ver", "v", "about", "info"],
        description: "Show plugin version",
        detailed: "Shows the AuthMeReloaded version and about information.",
        args: &[],
        permission: Some(crate::model::perm::ADMIN_ABOUT),
        default: HelpDefault::OpOnly,
        parent: Some("authme"),
    },
    HelpInfo {
        path: "authme.help",
        labels: &["authme", "help"],
        all_labels: &["help", "hlp", "h", "sos", "?"],
        description: "Show help",
        detailed: "Shows the AuthMeReloaded help or the help of a command.",
        args: HELP_QUERY_ARG,
        permission: None,
        default: HelpDefault::Allowed,
        parent: Some("authme"),
    },
];

/// Finds help metadata by canonical path.
pub fn find_path(path: &str) -> Option<&'static HelpInfo> {
    let mut found: Option<&'static HelpInfo> = None;
    for info in HELP_COMMANDS {
        if info.path == path && found.is_none() {
            found = Some(info);
        }
    }
    found
}

fn children_of(parent: &str) -> Vec<&'static HelpInfo> {
    HELP_COMMANDS
        .iter()
        .filter(|info| info.parent == Some(parent))
        .collect()
}

fn find_child(parent: &str, token: &str) -> Option<&'static HelpInfo> {
    let lower = token.to_ascii_lowercase();
    children_of(parent).into_iter().find(|info| {
        // The help entry for the help command shares its canonical label; skip duplicate path.
        info.all_labels
            .iter()
            .any(|label| label.eq_ignore_ascii_case(&lower))
    })
}

fn find_top_level(token: &str) -> Option<&'static HelpInfo> {
    let lower = token.to_ascii_lowercase();
    HELP_COMMANDS
        .iter()
        .filter(|info| info.parent.is_none())
        .find(|info| {
            info.all_labels
                .iter()
                .any(|label| label.eq_ignore_ascii_case(&lower))
        })
}

/// Levenshtein based difference in `[0, 1]`, like `AuthMe`'s `StringUtils.getDifference`.
#[allow(
    clippy::cast_precision_loss,
    reason = "similarity score only needs f64 approximation"
)]
pub fn difference(first: &str, second: &str) -> f64 {
    let a: Vec<char> = first.to_lowercase().chars().collect();
    let b: Vec<char> = second.to_lowercase().chars().collect();
    let longest = a.len().max(b.len());
    if longest == 0 {
        return 0.0;
    }
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0_usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            current[j + 1] = (previous[j] + 1)
                .min(current[j] + 1)
                .min(previous[j] + cost);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()] as f64 / longest as f64
}

/// Finds the closest child command of `parent` within `AuthMe`'s 0.75 threshold.
pub fn closest_child(parent: &str, token: &str) -> Option<(&'static HelpInfo, f64)> {
    let mut best: Option<(&'static HelpInfo, f64)> = None;
    for info in children_of(parent) {
        for label in info.all_labels {
            let score = difference(token, label);
            if best.is_none_or(|(_, current)| score < current) {
                best = Some((info, score));
            }
        }
    }
    best.filter(|(_, score)| *score <= 0.75)
}

/// Finds the closest top-level command within `AuthMe`'s 0.75 threshold.
pub fn closest_top_level(token: &str) -> Option<(&'static HelpInfo, f64)> {
    let mut best: Option<(&'static HelpInfo, f64)> = None;
    for info in HELP_COMMANDS.iter().filter(|info| info.parent.is_none()) {
        for label in info.all_labels {
            let score = difference(token, label);
            if best.is_none_or(|(_, current)| score < current) {
                best = Some((info, score));
            }
        }
    }
    best.filter(|(_, score)| *score <= 0.75)
}

/// Escapes text for use inside a mini markup string.
pub fn escape_for_markup(text: &str) -> String {
    escape_markup(text)
}

fn escape_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 4);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '<' => out.push_str("\\<"),
            _ => out.push(ch),
        }
    }
    out
}

fn legacy(text: &str) -> String {
    messages::legacy_colors_to_markup(text)
}

fn syntax(info: &HelpInfo, label_override: Option<&str>) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(label) = label_override {
        if let Some(parent) = info
            .labels
            .len()
            .checked_sub(1)
            .and_then(|n| n.checked_sub(1))
        {
            let parent_label = info.labels.get(parent).copied().unwrap_or("");
            parts.push(format!("<yellow>{}", escape_markup(parent_label)));
        }
        parts.push(format!("<yellow>{}", escape_markup(label)));
    } else {
        for label in info.labels {
            parts.push(format!("<yellow>{}", escape_markup(label)));
        }
    }
    for arg in info.args {
        let name = escape_markup(arg.name);
        if arg.optional {
            parts.push(format!("<yellow>[{name}]"));
        } else {
            parts.push(format!("<yellow>\\<{name}\\>"));
        }
    }
    format!("<white>/{}", parts.join(" "))
}

fn section(shared: &Shared, sender: Sender, key: &str, fallback: &str) -> Option<String> {
    let catalog = Arc::clone(
        &shared
            .messages
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let locale = runtime::locale_of(shared, sender_player(sender));
    match catalog.help(key, locale.as_deref()) {
        Some(text) if text.is_empty() => None,
        Some(text) => Some(text),
        None => Some(fallback.to_owned()),
    }
}

fn localized(shared: &Shared, sender: Sender, key: &str) -> Option<String> {
    let catalog = Arc::clone(
        &shared
            .messages
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let locale = runtime::locale_of(shared, sender_player(sender));
    catalog
        .help(key, locale.as_deref())
        .filter(|text| !text.is_empty())
}

fn push_header(lines: &mut Vec<Text>, shared: &Shared, sender: Sender) {
    if let Some(header) = section(
        shared,
        sender,
        "common.header",
        "==========[ AuthMeReloaded HELP ]==========",
    ) {
        lines.push(Text::mini(&format!("<gold>{}", legacy(&header))));
    }
}

fn push_command_line(lines: &mut Vec<Text>, shared: &Shared, sender: Sender, info: &HelpInfo) {
    let label = section(shared, sender, "section.command", "Command")
        .map(|text| legacy(&text))
        .unwrap_or_default();
    lines.push(Text::mini(&format!(
        "<gold>{}<white>: {}",
        label,
        syntax(info, None)
    )));
}

fn push_arguments(lines: &mut Vec<Text>, shared: &Shared, sender: Sender, info: &HelpInfo) {
    if info.args.is_empty() {
        return;
    }
    let Some(title) = section(shared, sender, "section.arguments", "Arguments") else {
        return;
    };
    lines.push(Text::mini(&format!("<gold>{}<white>:", legacy(&title))));
    for (index, arg) in info.args.iter().enumerate() {
        let label_key = format!("commands.{}.arg{}.label", info.path, index + 1);
        let desc_key = format!("commands.{}.arg{}.description", info.path, index + 1);
        let label = localized(shared, sender, &label_key).unwrap_or_else(|| arg.name.to_owned());
        let description = localized(shared, sender, &desc_key).unwrap_or_default();
        let mut line = format!(
            " <yellow>{}</yellow><white>: <white>{}</white>",
            legacy(&label),
            legacy(&description)
        );
        if arg.optional {
            let optional = section(shared, sender, "common.optional", "Optional")
                .unwrap_or_else(|| "Optional".to_owned());
            let _ = write!(
                line,
                " <gray><italic>({})</italic></gray>",
                legacy(&optional)
            );
        }
        lines.push(Text::mini(&line));
    }
}

fn push_permissions(lines: &mut Vec<Text>, shared: &Shared, sender: Sender, info: &HelpInfo) {
    let Some(node) = info.permission else {
        return;
    };
    let Some(title) = section(shared, sender, "section.permissions", "Permissions") else {
        return;
    };
    let has = has_permission(sender, node);
    let has_text = section(
        shared,
        sender,
        "common.hasPermission",
        "You have permission",
    )
    .unwrap_or_else(|| "You have permission".to_owned());
    let no_text = section(shared, sender, "common.noPermission", "No permission")
        .unwrap_or_else(|| "No permission".to_owned());
    lines.push(Text::mini(&format!("<gold>{}<white>:", legacy(&title))));
    lines.push(Text::mini(&format!(
        " <yellow><italic>{}</italic></yellow> <gray><italic>({})</italic></gray>",
        escape_markup(node),
        legacy(if has { &has_text } else { &no_text })
    )));
    let default_label = section(shared, sender, "common.default", "Default")
        .map_or_else(|| "Default".to_owned(), |text| legacy(&text));
    let default_text =
        section(shared, sender, info.default.key(), info.default.fallback()).unwrap_or_default();
    lines.push(Text::mini(&format!(
        "<gold>{}<white>: <gray><italic>{}</italic></gray>",
        default_label,
        legacy(&default_text)
    )));
    let result_label = section(shared, sender, "common.result", "Result")
        .map_or_else(|| "Result".to_owned(), |text| legacy(&text));
    let color = if has { "green" } else { "red" };
    lines.push(Text::mini(&format!(
        "<gold>{result_label}<white>: <{color}><italic>{}</italic></{color}>",
        legacy(if has { &has_text } else { &no_text })
    )));
}

fn push_alternatives(lines: &mut Vec<Text>, shared: &Shared, sender: Sender, info: &HelpInfo) {
    if info.all_labels.len() < 2 {
        return;
    }
    let Some(title) = section(shared, sender, "section.alternatives", "Alternatives") else {
        return;
    };
    lines.push(Text::mini(&format!("<gold>{}<white>:", legacy(&title))));
    for label in info.all_labels.iter().skip(1) {
        lines.push(Text::mini(&format!(" {}", syntax(info, Some(label)))));
    }
}

fn push_description(lines: &mut Vec<Text>, shared: &Shared, sender: Sender, info: &HelpInfo) {
    let Some(title) = section(shared, sender, "section.description", "Short description") else {
        return;
    };
    let desc = localized(
        shared,
        sender,
        &format!("commands.{}.description", info.path),
    )
    .unwrap_or_else(|| info.description.to_owned());
    lines.push(Text::mini(&format!(
        "<gold>{}<white>: <white>{}",
        legacy(&title),
        legacy(&desc)
    )));
}

fn push_detailed(lines: &mut Vec<Text>, shared: &Shared, sender: Sender, info: &HelpInfo) {
    let Some(title) = section(
        shared,
        sender,
        "section.detailedDescription",
        "Detailed description",
    ) else {
        return;
    };
    let desc = localized(
        shared,
        sender,
        &format!("commands.{}.detailedDescription", info.path),
    )
    .unwrap_or_else(|| info.detailed.to_owned());
    if desc.is_empty() {
        return;
    }
    lines.push(Text::mini(&format!("<gold>{}<white>:", legacy(&title))));
    lines.push(Text::mini(&format!(" <white>{}", legacy(&desc))));
}

fn push_children(lines: &mut Vec<Text>, shared: &Shared, sender: Sender, info: &HelpInfo) {
    let children = children_of(info.path);
    if children.is_empty() {
        return;
    }
    let Some(title) = section(shared, sender, "section.children", "Commands") else {
        return;
    };
    lines.push(Text::mini(&format!("<gold>{}<white>:", legacy(&title))));
    for child in children {
        let desc = localized(
            shared,
            sender,
            &format!("commands.{}.description", child.path),
        )
        .unwrap_or_else(|| child.description.to_owned());
        lines.push(Text::mini(&format!(
            " <white>/<yellow>{} {} <gray><italic>: {}</italic></gray>",
            escape_markup(&info.labels.join(" ")),
            escape_markup(child.all_labels.first().copied().unwrap_or("")),
            legacy(&desc)
        )));
    }
}

/// Renders the full help output for a command path.
pub fn render_help(shared: &Shared, sender: Sender, path: &str) -> Vec<Text> {
    let Some(info) = find_path(path) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    push_header(&mut lines, shared, sender);
    let root_level = info.labels.len() <= 1;
    if root_level {
        push_command_line(&mut lines, shared, sender, info);
        push_description(&mut lines, shared, sender, info);
        push_children(&mut lines, shared, sender, info);
        push_alternatives(&mut lines, shared, sender, info);
    } else {
        push_command_line(&mut lines, shared, sender, info);
        push_description(&mut lines, shared, sender, info);
        push_detailed(&mut lines, shared, sender, info);
        push_arguments(&mut lines, shared, sender, info);
        push_permissions(&mut lines, shared, sender, info);
        push_alternatives(&mut lines, shared, sender, info);
        push_children(&mut lines, shared, sender, info);
    }
    lines
}

/// Renders only the command syntax and arguments (used for incorrect arguments).
fn render_arguments(shared: &Shared, sender: Sender, info: &HelpInfo) -> Vec<Text> {
    let mut lines = Vec::new();
    push_header(&mut lines, shared, sender);
    push_command_line(&mut lines, shared, sender, info);
    push_arguments(&mut lines, shared, sender, info);
    lines
}

fn help_command_for(info: &HelpInfo) -> String {
    if info.labels.len() <= 1 {
        format!(
            "{} help",
            info.all_labels.first().copied().unwrap_or("authme")
        )
    } else {
        format!(
            "{} help {}",
            info.labels.first().copied().unwrap_or("authme"),
            info.labels
                .iter()
                .skip(1)
                .map(|label| escape_markup(label))
                .collect::<Vec<_>>()
                .join(" ")
        )
    }
}

/// Sends `AuthMe`'s incorrect-arguments output for a command path.
pub fn incorrect_arguments(shared: &Shared, sender: Sender, path: &str) {
    let Some(info) = find_path(path) else {
        return;
    };
    if let Some(permission) = info.permission
        && !has_permission(sender, permission)
    {
        runtime::reply(shared, sender, "error.no_permission", &[]);
        return;
    }
    runtime::reply(shared, sender, "command.incorrect_arguments", &[]);
    let lines = render_arguments(shared, sender, info);
    runtime::reply_lines(sender, &lines);
    let cmd = help_command_for(info);
    runtime::reply(shared, sender, "command.detailed_help", &[("cmd", &cmd)]);
}

/// Handles `/authme help [query]` and root help aliases.
pub fn show_help(shared: &Shared, sender: Sender, base: &str, query: &str) {
    let mut parts = query.split_whitespace();
    let mut path = base.to_owned();
    if let Some(token) = parts.next() {
        if let Some(child) = find_child(&path, token) {
            path = child.path.to_owned();
        } else if let Some((child, _)) = closest_child(&path, token) {
            let command_path = format!("/{}", child.labels.join(" "));
            runtime::reply_lines(
                sender,
                &[Text::mini(&format!(
                    "<gold>Assuming <white>{}",
                    escape_markup(&command_path)
                ))],
            );
            path = child.path.to_owned();
        } else {
            runtime::reply_lines(sender, &[Text::mini("<red>Unknown command")]);
            return;
        }
    }
    let lines = render_help(shared, sender, &path);
    runtime::reply_lines(sender, &lines);
}

/// Handles an unknown `/authme <subcommand>` argument.
pub fn unknown_subcommand(shared: &Shared, sender: Sender, token: &str) {
    runtime::reply(shared, sender, "command.unknown", &[]);
    if let Some((child, _)) = closest_child("authme", token) {
        let command_path = format!("/{}", child.labels.join(" "));
        runtime::reply(
            shared,
            sender,
            "command.did_you_mean",
            &[("cmd", &command_path)],
        );
    }
    let help_cmd = find_path("authme").map_or_else(|| "authme help".to_owned(), help_command_for);
    runtime::reply(shared, sender, "command.see_help", &[("cmd", &help_cmd)]);
}

/// Arbitrary top-level `/help [query]` (maps to the `AuthMe` help command).
pub fn root_help_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        show_help(shared, inv.sender(), "authme", "");
        Ok(0)
    });
    let query = with_shared(
        arg("query", ArgType::GreedyString),
        shared,
        |shared, inv| {
            let query = inv.string("query").unwrap_or_default();
            show_help(shared, inv.sender(), "authme", query.trim());
            Ok(0)
        },
    );
    root.then(query)
}

/// `/authme help [query]`.
pub fn authme_help_tree(label: &str, shared: &Arc<Shared>) -> Cmd {
    let root = with_shared(literal(label), shared, |shared, inv| {
        show_help(shared, inv.sender(), "authme", "");
        Ok(0)
    });
    let query = with_shared(
        arg("query", ArgType::GreedyString),
        shared,
        |shared, inv| {
            let query = inv.string("query").unwrap_or_default();
            show_help(shared, inv.sender(), "authme", query.trim());
            Ok(0)
        },
    );
    root.then(query)
}

/// Helper for showing `/authme` with no arguments.
pub fn show_authme_root(sender: Sender) {
    runtime::reply_lines(
        sender,
        &[
            Text::mini("<green>This server is running AuthMeReloaded v1.0.0!"),
            Text::mini("<yellow>Use the command <gold>/authme help<yellow> to view help."),
            Text::mini("<yellow>Use the command <gold>/authme about<yellow> to view about."),
        ],
    );
}

/// Helper used by tests and command registration to resolve a top-level label.
pub fn resolve_top_level(token: &str) -> Option<&'static HelpInfo> {
    find_top_level(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_aliases_and_children() {
        assert_eq!(
            find_child("authme", "reg").map(|info| info.path),
            Some("authme.register")
        );
        assert_eq!(
            find_child("authme", "PURGE").map(|info| info.path),
            Some("authme.purge")
        );
        assert_eq!(
            find_child("authme", "about").map(|info| info.path),
            Some("authme.version")
        );
        assert_eq!(find_top_level("log").map(|info| info.path), Some("login"));
        assert_eq!(find_top_level("?").map(|info| info.path), Some("help"));
    }

    #[test]
    fn similarity_matches_authme_threshold() {
        assert!(difference("registr", "register") <= 0.75);
        assert_eq!(difference("register", "register"), 0.0);
        assert!(difference("zzzzzzzz", "register") > 0.75);
        let (child, score) = closest_child("authme", "forcelog").expect("close match");
        assert_eq!(child.path, "authme.forcelogin");
        assert!(score <= 0.75);
    }

    #[test]
    fn syntax_escapes_argument_angles() {
        let info = find_path("authme.register").expect("registered");
        let text = syntax(info, None);
        assert!(text.contains("\\<player\\>"));
        assert!(text.contains("\\<password\\>"));
        assert!(text.contains("/<yellow>authme"));
    }

    #[test]
    fn help_command_path_for_subcommands() {
        let info = find_path("authme.register").expect("registered");
        assert_eq!(help_command_for(info), "authme help register");
        let root = find_path("authme").expect("registered");
        assert_eq!(help_command_for(root), "authme help");
    }
}
