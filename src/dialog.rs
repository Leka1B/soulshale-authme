//! Post-join login/register dialog and `PLAYER_CUSTOM_CLICK` payload parsing.
#![allow(
    clippy::format_push_string,
    clippy::collapsible_if,
    clippy::unnested_or_patterns,
    reason = "simple parser formatting"
)]

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use soulshale_plugin::prelude::*;
use soulshale_plugin::raw;

use crate::model::{DialogMode, PlayerId};
use crate::runtime::{self, Shared};
use crate::settings::Settings;

/// SDK custom action ids used by the post-join dialogs.
pub const LOGIN_ACTION: &str = "authme:login";
pub const REGISTER_ACTION: &str = "authme:register";

fn escape_snbt(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn dialog_text(shared: &Shared, player: PlayerId, key: &str, fallback: &str) -> String {
    let locale = runtime::locale_of(shared, Some(player));
    let catalog = shared
        .messages
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let text = catalog.plain_message(key, locale.as_deref(), &[]);
    if text.trim().is_empty() {
        fallback.to_owned()
    } else {
        text
    }
}

fn dialog_snbt(
    title: &str,
    body: Option<&str>,
    button_label: &str,
    action_id: &str,
    inputs: &[(&str, &str, usize)],
    stack_buttons: bool,
) -> String {
    let mut input_list = String::from("[");
    for (index, (key, label, max)) in inputs.iter().enumerate() {
        if index > 0 {
            input_list.push(',');
        }
        input_list.push_str(&format!(
            "{{type:\"minecraft:text\",key:{},label:{},max_length:{max}}}",
            escape_snbt(key),
            escape_snbt(label)
        ));
    }
    input_list.push(']');
    let button = format!(
        "{{label:{},action:{{type:\"minecraft:dynamic/custom\",id:{}}}}}",
        escape_snbt(button_label),
        escape_snbt(action_id)
    );
    let body_field = match body {
        Some(body) => format!(
            "body:[{{type:\"minecraft:plain_message\",contents:{}}}],",
            escape_snbt(body)
        ),
        None => String::new(),
    };
    let columns = if stack_buttons { 1 } else { 2 };
    format!(
        "{{type:\"minecraft:multi_action\",title:{title},{body_field}inputs:{input_list},can_close_with_escape:true,columns:{columns},actions:[{button}]}}",
        title = escape_snbt(title),
    )
}

fn show(
    shared: &Shared,
    ctx: &Ctx<'_>,
    player: PlayerId,
    mode: DialogMode,
    settings: &Settings,
) -> bool {
    let max_length = settings.security.max_password_length.max(1);
    let (title_key, body_key, password_key, button_key) = match mode {
        DialogMode::Login => (
            "dialog.login.title",
            "dialog.login.body",
            "dialog.login.password",
            "dialog.login.button",
        ),
        DialogMode::Register => (
            "dialog.register.title",
            "dialog.register.body",
            "dialog.register.password",
            "dialog.register.button",
        ),
    };
    let title = dialog_text(shared, player, title_key, "Login");
    let body = settings
        .registration
        .dialog_show_body
        .then(|| dialog_text(shared, player, body_key, ""));
    let password_label = dialog_text(shared, player, password_key, "Password");
    let button_label = dialog_text(shared, player, button_key, "Login");
    let needs_confirm = mode == DialogMode::Register
        && settings.registration.second_arg == crate::settings::SecondArg::Confirmation;
    let confirm_label = needs_confirm.then(|| {
        dialog_text(
            shared,
            player,
            "dialog.register.confirm_password",
            "Confirm password",
        )
    });
    let (action, inputs): (&str, Vec<(&str, &str, usize)>) = match mode {
        DialogMode::Login => (
            LOGIN_ACTION,
            vec![("password", password_label.as_str(), max_length)],
        ),
        DialogMode::Register => {
            let mut inputs = vec![("password", password_label.as_str(), max_length)];
            if let Some(label) = confirm_label.as_deref() {
                inputs.push(("confirm", label, max_length));
            }
            (REGISTER_ACTION, inputs)
        }
    };
    let snbt = dialog_snbt(
        &title,
        body.as_deref(),
        &button_label,
        action,
        &inputs,
        settings.registration.dialog_stack_buttons_vertically,
    );
    match raw::players::show_dialog(ctx, player.uuid(), &snbt) {
        Ok(()) => {
            let mut online = shared
                .online
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(state) = online.get_mut(&player) {
                state.dialog = Some(mode);
            }
            true
        }
        Err(error) => {
            if !shared.dialog_error_logged.swap(true, Ordering::SeqCst) {
                soulshale_plugin::raw::log(
                    soulshale_plugin::abi::log_level::WARN,
                    &format!(
                        "authme: show_dialog failed ({error:?}); falling back to chat prompts"
                    ),
                );
            }
            false
        }
    }
}

/// Shows the login or register dialog; returns false when chat fallback should be used.
pub fn show_post_join_dialog(
    shared: &std::sync::Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    mode: DialogMode,
) -> bool {
    let settings = shared
        .settings
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if !settings.registration.post_join_dialog {
        return false;
    }
    show(shared, ctx, player, mode, &settings)
}

/// Clears any open dialog and dialog state for a player.
pub fn clear(shared: &Shared, ctx: &Ctx<'_>, player: PlayerId) {
    let had = {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        online
            .get_mut(&player)
            .is_some_and(|state| state.dialog.take().is_some())
    };
    if had || Player::new(player.uuid()).info().is_ok() {
        let _ = raw::players::clear_dialog(ctx, player.uuid());
    }
}

/// Handles a `PLAYER_CUSTOM_CLICK`: parses the payload SNBT and runs login/register.
pub fn handle_custom_click(
    shared: &std::sync::Arc<Shared>,
    ctx: &Ctx<'_>,
    player: PlayerId,
    id: &str,
    payload: &str,
) {
    let mode = if id.eq_ignore_ascii_case(LOGIN_ACTION) || id.ends_with(":login") {
        DialogMode::Login
    } else if id.eq_ignore_ascii_case(REGISTER_ACTION) || id.ends_with(":register") {
        DialogMode::Register
    } else {
        return;
    };
    let authenticated = {
        let online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(state) = online.get(&player) else {
            return;
        };
        if state.dialog != Some(mode) {
            return;
        }
        state.authenticated
    };
    _ = ctx;
    if authenticated {
        return;
    }
    let Ok(fields) = parse_snbt_compound(payload) else {
        let path = match mode {
            DialogMode::Login => "login.login_request",
            DialogMode::Register => "registration.register_request",
        };
        runtime::send_message(shared, player, path, &[]);
        return;
    };
    let password = fields
        .get("password")
        .or_else(|| fields.get("pw"))
        .cloned()
        .unwrap_or_default();
    if password.is_empty() {
        let path = match mode {
            DialogMode::Login => "login.login_request",
            DialogMode::Register => "registration.register_request",
        };
        runtime::send_message(shared, player, path, &[]);
        return;
    }
    {
        let mut online = shared
            .online
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = online.get_mut(&player) {
            state.dialog = None;
        }
    }
    match mode {
        DialogMode::Login => runtime::submit_login(shared, player, password),
        DialogMode::Register => {
            let confirm = fields.get("confirm").cloned();
            runtime::submit_register(shared, player, password, confirm);
        }
    }
}

/// Parses a top-level SNBT compound into `key -> plain value`.
///
/// Supports quoted and unquoted keys and values, escapes, numbers/booleans (as text) and
/// skips nested compounds/lists for keys we do not need.
pub fn parse_snbt_compound(text: &str) -> Result<HashMap<String, String>, String> {
    let mut chars = text.trim().chars().peekable();
    while chars.peek().is_some_and(|c| c.is_whitespace()) {
        chars.next();
    }
    if chars.next() != Some('{') {
        return Err("SNBT payload is not a compound".to_owned());
    }
    let mut out = HashMap::new();
    loop {
        skip_ws(&mut chars);
        match chars.peek() {
            Some('}') => return Ok(out),
            None => return Err("unterminated compound".to_owned()),
            Some(',') => {
                chars.next();
                continue;
            }
            _ => {}
        }
        let key = read_token(&mut chars)?;
        skip_ws(&mut chars);
        if chars.next() != Some(':') {
            return Err("expected ':'".to_owned());
        }
        skip_ws(&mut chars);
        let value = match chars.peek() {
            Some('{') | Some('[') => {
                skip_nested(&mut chars)?;
                String::new()
            }
            Some('"') | Some('\'') => read_quoted(&mut chars)?,
            _ => read_token(&mut chars)?,
        };
        out.insert(key, value);
        skip_ws(&mut chars);
        match chars.peek() {
            Some(',') => {
                chars.next();
            }
            Some('}') => return Ok(out),
            None => return Err("unterminated compound".to_owned()),
            Some(_) => return Err("unexpected character".to_owned()),
        }
    }
}

fn skip_ws(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars.peek().is_some_and(|c| c.is_whitespace()) {
        chars.next();
    }
}

fn read_quoted(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<String, String> {
    let Some(quote @ ('"' | '\'')) = chars.next() else {
        return Err("expected quote".to_owned());
    };
    let mut out = String::new();
    loop {
        match chars.next() {
            None => return Err("unterminated string".to_owned()),
            Some(c) if c == quote => return Ok(out),
            Some('\\') => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => return Err("unterminated escape".to_owned()),
            },
            Some(c) => out.push(c),
        }
    }
}

fn read_token(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<String, String> {
    if matches!(chars.peek(), Some('"' | '\'')) {
        return read_quoted(chars);
    }
    let mut out = String::new();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() || matches!(c, ':' | ',' | '}' | '{' | '[' | ']') {
            break;
        }
        out.push(c);
        chars.next();
    }
    if out.is_empty() {
        return Err("empty token".to_owned());
    }
    Ok(out)
}

fn skip_nested(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<(), String> {
    let open = chars
        .next()
        .ok_or_else(|| "missing nested value".to_owned())?;
    let close = if open == '{' { '}' } else { ']' };
    let mut depth = 1usize;
    while depth > 0 {
        match chars.next() {
            None => return Err("unterminated nested value".to_owned()),
            Some('"') => loop {
                match chars.next() {
                    None => return Err("unterminated string".to_owned()),
                    Some('\\') => {
                        let _ = chars.next();
                    }
                    Some('"') => break,
                    Some(_) => {}
                }
            },
            Some(c) if c == open => depth += 1,
            Some(c) if c == close => depth -= 1,
            Some(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::Catalog;

    #[test]
    fn dialog_message_text_is_plain() {
        let catalog = Catalog::default();
        let title = catalog.plain_message("dialog.login.title", None, &[]);
        assert_eq!(title, "Login");
        assert!(!title.trim_start().starts_with('['));
        let body = catalog.plain_message("dialog.login.body", None, &[]);
        assert_eq!(body, "Please enter your password to continue.");
        let button = catalog.plain_message("dialog.register.button", None, &[]);
        assert_eq!(button, "Register");
    }

    #[test]
    fn parses_dialog_payload_compound() {
        let fields = parse_snbt_compound(r#"{password:"p@ss \"word\"",confirm:'p@ss \"word\"'}"#)
            .expect("parse");
        assert_eq!(
            fields.get("password").map(String::as_str),
            Some("p@ss \"word\"")
        );
        assert_eq!(
            fields.get("confirm").map(String::as_str),
            Some("p@ss \"word\"")
        );
        assert!(parse_snbt_compound("{password: 'unterminated}").is_err());
    }

    #[test]
    fn dialog_snbt_honors_body_layout_and_labels() {
        let full = dialog_snbt(
            "Login",
            Some("Please enter your password"),
            "Sign in",
            LOGIN_ACTION,
            &[("password", "Password", 64)],
            false,
        );
        assert!(full.contains("title:\"Login\""));
        assert!(full.contains(
            "body:[{type:\"minecraft:plain_message\",contents:\"Please enter your password\"}]"
        ));
        assert!(full.contains("label:\"Password\""));
        assert!(full.contains("label:\"Sign in\""));
        assert!(full.contains("id:\"authme:login\""));
        assert!(full.contains("max_length:64"));
        assert!(full.contains("columns:2"));

        let compact = dialog_snbt(
            "Register",
            None,
            "Create",
            REGISTER_ACTION,
            &[("password", "Password", 32), ("confirm", "Confirm", 32)],
            true,
        );
        assert!(!compact.contains("body:"));
        assert!(compact.contains("columns:1"));
        assert!(compact.contains("id:\"authme:register\""));
        assert!(compact.contains("\"confirm\""));
    }

    #[test]
    fn dialog_snbt_uses_dynamic_custom_and_body_list() {
        let snbt = dialog_snbt(
            "Title",
            Some("Body"),
            "Login",
            LOGIN_ACTION,
            &[("password", "Password", 30)],
            false,
        );
        assert!(snbt.contains("action:{type:\"minecraft:dynamic/custom\",id:\"authme:login\"}"));
        assert!(snbt.contains("body:[{type:\"minecraft:plain_message\",contents:\"Body\"}]"));
        let parsed = parse_snbt_compound("{password:\"x\"}").expect("payload parses");
        assert_eq!(parsed.get("password").map(String::as_str), Some("x"));
    }

    #[test]
    fn dialog_snbt_escapes_text_values() {
        let snbt = dialog_snbt(
            "A\"B\\C",
            Some("line1\nline2"),
            "Go",
            LOGIN_ACTION,
            &[],
            true,
        );
        assert!(snbt.contains("title:\"A\\\"B\\\\C\""));
        assert!(snbt.contains("contents:\"line1\\nline2\""));
        assert!(snbt.contains("inputs:[]"));
    }

    #[test]
    fn parses_numbers_and_nested_values() {
        let fields =
            parse_snbt_compound("{password: secret, confirm: \"secret\", extra: {a: 1}, n: 42}")
                .expect("parse");
        assert_eq!(fields.get("password").map(String::as_str), Some("secret"));
        assert_eq!(fields.get("confirm").map(String::as_str), Some("secret"));
        assert_eq!(fields.get("n").map(String::as_str), Some("42"));
        assert!(fields.contains_key("extra"));
        assert!(parse_snbt_compound("not snbt").is_err());
        assert!(parse_snbt_compound("{password:\"unterminated}").is_err());
    }
}
