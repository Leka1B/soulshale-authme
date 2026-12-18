//! Username and password validation (slice 1C).
//!
//! Pure checks mirroring `AuthMe` `ValidationService` and `OnJoinVerifier`, returning
//! the `AuthMe` message key (and placeholder arguments) for each rejection.

use std::net::IpAddr;

use regex::Regex;

use crate::settings::Settings;

/// An `AuthMe` message key with its placeholder arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub key: &'static str,
    pub args: Vec<String>,
}

impl Message {
    pub fn new(key: &'static str) -> Self {
        Self {
            key,
            args: Vec::new(),
        }
    }

    pub fn with_args<I, S>(key: &'static str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            key,
            args: args.into_iter().map(Into::into).collect(),
        }
    }
}

/// A validation failure, carrying the `AuthMe` message key and placeholders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationError {
    AlreadyLoggedIn,
    NotLoggedIn,
    NoPermission,
    InvalidNameLength,
    InvalidNameCharacters {
        pattern: String,
    },
    NotOwner,
    PasswordForbiddenCharacters {
        pattern: String,
    },
    PasswordIsUsername,
    PasswordWrongLength,
    PasswordUnsafe,
    PasswordMismatch,
    UsageRegister,
    RegistrationDisabled,
    NameAlreadyRegistered,
    MaxRegistrationExceeded {
        max: u32,
        count: usize,
        names: Vec<String>,
    },
}

impl ValidationError {
    /// The `AuthMe` message key from `messages_en.yml`.
    pub fn key(&self) -> &'static str {
        match self {
            Self::AlreadyLoggedIn => "error.logged_in",
            Self::NotLoggedIn => "error.not_logged_in",
            Self::NoPermission => "error.no_permission",
            Self::InvalidNameLength => "on_join_validation.name_length",
            Self::InvalidNameCharacters { .. } => "on_join_validation.characters_in_name",
            Self::NotOwner => "on_join_validation.not_owner_error",
            Self::PasswordForbiddenCharacters { .. } => "password.forbidden_characters",
            Self::PasswordIsUsername => "password.name_in_password",
            Self::PasswordWrongLength => "password.wrong_length",
            Self::PasswordUnsafe => "password.unsafe_password",
            Self::PasswordMismatch => "password.match_error",
            Self::UsageRegister => "registration.command_usage",
            Self::RegistrationDisabled => "registration.disabled",
            Self::NameAlreadyRegistered => "registration.name_taken",
            Self::MaxRegistrationExceeded { .. } => "error.max_registration",
        }
    }

    /// Placeholder arguments for the message key.
    pub fn args(&self) -> Vec<String> {
        match self {
            Self::InvalidNameCharacters { pattern }
            | Self::PasswordForbiddenCharacters { pattern } => vec![pattern.clone()],
            Self::MaxRegistrationExceeded { max, count, names } => {
                vec![max.to_string(), count.to_string(), names.join(", ")]
            }
            _ => Vec::new(),
        }
    }

    pub fn message(&self) -> Message {
        Message {
            key: self.key(),
            args: self.args(),
        }
    }
}

impl From<ValidationError> for Message {
    fn from(error: ValidationError) -> Self {
        error.message()
    }
}

/// Whether a regex matches the whole string, like Java's `Matcher.matches()`.
fn regex_full_match(pattern: &str, text: &str) -> bool {
    match Regex::new(pattern) {
        Ok(regex) => regex
            .find(text)
            .is_some_and(|found| found.start() == 0 && found.end() == text.len()),
        Err(_) => false,
    }
}

/// Replaces known placeholders in a single left-to-right pass.
///
/// Longer tags sharing a prefix must appear before shorter ones in `placeholders`.
pub fn replace_placeholders_once(input: &str, placeholders: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(ch) = rest.chars().next() {
        let mut matched = false;
        for (tag, value) in placeholders {
            if !tag.is_empty() && rest.starts_with(tag) {
                out.push_str(value);
                rest = &rest[tag.len()..];
                matched = true;
                break;
            }
        }
        if !matched {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

/// Whether `name` is in `restrictions.unrestricted_names`, case-insensitively.
pub fn is_unrestricted(settings: &Settings, name: &str) -> bool {
    let lower = name.to_lowercase();
    settings
        .restrictions
        .unrestricted_names
        .iter()
        .any(|entry| entry.to_lowercase() == lower)
}

/// Validates nickname length and allowed characters like `OnJoinVerifier.checkIsValidName`.
pub fn validate_username(settings: &Settings, name: &str) -> Result<(), ValidationError> {
    let length = name.chars().count();
    if length > settings.restrictions.max_nickname_length
        || length < settings.restrictions.min_nickname_length
    {
        return Err(ValidationError::InvalidNameLength);
    }
    let pattern = &settings.restrictions.allowed_nickname_characters;
    if !regex_full_match(pattern, name) {
        return Err(ValidationError::InvalidNameCharacters {
            pattern: pattern.clone(),
        });
    }
    Ok(())
}

fn restriction_pattern(rule: &str) -> String {
    match rule.strip_prefix("regex:") {
        Some(regex) => regex.to_owned(),
        None => rule.replace('*', "(.*)"),
    }
}

fn restriction_matches(rule: &str, ip: &str, hostname: Option<&str>) -> bool {
    let pattern = restriction_pattern(rule);
    if regex_full_match(&pattern, ip) {
        return true;
    }
    hostname.is_some_and(|host| {
        regex_full_match(&pattern, host) || regex_full_match(&pattern, &host.to_lowercase())
    })
}

/// Checks the `allowed_restricted_users` rules (`name;ip-or-regex`) for a player.
///
/// Returns `true` when the restricted-user feature is disabled, when the name has no
/// rule, or when one of the player's rules matches the IP or hostname.
pub fn fulfills_name_restrictions(
    settings: &Settings,
    name: &str,
    ip: &str,
    hostname: Option<&str>,
) -> bool {
    if !settings.restrictions.allow_restricted_user {
        return true;
    }
    let lower_name = name.to_lowercase();
    let mut has_rule = false;
    for entry in &settings.restrictions.allowed_restricted_users {
        let Some((entry_name, rule)) = entry.split_once(';') else {
            continue;
        };
        if entry_name.trim().to_lowercase() != lower_name {
            continue;
        }
        has_rule = true;
        if restriction_matches(rule.trim(), ip, hostname) {
            return true;
        }
    }
    !has_rule
}

/// Validates a password like `ValidationService.validatePassword`.
pub fn validate_password(
    settings: &Settings,
    password: &str,
    username: &str,
) -> Result<(), ValidationError> {
    let pass_low = password.to_lowercase();
    let pattern = &settings.restrictions.allowed_password_characters;
    if !regex_full_match(pattern, &pass_low) {
        return Err(ValidationError::PasswordForbiddenCharacters {
            pattern: pattern.clone(),
        });
    }
    if pass_low == username.to_lowercase() {
        return Err(ValidationError::PasswordIsUsername);
    }
    let length = password.chars().count();
    if length < settings.security.min_password_length
        || length > settings.security.max_password_length
    {
        return Err(ValidationError::PasswordWrongLength);
    }
    if settings
        .security
        .unsafe_passwords
        .iter()
        .any(|unsafe_pw| unsafe_pw.to_lowercase() == pass_low)
    {
        return Err(ValidationError::PasswordUnsafe);
    }
    Ok(())
}

/// Validates the `/register` second argument according to `registration.second_arg`.
///
/// Unsupported email forms are treated as `NONE` by `Settings::second_arg_behavior`.
pub fn validate_register_args(
    settings: &Settings,
    password: &str,
    confirmation: Option<&str>,
) -> Result<(), ValidationError> {
    match settings.second_arg_behavior() {
        crate::settings::SecondArg::Confirmation => {
            let Some(confirmation) = confirmation else {
                return Err(ValidationError::UsageRegister);
            };
            if confirmation == password {
                Ok(())
            } else {
                Err(ValidationError::PasswordMismatch)
            }
        }
        crate::settings::SecondArg::None
        | crate::settings::SecondArg::EmailOptional
        | crate::settings::SecondArg::EmailMandatory => Ok(()),
    }
}

/// Checks whether `/register` is available (enabled, PASSWORD type, supported hash).
pub fn validate_registration_enabled(settings: &Settings) -> Result<(), ValidationError> {
    if settings.registration_enabled() {
        Ok(())
    } else {
        Err(ValidationError::RegistrationDisabled)
    }
}

/// Checks a permission boolean, returning `error.no_permission` when denied.
pub fn require_permission(allowed: bool) -> Result<(), ValidationError> {
    if allowed {
        Ok(())
    } else {
        Err(ValidationError::NoPermission)
    }
}

/// Whether an IP address (or the literal `localhost`) is a loopback address.
pub fn is_loopback_address(address: &str) -> bool {
    let trimmed = address.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback(),
        Ok(IpAddr::V6(ip)) => ip.is_loopback(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_address("127.0.0.1"));
        assert!(is_loopback_address("127.8.9.10"));
        assert!(is_loopback_address("::1"));
        assert!(is_loopback_address("[::1]"));
        assert!(is_loopback_address("localhost"));
        assert!(!is_loopback_address("192.168.0.10"));
        assert!(!is_loopback_address("not-an-ip"));
    }
}
