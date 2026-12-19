//! Pure authentication transitions (slice 1C).
//!
//! Every function here is side-effect free: it takes settings, rows and facts and
//! returns a decision describing what the runtime should persist or send.

use crate::hash::{HashAlgorithm, HashError, VerifyOutcome};
use crate::model::{PlayerAuth, PlayerId, StoredLocation};
use crate::settings::Settings;
use crate::validation::{
    Message, ValidationError, fulfills_name_restrictions, is_loopback_address, is_unrestricted,
    replace_placeholders_once, validate_password, validate_register_args,
    validate_registration_enabled, validate_username,
};

/// One failed-login counter (`AuthMe` `TimedCounter` entry).
///
/// `since_ms` is the timestamp of the latest failed attempt; the count expires
/// `minutes_before_counter_reset` after it, matching `TimedCounter`'s sliding window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailureState {
    pub failures: u32,
    pub since_ms: i64,
}

fn minutes_to_ms(minutes: u64) -> i64 {
    i64::try_from(i128::from(minutes) * 60_000).unwrap_or(i64::MAX)
}

/// Non-expired failure count for a counter window.
pub fn failure_count(settings: &Settings, state: Option<FailureState>, now_ms: i64) -> u32 {
    let Some(state) = state else {
        return 0;
    };
    let expires = state.since_ms.saturating_add(minutes_to_ms(
        settings.security.tempban.minutes_before_counter_reset,
    ));
    if now_ms <= expires { state.failures } else { 0 }
}

/// Records one failed attempt, resetting the count when the window expired.
pub fn record_failure(
    settings: &Settings,
    state: Option<FailureState>,
    now_ms: i64,
) -> FailureState {
    FailureState {
        failures: failure_count(settings, state, now_ms).saturating_add(1),
        since_ms: now_ms,
    }
}

/// Whether an IP's tempban is still active at `now_ms`.
pub fn tempban_active(until_ms: Option<i64>, now_ms: i64) -> bool {
    until_ms.is_some_and(|until| until > now_ms)
}

/// Whether the IP has reached the tempban threshold.
pub fn should_tempban(settings: &Settings, state: Option<FailureState>, now_ms: i64) -> bool {
    settings.security.tempban.enable
        && failure_count(settings, state, now_ms) >= settings.security.tempban.max_login_tries
}

/// What the runtime should do after a wrong login password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginFailureAction {
    /// Tempban the IP (or run the configured custom command instead).
    Tempban {
        message: Message,
        expires_at_ms: i64,
        ban_ip: bool,
        kick: bool,
        custom_command: Option<String>,
    },
    /// `kick_on_wrong_password`: kick with `login.wrong_password`.
    Kick { message: Message },
    /// Keep the player in limbo and send `login.wrong_password`.
    Notify { message: Message },
}

fn tempban_action(
    settings: &Settings,
    player_name: &str,
    ip: &str,
    now_ms: i64,
) -> LoginFailureAction {
    let message = Message::new("error.tempban_max_logins");
    let expires_at_ms = now_ms.saturating_add(minutes_to_ms(
        settings.security.tempban.tempban_length_minutes,
    ));
    let custom = &settings.security.tempban.custom_command;
    if custom.is_empty() {
        LoginFailureAction::Tempban {
            message,
            expires_at_ms,
            ban_ip: true,
            kick: true,
            custom_command: None,
        }
    } else {
        let command = replace_placeholders_once(custom, &[("%player%", player_name), ("%ip%", ip)]);
        LoginFailureAction::Tempban {
            message,
            expires_at_ms,
            ban_ip: false,
            kick: false,
            custom_command: Some(command),
        }
    }
}

/// Inputs for a password login attempt.
#[derive(Clone, Debug, PartialEq)]
pub struct LoginRequest<'a> {
    /// Player name as reported by the server.
    pub name: &'a str,
    pub ip: &'a str,
    /// Whether the player is already authenticated in the online map.
    pub authenticated: bool,
    /// Stored account row, if it exists.
    pub auth: Option<&'a PlayerAuth>,
    /// Result of checking the password against configured and legacy hashes.
    pub verify_outcome: VerifyOutcome,
    pub allow_multiple_accounts: bool,
    /// Other online authenticated players sharing this IP (the player excluded).
    pub other_logged_in_on_ip: usize,
    pub failure_state: Option<FailureState>,
    /// False when the player left while the password was being checked.
    pub player_online: bool,
    pub now_ms: i64,
}

/// Post-login flags mirroring `ProcessSyncPlayerLogin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginEffects {
    /// `login.success`.
    pub message: Message,
    pub clear_failure_counter: bool,
    pub run_login_hooks: bool,
    pub run_first_login_hooks: bool,
    pub display_other_accounts: bool,
    pub clear_dialog: bool,
    pub restore_limbo: bool,
    pub save_first_login_quit_location: bool,
    pub teleport_on_login: bool,
    pub send_delayed_join_message: bool,
    pub remove_blindness: bool,
    pub send_welcome: bool,
}

/// Result of a successful login, including the row to persist.
#[derive(Clone, Debug, PartialEq)]
pub struct LoginSuccess {
    /// Row with `real_name`, `last_login`, `ip`, `logged` and `has_session` updated.
    pub auth: PlayerAuth,
    /// True when the account had never logged in before.
    pub first_login: bool,
    /// Whether `has_session` was granted (`sessions.enabled`).
    pub grant_session: bool,
    /// True when the password matched a legacy hash and must be rehashed.
    pub needs_rehash: bool,
    /// The legacy algorithm that matched, if any.
    pub legacy_algorithm: Option<HashAlgorithm>,
    pub effects: LoginEffects,
}

/// Outcome of `decide_login` / `complete_login`.
#[derive(Clone, Debug, PartialEq)]
pub enum LoginDecision {
    AlreadyAuthenticated {
        message: Message,
    },
    UnknownUser {
        message: Message,
        /// Runtime should restart the register prompt.
        pending_register: bool,
    },
    /// `AuthMe` sends `error.logged_in` and rejects the login (no kick).
    MaxLoginPerIpExceeded {
        message: Message,
    },
    /// The player is no longer online; nothing is written.
    Offline,
    WrongPassword {
        /// Counter state after this failed attempt.
        failure_state: FailureState,
        action: LoginFailureAction,
    },
    Success(Box<LoginSuccess>),
}

/// Completes a login for an existing row (password, session or forced login).
///
/// Writes nothing when `player_online` is false (plan 1.3.5).
pub fn complete_login(
    settings: &Settings,
    name: &str,
    ip: &str,
    auth: &PlayerAuth,
    now_ms: i64,
    player_online: bool,
) -> LoginDecision {
    if !player_online {
        return LoginDecision::Offline;
    }
    let first_login = auth.last_login.is_none();
    let mut updated = auth.clone();
    name.clone_into(&mut updated.real_name);
    updated.last_login = Some(now_ms);
    updated.ip = Some(ip.to_owned());
    updated.logged = true;
    updated.has_session = settings.sessions.enabled;
    let grant_session = settings.sessions.enabled;
    let effects = LoginEffects {
        message: Message::new("login.success"),
        clear_failure_counter: settings.security.tempban.enable,
        run_login_hooks: true,
        run_first_login_hooks: first_login,
        display_other_accounts: settings.restrictions.display_other_accounts,
        clear_dialog: true,
        restore_limbo: true,
        save_first_login_quit_location: first_login,
        teleport_on_login: true,
        send_delayed_join_message: settings.registration.delay_join_message,
        remove_blindness: settings.registration.apply_blind_effect,
        send_welcome: settings.registration.use_welcome_message,
    };
    LoginDecision::Success(Box::new(LoginSuccess {
        auth: updated,
        first_login,
        grant_session,
        needs_rehash: false,
        legacy_algorithm: None,
        effects,
    }))
}

/// Decides a password login attempt like `AsynchronousLogin`.
///
/// The failure counter is incremented before the password comparison (`AuthMe` order)
/// and cleared on success. Failed attempts never write `lastLogin`, `lastIp` or
/// `realName` (plan 1.3.5).
pub fn decide_login(settings: &Settings, request: &LoginRequest<'_>) -> LoginDecision {
    if request.authenticated {
        return LoginDecision::AlreadyAuthenticated {
            message: Message::new("error.logged_in"),
        };
    }
    let Some(auth) = request.auth else {
        return LoginDecision::UnknownUser {
            message: Message::new("error.unregistered_user"),
            pending_register: true,
        };
    };
    let max_login = settings.restrictions.max_login_per_ip;
    if max_login > 0
        && !request.allow_multiple_accounts
        && !is_loopback_address(request.ip)
        && request.other_logged_in_on_ip >= usize::try_from(max_login).unwrap_or(usize::MAX)
    {
        return LoginDecision::MaxLoginPerIpExceeded {
            message: Message::new("error.logged_in"),
        };
    }

    // AuthMe increments the counters before knowing whether the password is right.
    let next_failure = if settings.security.tempban.enable {
        record_failure(settings, request.failure_state, request.now_ms)
    } else {
        request.failure_state.unwrap_or_default()
    };

    match request.verify_outcome {
        VerifyOutcome::Current => complete_login(
            settings,
            request.name,
            request.ip,
            auth,
            request.now_ms,
            request.player_online,
        ),
        VerifyOutcome::Legacy(algo) => match complete_login(
            settings,
            request.name,
            request.ip,
            auth,
            request.now_ms,
            request.player_online,
        ) {
            LoginDecision::Success(mut success) => {
                success.needs_rehash = true;
                success.legacy_algorithm = Some(algo);
                LoginDecision::Success(success)
            }
            other => other,
        },
        VerifyOutcome::NoMatch => {
            let action = if should_tempban(settings, Some(next_failure), request.now_ms) {
                tempban_action(settings, request.name, request.ip, request.now_ms)
            } else if settings.restrictions.kick_on_wrong_password {
                LoginFailureAction::Kick {
                    message: Message::new("login.wrong_password"),
                }
            } else {
                LoginFailureAction::Notify {
                    message: Message::new("login.wrong_password"),
                }
            };
            LoginDecision::WrongPassword {
                failure_state: next_failure,
                action,
            }
        }
    }
}

/// Inputs for a `/register` attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterRequest<'a> {
    /// Player name as reported by the server.
    pub name: &'a str,
    pub ip: &'a str,
    pub player_id: Option<PlayerId>,
    pub authenticated: bool,
    pub already_registered: bool,
    /// Names of accounts counted for `max_reg_per_ip` (see `accounts_for_registration_ip`).
    pub accounts_on_ip: &'a [String],
    pub allow_multiple_accounts: bool,
    pub password: &'a str,
    pub confirmation: Option<&'a str>,
    pub player_online: bool,
    pub now_ms: i64,
}

/// What should happen after the new account row has been saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegisterAfter {
    /// Default: auto-login (`complete_login`), then send `login.success`.
    AutoLogin,
    /// `force_login_after_register`: stay in limbo, switch prompt to login.
    RequestLogin,
    /// `force_kick_after_register`: kick with `registration.success`, never auto-login.
    Kick { message: Message },
}

/// Result of a successful registration.
#[derive(Clone, Debug, PartialEq)]
pub struct RegisterSuccess {
    /// New row to persist with `saveAuth`.
    pub auth: PlayerAuth,
    pub after: RegisterAfter,
    pub run_register_hooks: bool,
    /// `registration.success`.
    pub message: Message,
}

/// Outcome of `decide_register`.
#[derive(Clone, Debug, PartialEq)]
pub enum RegisterDecision {
    AlreadyAuthenticated { message: Message },
    RegistrationDisabled { message: Message },
    AlreadyRegistered { message: Message },
    MaxRegPerIpExceeded { message: Message },
    Invalid { error: ValidationError },
    Offline,
    HashFailed { message: String },
    Success(Box<RegisterSuccess>),
}

/// IP counted by `max_reg_per_ip`: registration IP when present, else last IP (plan 1.3.2).
pub fn registration_throttle_ip(auth: &PlayerAuth) -> Option<&str> {
    auth.reg_ip.as_deref().or(auth.ip.as_deref())
}

/// Whether `max_reg_per_ip` blocks another account for `ip`.
pub fn registration_ip_limit_exceeded(
    settings: &Settings,
    allow_multiple_accounts: bool,
    ip: &str,
    accounts_on_ip: &[String],
) -> bool {
    let max_reg = settings.restrictions.max_reg_per_ip;
    max_reg > 0
        && !allow_multiple_accounts
        && !is_loopback_address(ip)
        && accounts_on_ip.len() >= usize::try_from(max_reg).unwrap_or(usize::MAX)
}

/// Account names that count against `max_reg_per_ip` for `ip`.
pub fn accounts_for_registration_ip(ip: &str, auths: &[PlayerAuth]) -> Vec<String> {
    auths
        .iter()
        .filter(|auth| registration_throttle_ip(auth) == Some(ip))
        .map(|auth| auth.username.clone())
        .collect()
}

/// Decides a `/register` attempt like `RegisterCommand` + `AsyncRegister`.
///
/// `hash_password` is called only after all checks pass, with the password and the
/// lowercase account name. When `force_kick_after_register` is set, `after` is `Kick`
/// and never `AutoLogin` (plan 1.3.4).
pub fn decide_register<F>(
    settings: &Settings,
    request: &RegisterRequest<'_>,
    hash_password: F,
) -> RegisterDecision
where
    F: FnOnce(&str, &str) -> Result<(String, Option<String>), HashError>,
{
    if let Err(error) = validate_register_args(settings, request.password, request.confirmation) {
        return RegisterDecision::Invalid { error };
    }
    if request.authenticated {
        return RegisterDecision::AlreadyAuthenticated {
            message: Message::new("error.logged_in"),
        };
    }
    if let Err(error) = validate_registration_enabled(settings) {
        return RegisterDecision::RegistrationDisabled {
            message: error.message(),
        };
    }
    if request.already_registered {
        return RegisterDecision::AlreadyRegistered {
            message: Message::new("registration.name_taken"),
        };
    }
    if registration_ip_limit_exceeded(
        settings,
        request.allow_multiple_accounts,
        request.ip,
        request.accounts_on_ip,
    ) {
        let error = ValidationError::MaxRegistrationExceeded {
            max: settings.restrictions.max_reg_per_ip,
            count: request.accounts_on_ip.len(),
            names: request.accounts_on_ip.to_vec(),
        };
        return RegisterDecision::MaxRegPerIpExceeded {
            message: error.message(),
        };
    }
    if let Err(error) = validate_password(settings, request.password, request.name) {
        return RegisterDecision::Invalid { error };
    }
    if !request.player_online {
        return RegisterDecision::Offline;
    }

    let lower_name = request.name.to_lowercase();
    let (hash, salt) = match hash_password(request.password, &lower_name) {
        Ok(hashed) => hashed,
        Err(error) => {
            return RegisterDecision::HashFailed {
                message: error.to_string(),
            };
        }
    };
    let auth = PlayerAuth {
        id: 0,
        username: lower_name,
        real_name: request.name.to_owned(),
        password: hash,
        salt,
        ip: None,
        last_login: None,
        reg_date: request.now_ms,
        reg_ip: Some(request.ip.to_owned()),
        location: StoredLocation::default(),
        email: None,
        logged: false,
        has_session: false,
        totp: None,
        player_uuid: request.player_id,
        premium_uuid: None,
    };
    let success_message = Message::new("registration.success");
    let after = if settings.registration.force_kick_after_register {
        RegisterAfter::Kick {
            message: success_message.clone(),
        }
    } else if settings.registration.force_login_after_register {
        RegisterAfter::RequestLogin
    } else {
        RegisterAfter::AutoLogin
    };
    let run_register_hooks = !matches!(after, RegisterAfter::Kick { .. });
    RegisterDecision::Success(Box::new(RegisterSuccess {
        auth,
        after,
        run_register_hooks,
        message: success_message,
    }))
}

/// Outcome of changing a password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangePasswordDecision {
    NotLoggedIn {
        message: Message,
    },
    InvalidNewPassword {
        error: ValidationError,
    },
    WrongPassword {
        message: Message,
    },
    HashFailed {
        message: String,
    },
    Updated {
        hash: String,
        salt: Option<String>,
        message: Message,
    },
}

/// Decides `/changepassword`: authenticated, valid new password, old password match.
pub fn decide_change_password<F>(
    settings: &Settings,
    authenticated: bool,
    old_password_matches: bool,
    username: &str,
    new_password: &str,
    hash_password: F,
) -> ChangePasswordDecision
where
    F: FnOnce(&str, &str) -> Result<(String, Option<String>), HashError>,
{
    if !authenticated {
        return ChangePasswordDecision::NotLoggedIn {
            message: ValidationError::NotLoggedIn.message(),
        };
    }
    let lower_name = username.to_lowercase();
    if let Err(error) = validate_password(settings, new_password, &lower_name) {
        return ChangePasswordDecision::InvalidNewPassword { error };
    }
    if !old_password_matches {
        return ChangePasswordDecision::WrongPassword {
            message: Message::new("login.wrong_password"),
        };
    }
    match hash_password(new_password, &lower_name) {
        Ok((hash, salt)) => ChangePasswordDecision::Updated {
            hash,
            salt,
            message: Message::new("misc.password_changed"),
        },
        Err(error) => ChangePasswordDecision::HashFailed {
            message: error.to_string(),
        },
    }
}

/// Effects of a successful `/unregister`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnregisterEffects {
    /// `unregister.success`.
    pub message: Message,
    pub run_unregister_hooks: bool,
    /// `registration.force`: put the player back into limbo.
    pub apply_limbo: bool,
    pub teleport_on_join: bool,
    pub apply_blind_effect: bool,
}

/// Outcome of `/unregister`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnregisterDecision {
    NotLoggedIn { message: Message },
    WrongPassword { message: Message },
    Unregistered(UnregisterEffects),
}

/// Decides `/unregister` for an online player.
pub fn decide_unregister(
    settings: &Settings,
    authenticated: bool,
    password_matches: bool,
) -> UnregisterDecision {
    if !authenticated {
        return UnregisterDecision::NotLoggedIn {
            message: ValidationError::NotLoggedIn.message(),
        };
    }
    if !password_matches {
        return UnregisterDecision::WrongPassword {
            message: Message::new("login.wrong_password"),
        };
    }
    let force = settings.registration.force;
    UnregisterDecision::Unregistered(UnregisterEffects {
        message: Message::new("unregister.success"),
        run_unregister_hooks: true,
        apply_limbo: force,
        teleport_on_join: force,
        apply_blind_effect: force && settings.registration.apply_blind_effect,
    })
}

/// Effects of a successful `/logout`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogoutEffects {
    /// `misc.logout`.
    pub message: Message,
    pub save_quit_location: bool,
    /// Update the session row, clear `isLogged` and revoke `hasSession`.
    pub update_session: bool,
    pub run_logout_hooks: bool,
    pub restore_limbo: bool,
    pub teleport_on_join: bool,
    pub apply_blind_effect: bool,
    pub clear_dialog: bool,
}

/// Outcome of `/logout`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogoutDecision {
    NotLoggedIn { message: Message },
    LoggedOut(LogoutEffects),
}

/// Decides `/logout`. Sessions are always revoked by logout.
pub fn decide_logout(settings: &Settings, authenticated: bool) -> LogoutDecision {
    if !authenticated {
        return LogoutDecision::NotLoggedIn {
            message: ValidationError::NotLoggedIn.message(),
        };
    }
    LogoutDecision::LoggedOut(LogoutEffects {
        message: Message::new("misc.logout"),
        save_quit_location: settings.restrictions.save_quit_location,
        update_session: true,
        run_logout_hooks: true,
        restore_limbo: true,
        teleport_on_join: true,
        apply_blind_effect: settings.registration.apply_blind_effect,
        clear_dialog: true,
    })
}

/// Inputs for the `PLAYER_PRE_LOGIN` checks.
#[derive(Clone, Debug, PartialEq)]
pub struct PreLoginRequest<'a> {
    pub name: &'a str,
    pub ip: &'a str,
    pub hostname: Option<&'a str>,
    pub auth: Option<&'a PlayerAuth>,
    /// Another online player has the same lowercase name with a different UUID.
    pub online_same_name_other_uuid: bool,
    pub tempbanned: bool,
}

/// Successful pre-login checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreLoginAllowed {
    /// Name is in `unrestricted_names`; all `AuthMe` checks were skipped.
    pub unrestricted: bool,
    pub registered: bool,
    /// `prevent_other_case` found a blank/`Player` real name that must be updated.
    pub update_real_name: bool,
}

/// Outcome of the pre-login checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreLoginDecision {
    Allowed(PreLoginAllowed),
    Kick { message: Message, ban_ip: bool },
}

/// Decides the `PLAYER_PRE_LOGIN` checks (plan 2.1 item 1).
pub fn decide_pre_login(settings: &Settings, request: &PreLoginRequest<'_>) -> PreLoginDecision {
    if is_unrestricted(settings, request.name) {
        return PreLoginDecision::Allowed(PreLoginAllowed {
            unrestricted: true,
            registered: request.auth.is_some(),
            update_real_name: false,
        });
    }
    if request.tempbanned {
        return PreLoginDecision::Kick {
            message: Message::new("error.tempban_max_logins"),
            ban_ip: false,
        };
    }
    if let Err(error) = validate_username(settings, request.name) {
        return PreLoginDecision::Kick {
            message: error.message(),
            ban_ip: false,
        };
    }
    if !fulfills_name_restrictions(settings, request.name, request.ip, request.hostname) {
        return PreLoginDecision::Kick {
            message: Message::new("on_join_validation.not_owner_error"),
            ban_ip: settings.restrictions.ban_unsafed_ip,
        };
    }
    if request.auth.is_none() && settings.restrictions.kick_non_registered {
        return PreLoginDecision::Kick {
            message: Message::new("registration.reg_only"),
            ban_ip: false,
        };
    }
    let mut update_real_name = false;
    if let Some(auth) = request.auth
        && settings.registration.prevent_other_case
    {
        let real_name = auth.real_name.trim();
        if real_name.is_empty() || real_name == "Player" {
            update_real_name = true;
        } else if auth.real_name != request.name {
            return PreLoginDecision::Kick {
                message: Message::with_args(
                    "on_join_validation.invalid_name_case",
                    [auth.real_name.clone(), request.name.to_owned()],
                ),
                ban_ip: false,
            };
        }
    }
    if settings.restrictions.force_single_session && request.online_same_name_other_uuid {
        return PreLoginDecision::Kick {
            message: Message::new("on_join_validation.same_nick_online"),
            ban_ip: false,
        };
    }
    PreLoginDecision::Allowed(PreLoginAllowed {
        unrestricted: false,
        registered: request.auth.is_some(),
        update_real_name,
    })
}

/// Inputs for the `PLAYER_JOIN` checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRequest<'a> {
    pub name: &'a str,
    pub ip: &'a str,
    pub registered: bool,
    /// Other online players sharing this IP (the joining player excluded).
    pub others_on_ip: usize,
    pub allow_multiple_accounts: bool,
    pub game_mode_survival: bool,
    pub bypass_force_survival: bool,
}

/// Outcome of the join checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinDecision {
    /// Unrestricted name: skip limbo and all `AuthMe` join handling.
    Unrestricted,
    Kick {
        message: Message,
    },
    /// Existing account: check session first, otherwise start login limbo.
    RequireLogin {
        set_survival: bool,
    },
    /// New account with `registration.force = true`: start register limbo.
    RequireRegister {
        set_survival: bool,
        registration_open: bool,
    },
    /// New account with `registration.force = false`: no limbo, no prompt.
    OptionalRegistration {
        set_survival: bool,
    },
}

/// Decides the `PLAYER_JOIN` checks (plan 2.1 item 2).
pub fn decide_join(settings: &Settings, request: &JoinRequest<'_>) -> JoinDecision {
    if is_unrestricted(settings, request.name) {
        return JoinDecision::Unrestricted;
    }
    let set_survival = settings.restrictions.force_survival_mode
        && !request.game_mode_survival
        && !request.bypass_force_survival;
    let max_join = settings.restrictions.max_join_per_ip;
    if max_join > 0
        && !request.allow_multiple_accounts
        && !is_loopback_address(request.ip)
        && request.others_on_ip >= usize::try_from(max_join).unwrap_or(usize::MAX)
    {
        return JoinDecision::Kick {
            message: Message::new("on_join_validation.same_ip_online"),
        };
    }
    if request.registered {
        JoinDecision::RequireLogin { set_survival }
    } else if settings.registration.force {
        JoinDecision::RequireRegister {
            set_survival,
            registration_open: settings.registration_enabled(),
        }
    } else {
        JoinDecision::OptionalRegistration { set_survival }
    }
}

/// Whether protection restrictions apply to a player (plan 2.2).
pub fn should_protect(
    settings: &Settings,
    name: &str,
    authenticated: bool,
    registered: bool,
) -> bool {
    !authenticated
        && !is_unrestricted(settings, name)
        && (settings.registration.force || registered)
}

/// Inputs for the command protection decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandCheck<'a> {
    /// Full command line, with or without the leading slash.
    pub command: &'a str,
    /// Result of `should_protect` for the player.
    pub protected: bool,
    pub authenticated: bool,
    /// Player has `authme.player.protection.quickcommandsprotection`.
    pub quick_command_protection: bool,
    pub joined_at_ms: i64,
    pub now_ms: i64,
}

/// Outcome of the command protection decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandDecision {
    Allow,
    /// Inside the quick-command grace window: kick with `on_join_validation.quick_command`.
    Kick {
        message: Message,
    },
    /// Cancel and send `error.denied_command`.
    Deny {
        message: Message,
    },
}

/// Whether a command is allowed regarding the quick-command window.
///
/// Players with `authme.player.protection.quickcommandsprotection` are blocked (kicked)
/// during the first `deny_before_ms` milliseconds after joining.
pub fn quick_command_allowed(
    joined_at_ms: i64,
    now_ms: i64,
    deny_before_ms: u64,
    has_quick_command_protection: bool,
) -> bool {
    if !has_quick_command_protection || deny_before_ms == 0 {
        return true;
    }
    now_ms.saturating_sub(joined_at_ms) >= i64::try_from(deny_before_ms).unwrap_or(i64::MAX)
}

/// A command's first token, lowercased, without a leading slash.
pub fn command_root(input: &str) -> String {
    input
        .trim()
        .trim_start_matches('/')
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Whether a command is allowed by `allow_commands` or the `use_essentials_motd` hook.
pub fn command_in_allowlist(settings: &Settings, root: &str) -> bool {
    if settings.restrictions.allow_commands.iter().any(|allowed| {
        allowed
            .trim()
            .trim_start_matches('/')
            .eq_ignore_ascii_case(root)
    }) {
        return true;
    }
    settings.hooks.use_essentials_motd && root.eq_ignore_ascii_case("motd")
}

/// Decides a protected player's command.
///
/// Quick-command protection applies only to unauthenticated protected players
/// (plan 1.3.3), never to players who are already authenticated.
pub fn decide_command(settings: &Settings, check: &CommandCheck<'_>) -> CommandDecision {
    let token = command_root(check.command);
    let allowed = command_in_allowlist(settings, &token);
    if allowed || check.authenticated || !check.protected {
        return CommandDecision::Allow;
    }
    if check.quick_command_protection
        && !quick_command_allowed(
            check.joined_at_ms,
            check.now_ms,
            settings.protection.quick_commands.deny_before_ms,
            true,
        )
    {
        return CommandDecision::Kick {
            message: Message::new("on_join_validation.quick_command"),
        };
    }
    CommandDecision::Deny {
        message: Message::new("error.denied_command"),
    }
}
