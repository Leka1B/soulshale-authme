//! Behaviour tests for the pure auth-core slice (validation, sessions, transitions,
//! teleport policy, limbo restore, hooks).

use soulshale_authmereloaded::auth::{
    ChangePasswordDecision, CommandCheck, CommandDecision, FailureState, JoinDecision, JoinRequest,
    LoginDecision, LoginFailureAction, LoginRequest, LogoutDecision, PreLoginDecision,
    PreLoginRequest, RegisterAfter, RegisterDecision, RegisterRequest, UnregisterDecision,
    accounts_for_registration_ip, command_in_allowlist, command_root, complete_login,
    decide_change_password, decide_command, decide_join, decide_login, decide_logout,
    decide_pre_login, decide_register, decide_unregister, failure_count, quick_command_allowed,
    record_failure, registration_ip_limit_exceeded, registration_throttle_ip, should_protect,
    should_tempban, tempban_active,
};
use soulshale_authmereloaded::hash::{HashAlgorithm, HashError, VerifyOutcome};
use soulshale_authmereloaded::model::{Limbo, PlayerAuth, PlayerId, StoredLocation};
use soulshale_authmereloaded::session::{
    SessionCheck, check_session, session_message, should_clear_session_flags,
    should_resume_session, valid_session_message,
};
use soulshale_authmereloaded::settings::{
    AllowFlightRestore, HookEntry, HookSpec, SecondArg, Settings, SpeedRestore,
};
use soulshale_authmereloaded::teleport_policy::{
    DEFAULT_FLY_SPEED, DEFAULT_WALK_SPEED, FirstSpawnRequest, HookContext, HookExecutor,
    LoginRestoreContext, QuitLocationRequest, TeleportDecision, decide_first_spawn,
    decide_join_teleport, decide_login_teleport, evaluate_hooks, merge_limbo, parse_spawn_priority,
    quit_location_to_save, restore_limbo,
};
use soulshale_authmereloaded::validation::{
    ValidationError, fulfills_name_restrictions, is_loopback_address, is_unrestricted,
    replace_placeholders_once, validate_password, validate_register_args,
    validate_registration_enabled, validate_username,
};

fn settings() -> Settings {
    Settings::default()
}

fn row(name: &str) -> PlayerAuth {
    PlayerAuth {
        id: 1,
        username: name.to_lowercase(),
        real_name: name.to_owned(),
        password: "hash".to_owned(),
        salt: None,
        ip: Some("10.0.0.1".to_owned()),
        last_login: None,
        reg_date: 100,
        reg_ip: Some("10.0.0.1".to_owned()),
        location: StoredLocation::default(),
        email: None,
        logged: false,
        has_session: false,
        totp: None,
        player_uuid: Some(PlayerId::default()),
        premium_uuid: None,
    }
}

fn location(x: f64, y: f64, z: f64, world: &str) -> StoredLocation {
    StoredLocation {
        x,
        y,
        z,
        world: world.to_owned(),
        ..StoredLocation::default()
    }
}

fn login_request(auth: Option<&PlayerAuth>) -> LoginRequest<'_> {
    LoginRequest {
        name: "Alice",
        ip: "10.0.0.5",
        authenticated: false,
        auth,
        verify_outcome: VerifyOutcome::Current,
        allow_multiple_accounts: false,
        other_logged_in_on_ip: 0,
        failure_state: None,
        player_online: true,
        now_ms: 1_000_000,
    }
}

fn register_request(accounts_on_ip: &[String]) -> RegisterRequest<'_> {
    RegisterRequest {
        name: "Alice",
        ip: "10.0.0.5",
        player_id: Some(PlayerId::default()),
        authenticated: false,
        already_registered: false,
        accounts_on_ip,
        allow_multiple_accounts: false,
        password: "Secret123",
        confirmation: Some("Secret123"),
        player_online: true,
        now_ms: 2_000_000,
    }
}

// ---------------------------------------------------------------- validation

#[test]
fn username_validation_bounds_and_characters() {
    let s = settings();
    assert!(validate_username(&s, "Alice_1").is_ok());
    assert_eq!(
        validate_username(&s, "ab"),
        Err(ValidationError::InvalidNameLength)
    );
    assert_eq!(
        validate_username(&s, &"a".repeat(17)),
        Err(ValidationError::InvalidNameLength)
    );
    assert_eq!(
        validate_username(&s, "bad-name"),
        Err(ValidationError::InvalidNameCharacters {
            pattern: "[a-zA-Z0-9_]*".to_owned()
        })
    );
    assert_eq!(
        validate_username(&s, "ümlaut"),
        Err(ValidationError::InvalidNameCharacters {
            pattern: "[a-zA-Z0-9_]*".to_owned()
        })
    );
    assert_eq!(
        ValidationError::InvalidNameLength.key(),
        "on_join_validation.name_length"
    );
    assert_eq!(
        ValidationError::InvalidNameCharacters {
            pattern: "x".to_owned()
        }
        .message()
        .args,
        vec!["x".to_owned()]
    );
}

#[test]
fn unrestricted_names_are_case_insensitive() {
    let mut s = settings();
    s.restrictions.unrestricted_names = vec!["Notch".to_owned()];
    assert!(is_unrestricted(&s, "notch"));
    assert!(is_unrestricted(&s, "NOTCH"));
    assert!(!is_unrestricted(&s, "alice"));
}

#[test]
fn password_validation_matches_authme_rules() {
    let s = settings();
    assert!(validate_password(&s, "Hello123", "Alice").is_ok());
    assert_eq!(
        validate_password(&s, "abc def", "Alice"),
        Err(ValidationError::PasswordForbiddenCharacters {
            pattern: "[!-~]*".to_owned()
        })
    );
    assert_eq!(
        validate_password(&s, "aLiCe", "Alice"),
        Err(ValidationError::PasswordIsUsername)
    );
    assert_eq!(
        validate_password(&s, "abcd", "Alice"),
        Err(ValidationError::PasswordWrongLength)
    );
    assert_eq!(
        validate_password(&s, &"a".repeat(31), "Alice"),
        Err(ValidationError::PasswordWrongLength)
    );
    assert_eq!(
        validate_password(&s, "PaSsWoRd", "Alice"),
        Err(ValidationError::PasswordUnsafe)
    );
    assert_eq!(
        ValidationError::PasswordUnsafe.key(),
        "password.unsafe_password"
    );
    assert_eq!(
        ValidationError::PasswordMismatch.key(),
        "password.match_error"
    );
    assert_eq!(
        ValidationError::PasswordIsUsername.key(),
        "password.name_in_password"
    );
    assert_eq!(
        ValidationError::PasswordForbiddenCharacters {
            pattern: "[!-~]*".to_owned()
        }
        .key(),
        "password.forbidden_characters"
    );
}

#[test]
fn register_arguments_none_vs_confirmation() {
    let mut s = settings();
    assert!(validate_register_args(&s, "Secret123", Some("Secret123")).is_ok());
    assert_eq!(
        validate_register_args(&s, "Secret123", None),
        Err(ValidationError::UsageRegister)
    );
    assert_eq!(
        validate_register_args(&s, "Secret123", Some("other")),
        Err(ValidationError::PasswordMismatch)
    );

    s.registration.second_arg = SecondArg::None;
    assert!(validate_register_args(&s, "Secret123", None).is_ok());
    assert!(validate_register_args(&s, "Secret123", Some("anything")).is_ok());

    // Unsupported email forms behave as NONE.
    s.registration.second_arg = SecondArg::EmailOptional;
    assert!(validate_register_args(&s, "Secret123", None).is_ok());
    s.registration.second_arg = SecondArg::EmailMandatory;
    assert!(validate_register_args(&s, "Secret123", None).is_ok());
}

#[test]
fn registration_enabled_requires_password_type() {
    let s = settings();
    assert!(validate_registration_enabled(&s).is_ok());
    let mut disabled = s.clone();
    disabled.registration.enabled = false;
    assert_eq!(
        validate_registration_enabled(&disabled),
        Err(ValidationError::RegistrationDisabled)
    );
    let mut email = s.clone();
    email.registration.registration_type =
        soulshale_authmereloaded::settings::RegistrationType::Email;
    assert_eq!(
        validate_registration_enabled(&email),
        Err(ValidationError::RegistrationDisabled)
    );
    let mut two_factor = s;
    two_factor.security.password_hash = HashAlgorithm::TwoFactor;
    assert_eq!(
        validate_registration_enabled(&two_factor),
        Err(ValidationError::RegistrationDisabled)
    );
}

#[test]
fn restricted_user_rules_match_ip_regex_and_hostname() {
    let mut s = settings();
    assert!(fulfills_name_restrictions(&s, "Bob", "1.2.3.4", None));
    s.restrictions.allow_restricted_user = true;
    s.restrictions.allowed_restricted_users = vec![
        "Bob;127.0.0.1".to_owned(),
        "alice;regex:^10\\.0\\.0\\..*$".to_owned(),
        "carol;*.example.com".to_owned(),
    ];
    assert!(fulfills_name_restrictions(&s, "bob", "127.0.0.1", None));
    assert!(!fulfills_name_restrictions(&s, "BOB", "10.0.0.1", None));
    assert!(fulfills_name_restrictions(&s, "Alice", "10.0.0.7", None));
    assert!(!fulfills_name_restrictions(
        &s,
        "alice",
        "192.168.1.1",
        None
    ));
    assert!(fulfills_name_restrictions(
        &s,
        "alice",
        "192.168.1.1",
        Some("10.0.0.9")
    ));
    assert!(fulfills_name_restrictions(
        &s,
        "carol",
        "1.2.3.4",
        Some("play.example.com")
    ));
    assert!(!fulfills_name_restrictions(
        &s,
        "carol",
        "1.2.3.4",
        Some("example.com")
    ));
    // A name with no rule is not restricted.
    assert!(fulfills_name_restrictions(&s, "dave", "1.2.3.4", None));
}

#[test]
fn placeholders_are_replaced_in_a_single_pass() {
    let text = replace_placeholders_once(
        "say %p %ip% %country",
        &[("%p", "%ip%"), ("%ip%", "1.2.3.4"), ("%country", "")],
    );
    assert_eq!(text, "say %ip% 1.2.3.4 ");
}

#[test]
fn loopback_addresses_are_detected() {
    assert!(is_loopback_address("127.0.0.1"));
    assert!(is_loopback_address("::1"));
    assert!(is_loopback_address("localhost"));
    assert!(!is_loopback_address("10.0.0.5"));
}

// ------------------------------------------------------------------- sessions

fn session_auth(last_login: Option<i64>, ip: Option<&str>, has_session: bool) -> PlayerAuth {
    let mut auth = row("Alice");
    auth.last_login = last_login;
    auth.ip = ip.map(str::to_owned);
    auth.has_session = has_session;
    auth
}

#[test]
fn session_requires_enabled_flag_and_row() {
    let s = settings();
    let auth = session_auth(Some(1_000), Some("1.2.3.4"), true);
    assert_eq!(
        check_session(&s, Some(&auth), "1.2.3.4", 2_000),
        SessionCheck::NoSession
    );
    let mut enabled = s;
    enabled.sessions.enabled = true;
    assert_eq!(
        check_session(&enabled, None, "1.2.3.4", 2_000),
        SessionCheck::NoSession
    );
    let no_flag = session_auth(Some(1_000), Some("1.2.3.4"), false);
    assert_eq!(
        check_session(&enabled, Some(&no_flag), "1.2.3.4", 2_000),
        SessionCheck::NoSession
    );
}

#[test]
fn session_window_boundaries() {
    let mut s = settings();
    s.sessions.enabled = true;
    s.sessions.timeout_minutes = 10;
    let window = 10 * 60_000;
    let auth = session_auth(Some(1_000), Some("1.2.3.4"), true);

    assert_eq!(
        check_session(&s, Some(&auth), "1.2.3.4", 1_000),
        SessionCheck::Expired
    );
    assert_eq!(
        check_session(&s, Some(&auth), "1.2.3.4", 999),
        SessionCheck::Expired
    );
    assert_eq!(
        check_session(&s, Some(&auth), "1.2.3.4", 1_000 + window - 1),
        SessionCheck::Valid
    );
    assert_eq!(
        check_session(&s, Some(&auth), "1.2.3.4", 1_000 + window),
        SessionCheck::Expired
    );

    let no_last_login = session_auth(None, Some("1.2.3.4"), true);
    assert_eq!(
        check_session(&s, Some(&no_last_login), "1.2.3.4", 2_000),
        SessionCheck::Expired
    );

    s.sessions.timeout_minutes = 0;
    assert_eq!(
        check_session(&s, Some(&auth), "1.2.3.4", 1_500),
        SessionCheck::Expired
    );
}

#[test]
fn session_ip_check_is_exact_and_runs_after_expiry() {
    let mut s = settings();
    s.sessions.enabled = true;
    let auth = session_auth(Some(1_000), Some("1.2.3.4"), true);
    assert_eq!(
        check_session(&s, Some(&auth), "1.2.3.40", 2_000),
        SessionCheck::InvalidIp
    );
    assert_eq!(
        check_session(&s, Some(&auth), "1.2.3.4", 2_000),
        SessionCheck::Valid
    );
    // Expired takes precedence over a changed IP.
    let old = 1_000 + 10 * 60_000;
    assert_eq!(
        check_session(&s, Some(&auth), "9.9.9.9", old),
        SessionCheck::Expired
    );
    let no_ip = session_auth(Some(1_000), None, true);
    assert_eq!(
        check_session(&s, Some(&no_ip), "1.2.3.4", 2_000),
        SessionCheck::InvalidIp
    );
}

#[test]
fn session_flags_are_consumed_only_after_checks_and_restore() {
    assert!(should_clear_session_flags(SessionCheck::Valid, false));
    assert!(!should_clear_session_flags(SessionCheck::Valid, true));
    assert!(should_clear_session_flags(SessionCheck::Expired, false));
    assert!(should_clear_session_flags(SessionCheck::InvalidIp, true));
    assert!(!should_clear_session_flags(SessionCheck::NoSession, false));

    assert!(should_resume_session(SessionCheck::Valid, false));
    assert!(!should_resume_session(SessionCheck::Valid, true));
    assert!(!should_resume_session(SessionCheck::Expired, false));

    assert_eq!(session_message(SessionCheck::Valid), None);
    assert_eq!(session_message(SessionCheck::NoSession), None);
    assert_eq!(
        session_message(SessionCheck::Expired).map(|m| m.key),
        Some("session.invalid_session")
    );
    assert_eq!(
        session_message(SessionCheck::InvalidIp).map(|m| m.key),
        Some("session.invalid_session")
    );
    assert_eq!(valid_session_message().key, "session.valid_session");
}

// ---------------------------------------------------------------------- login

#[test]
fn login_rejects_authenticated_unknown_and_ip_limit() {
    let mut s = settings();
    let auth = row("Alice");
    let mut req = login_request(Some(&auth));
    req.authenticated = true;
    let LoginDecision::AlreadyAuthenticated { message } = decide_login(&s, &req) else {
        panic!("expected AlreadyAuthenticated");
    };
    assert_eq!(message.key, "error.logged_in");

    let req = login_request(None);
    let LoginDecision::UnknownUser {
        message,
        pending_register,
    } = decide_login(&s, &req)
    else {
        panic!("expected UnknownUser");
    };
    assert_eq!(message.key, "error.unregistered_user");
    assert!(pending_register);

    s.restrictions.max_login_per_ip = 3;
    let mut req = login_request(Some(&auth));
    req.other_logged_in_on_ip = 3;
    let LoginDecision::MaxLoginPerIpExceeded { message } = decide_login(&s, &req) else {
        panic!("expected MaxLoginPerIpExceeded");
    };
    assert_eq!(message.key, "error.logged_in");

    // Loopback and allow-multiple bypass the check.
    req.ip = "127.0.0.1";
    assert!(matches!(decide_login(&s, &req), LoginDecision::Success(_)));
    req.ip = "10.0.0.5";
    req.allow_multiple_accounts = true;
    assert!(matches!(decide_login(&s, &req), LoginDecision::Success(_)));
}

#[test]
fn login_success_updates_row_and_sets_effects() {
    let s = settings();
    let auth = row("Alice");
    let req = login_request(Some(&auth));
    let LoginDecision::Success(success) = decide_login(&s, &req) else {
        panic!("expected success");
    };
    assert_eq!(success.auth.real_name, "Alice");
    assert_eq!(success.auth.last_login, Some(req.now_ms));
    assert_eq!(success.auth.ip.as_deref(), Some("10.0.0.5"));
    assert!(success.auth.logged);
    assert!(!success.auth.has_session);
    assert!(!success.grant_session);
    assert!(success.first_login);
    assert!(!success.needs_rehash);
    assert_eq!(success.effects.message.key, "login.success");
    assert!(success.effects.run_login_hooks);
    assert!(success.effects.run_first_login_hooks);
    assert!(success.effects.restore_limbo);
    assert!(success.effects.teleport_on_login);
    assert!(success.effects.clear_dialog);
    assert_eq!(
        success.effects.clear_failure_counter,
        s.security.tempban.enable
    );
    assert_eq!(
        success.effects.display_other_accounts,
        s.restrictions.display_other_accounts
    );
    assert_eq!(
        success.effects.send_welcome,
        s.registration.use_welcome_message
    );
}

#[test]
fn login_grants_session_and_detects_first_login() {
    let mut s = settings();
    s.sessions.enabled = true;
    let mut auth = row("Alice");
    auth.last_login = Some(500);
    let req = login_request(Some(&auth));
    let LoginDecision::Success(success) = decide_login(&s, &req) else {
        panic!("expected success");
    };
    assert!(success.auth.has_session);
    assert!(success.grant_session);
    assert!(!success.first_login);
    assert!(!success.effects.run_first_login_hooks);
}

#[test]
fn legacy_password_match_requests_rehash() {
    let s = settings();
    let auth = row("Alice");
    let mut req = login_request(Some(&auth));
    req.verify_outcome = VerifyOutcome::Legacy(HashAlgorithm::Md5);
    let LoginDecision::Success(success) = decide_login(&s, &req) else {
        panic!("expected success");
    };
    assert!(success.needs_rehash);
    assert_eq!(success.legacy_algorithm, Some(HashAlgorithm::Md5));
}

#[test]
fn offline_login_writes_nothing() {
    let s = settings();
    let auth = row("Alice");
    let mut req = login_request(Some(&auth));
    req.player_online = false;
    assert_eq!(decide_login(&s, &req), LoginDecision::Offline);
    assert_eq!(
        complete_login(&s, "Alice", "10.0.0.5", &auth, req.now_ms, false),
        LoginDecision::Offline
    );
}

#[test]
fn wrong_password_kicks_or_notifies_without_touching_row() {
    let mut s = settings();
    let auth = row("Alice");
    let mut req = login_request(Some(&auth));
    req.verify_outcome = VerifyOutcome::NoMatch;
    let LoginDecision::WrongPassword {
        failure_state,
        action,
    } = decide_login(&s, &req)
    else {
        panic!("expected WrongPassword");
    };
    // Tempban tracking is off by default, so the counter is not recorded (AuthMe).
    assert_eq!(failure_state, FailureState::default());
    assert_eq!(
        action,
        LoginFailureAction::Kick {
            message: soulshale_authmereloaded::validation::Message::new("login.wrong_password")
        }
    );

    s.restrictions.kick_on_wrong_password = false;
    let LoginDecision::WrongPassword { action, .. } = decide_login(&s, &req) else {
        panic!("expected WrongPassword");
    };
    assert!(matches!(action, LoginFailureAction::Notify { .. }));
    // The original row is untouched.
    assert_eq!(auth.last_login, None);
    assert_eq!(auth.ip.as_deref(), Some("10.0.0.1"));
}

#[test]
fn tempban_triggers_after_max_tries_and_counts_sliding_window() {
    let mut s = settings();
    s.security.tempban.enable = true;
    s.security.tempban.max_login_tries = 2;
    s.security.tempban.tempban_length_minutes = 5;
    s.security.tempban.minutes_before_counter_reset = 10;
    let auth = row("Alice");
    let mut req = login_request(Some(&auth));
    req.verify_outcome = VerifyOutcome::NoMatch;
    req.now_ms = 1_000_000;

    let LoginDecision::WrongPassword {
        failure_state: first,
        action: first_action,
    } = decide_login(&s, &req)
    else {
        panic!("expected WrongPassword");
    };
    assert_eq!(first.failures, 1);
    assert!(matches!(first_action, LoginFailureAction::Kick { .. }));

    req.failure_state = Some(first);
    req.now_ms += 60_000;
    let LoginDecision::WrongPassword {
        failure_state: second,
        action: second_action,
    } = decide_login(&s, &req)
    else {
        panic!("expected WrongPassword");
    };
    assert_eq!(second.failures, 2);
    let LoginFailureAction::Tempban {
        message,
        expires_at_ms,
        ban_ip,
        kick,
        custom_command,
    } = second_action
    else {
        panic!("expected Tempban");
    };
    assert_eq!(message.key, "error.tempban_max_logins");
    assert_eq!(expires_at_ms, req.now_ms + 5 * 60_000);
    assert!(ban_ip);
    assert!(kick);
    assert_eq!(custom_command, None);
    assert!(should_tempban(&s, Some(second), req.now_ms));
    assert_eq!(failure_count(&s, Some(second), req.now_ms), 2);

    // After the reset window the counter starts over.
    let later = second.since_ms + 10 * 60_000 + 1;
    assert_eq!(failure_count(&s, Some(second), later), 0);
    assert_eq!(record_failure(&s, Some(second), later).failures, 1);

    // At the exact window boundary the count is still live (AuthMe TimedCounter).
    let boundary = second.since_ms + 10 * 60_000;
    assert_eq!(failure_count(&s, Some(second), boundary), 2);
}

#[test]
fn tempban_custom_command_uses_placeholders_and_does_not_ban() {
    let mut s = settings();
    s.security.tempban.enable = true;
    s.security.tempban.max_login_tries = 1;
    s.security.tempban.custom_command = "ban %player% %ip%".to_owned();
    let auth = row("Alice");
    let mut req = login_request(Some(&auth));
    req.verify_outcome = VerifyOutcome::NoMatch;
    let LoginDecision::WrongPassword { action, .. } = decide_login(&s, &req) else {
        panic!("expected WrongPassword");
    };
    assert_eq!(
        action,
        LoginFailureAction::Tempban {
            message: soulshale_authmereloaded::validation::Message::new("error.tempban_max_logins"),
            expires_at_ms: req.now_ms + 480 * 60_000,
            ban_ip: false,
            kick: false,
            custom_command: Some("ban Alice 10.0.0.5".to_owned()),
        }
    );
}

#[test]
fn successful_login_clears_failure_counter_even_with_prior_failures() {
    let mut s = settings();
    s.security.tempban.enable = true;
    let auth = row("Alice");
    let mut req = login_request(Some(&auth));
    req.failure_state = Some(FailureState {
        failures: 5,
        since_ms: req.now_ms - 1,
    });
    let LoginDecision::Success(success) = decide_login(&s, &req) else {
        panic!("expected success");
    };
    assert!(success.effects.clear_failure_counter);
}

// ------------------------------------------------------------------- register

#[allow(clippy::unnecessary_wraps, reason = "hash closures return Result")]
fn fake_hash(password: &str, name: &str) -> Result<(String, Option<String>), HashError> {
    Ok((format!("{password}:{name}"), Some("salt".to_owned())))
}

#[test]
fn register_success_saves_lowercase_username_and_original_realname() {
    let s = settings();
    let accounts: Vec<String> = Vec::new();
    let req = register_request(&accounts);
    let RegisterDecision::Success(success) = decide_register(&s, &req, fake_hash) else {
        panic!("expected success");
    };
    assert_eq!(success.auth.username, "alice");
    assert_eq!(success.auth.real_name, "Alice");
    assert_eq!(success.auth.password, "Secret123:alice");
    assert_eq!(success.auth.salt.as_deref(), Some("salt"));
    assert_eq!(success.auth.reg_date, req.now_ms);
    assert_eq!(success.auth.reg_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(success.auth.player_uuid, req.player_id);
    assert!(!success.auth.logged);
    assert!(!success.auth.has_session);
    assert_eq!(success.after, RegisterAfter::AutoLogin);
    assert!(success.run_register_hooks);
    assert_eq!(success.message.key, "registration.success");
}

#[test]
fn register_honors_force_login_and_force_kick_rules() {
    let mut s = settings();
    s.registration.force_login_after_register = true;
    let accounts: Vec<String> = Vec::new();
    let req = register_request(&accounts);
    let RegisterDecision::Success(success) = decide_register(&s, &req, fake_hash) else {
        panic!("expected success");
    };
    assert_eq!(success.after, RegisterAfter::RequestLogin);
    assert!(success.run_register_hooks);

    s.registration.force_kick_after_register = true;
    let RegisterDecision::Success(success) = decide_register(&s, &req, fake_hash) else {
        panic!("expected success");
    };
    assert_eq!(
        success.after,
        RegisterAfter::Kick {
            message: soulshale_authmereloaded::validation::Message::new("registration.success")
        }
    );
    assert!(!success.run_register_hooks);
    // Never auto-login when kicking, even with force_login_after_register = false.
    s.registration.force_login_after_register = false;
    let RegisterDecision::Success(success) = decide_register(&s, &req, fake_hash) else {
        panic!("expected success");
    };
    assert!(matches!(success.after, RegisterAfter::Kick { .. }));
}

#[test]
fn register_rejections_happen_in_authme_order() {
    let mut s = settings();
    let accounts: Vec<String> = Vec::new();
    let mut req = register_request(&accounts);
    req.authenticated = true;
    let decision = decide_register(&s, &req, |_, _| panic!("hash must not run"));
    assert_eq!(
        decision,
        RegisterDecision::AlreadyAuthenticated {
            message: soulshale_authmereloaded::validation::Message::new("error.logged_in")
        }
    );
    // Confirmation is checked before authentication.
    let mut req = register_request(&accounts);
    req.confirmation = None;
    let decision = decide_register(&s, &req, |_, _| panic!("hash must not run"));
    assert_eq!(
        decision,
        RegisterDecision::Invalid {
            error: ValidationError::UsageRegister
        }
    );

    s.registration.enabled = false;
    let req = register_request(&accounts);
    let decision = decide_register(&s, &req, |_, _| panic!("hash must not run"));
    assert_eq!(
        decision,
        RegisterDecision::RegistrationDisabled {
            message: soulshale_authmereloaded::validation::Message::new("registration.disabled")
        }
    );

    let s = settings();
    let mut req = register_request(&accounts);
    req.already_registered = true;
    let decision = decide_register(&s, &req, |_, _| panic!("hash must not run"));
    assert_eq!(
        decision,
        RegisterDecision::AlreadyRegistered {
            message: soulshale_authmereloaded::validation::Message::new("registration.name_taken")
        }
    );

    let mut req = register_request(&accounts);
    req.password = "abcd";
    req.confirmation = Some("abcd");
    let decision = decide_register(&s, &req, |_, _| panic!("hash must not run"));
    assert_eq!(
        decision,
        RegisterDecision::Invalid {
            error: ValidationError::PasswordWrongLength
        }
    );

    let mut req = register_request(&accounts);
    req.password = "Password";
    req.confirmation = Some("Password");
    let decision = decide_register(&s, &req, |_, _| panic!("hash must not run"));
    assert_eq!(
        decision,
        RegisterDecision::Invalid {
            error: ValidationError::PasswordUnsafe
        }
    );
}

#[test]
fn register_max_reg_per_ip_counts_reg_ip_and_falls_back_to_ip() {
    let mut s = settings();
    let mut first = row("Other");
    first.ip = Some("10.0.0.99".to_owned());
    first.reg_ip = Some("10.0.0.5".to_owned());
    let mut legacy = row("Legacy");
    legacy.ip = Some("10.0.0.5".to_owned());
    legacy.reg_ip = None;
    let mut elsewhere = row("Elsewhere");
    elsewhere.ip = Some("10.0.0.9".to_owned());
    elsewhere.reg_ip = Some("10.0.0.9".to_owned());
    let rows = vec![first, legacy, elsewhere];
    assert_eq!(registration_throttle_ip(&rows[0]), Some("10.0.0.5"));
    assert_eq!(registration_throttle_ip(&rows[1]), Some("10.0.0.5"));
    let accounts = accounts_for_registration_ip("10.0.0.5", &rows);
    assert_eq!(accounts, vec!["other".to_owned(), "legacy".to_owned()]);

    let req = register_request(&accounts);
    let decision = decide_register(&s, &req, |_, _| panic!("hash must not run"));
    let RegisterDecision::MaxRegPerIpExceeded { message } = decision else {
        panic!("expected MaxRegPerIpExceeded");
    };
    assert_eq!(message.key, "error.max_registration");
    assert_eq!(
        message.args,
        vec!["1".to_owned(), "2".to_owned(), "other, legacy".to_owned()]
    );

    // Loopback and allow-multiple bypass the limit.
    let mut req = register_request(&accounts);
    req.ip = "127.0.0.1";
    assert!(matches!(
        decide_register(&s, &req, fake_hash),
        RegisterDecision::Success(_)
    ));
    let mut req = register_request(&accounts);
    req.allow_multiple_accounts = true;
    assert!(matches!(
        decide_register(&s, &req, fake_hash),
        RegisterDecision::Success(_)
    ));

    // A higher limit accepts the registration.
    s.restrictions.max_reg_per_ip = 3;
    let req = register_request(&accounts);
    assert!(matches!(
        decide_register(&s, &req, fake_hash),
        RegisterDecision::Success(_)
    ));
}

#[test]
fn register_offline_and_hash_failure() {
    let s = settings();
    let accounts: Vec<String> = Vec::new();
    let mut req = register_request(&accounts);
    req.player_online = false;
    assert_eq!(
        decide_register(&s, &req, |_, _| panic!("hash must not run")),
        RegisterDecision::Offline
    );
    let req = register_request(&accounts);
    let decision = decide_register(&s, &req, |_, _| Err(HashError::Rng));
    assert!(matches!(decision, RegisterDecision::HashFailed { .. }));
}

// ------------------------------------------------------ change password / unregister / logout

#[test]
fn change_password_decisions() {
    let s = settings();
    let no = decide_change_password(&s, false, true, "Alice", "Secret123", fake_hash);
    assert!(matches!(no, ChangePasswordDecision::NotLoggedIn { .. }));
    let invalid = decide_change_password(&s, true, true, "Alice", "abcd", fake_hash);
    assert_eq!(
        invalid,
        ChangePasswordDecision::InvalidNewPassword {
            error: ValidationError::PasswordWrongLength
        }
    );
    let wrong = decide_change_password(&s, true, false, "Alice", "Secret123", fake_hash);
    assert!(matches!(
        wrong,
        ChangePasswordDecision::WrongPassword { .. }
    ));
    let ok = decide_change_password(&s, true, true, "Alice", "Secret123", fake_hash);
    assert_eq!(
        ok,
        ChangePasswordDecision::Updated {
            hash: "Secret123:alice".to_owned(),
            salt: Some("salt".to_owned()),
            message: soulshale_authmereloaded::validation::Message::new("misc.password_changed"),
        }
    );
    let failed = decide_change_password(&s, true, true, "Alice", "Secret123", |_, _| {
        Err(HashError::Unsupported(HashAlgorithm::Cmw))
    });
    assert!(matches!(failed, ChangePasswordDecision::HashFailed { .. }));
}

#[test]
fn unregister_decisions() {
    let mut s = settings();
    assert!(matches!(
        decide_unregister(&s, false, true),
        UnregisterDecision::NotLoggedIn { .. }
    ));
    assert!(matches!(
        decide_unregister(&s, true, false),
        UnregisterDecision::WrongPassword { .. }
    ));
    let UnregisterDecision::Unregistered(effects) = decide_unregister(&s, true, true) else {
        panic!("expected Unregistered");
    };
    assert_eq!(effects.message.key, "unregister.success");
    assert!(effects.apply_limbo);
    assert!(effects.teleport_on_join);
    assert!(effects.run_unregister_hooks);

    s.registration.force = false;
    s.restrictions.teleport_unauthed_to_spawn = true;
    let UnregisterDecision::Unregistered(effects) = decide_unregister(&s, true, true) else {
        panic!("expected Unregistered");
    };
    assert!(!effects.apply_limbo);
    assert!(!effects.teleport_on_join);
    assert!(!effects.apply_blind_effect);
}

#[test]
fn logout_decisions() {
    let mut s = settings();
    assert!(matches!(
        decide_logout(&s, false),
        LogoutDecision::NotLoggedIn { .. }
    ));
    let LogoutDecision::LoggedOut(effects) = decide_logout(&s, true) else {
        panic!("expected LoggedOut");
    };
    assert_eq!(effects.message.key, "misc.logout");
    assert!(effects.update_session);
    assert!(effects.restore_limbo);
    assert!(effects.teleport_on_join);
    assert!(!effects.save_quit_location);
    assert_eq!(
        effects.apply_blind_effect,
        s.registration.apply_blind_effect
    );

    s.restrictions.save_quit_location = true;
    let LogoutDecision::LoggedOut(effects) = decide_logout(&s, true) else {
        panic!("expected LoggedOut");
    };
    assert!(effects.save_quit_location);
}

// ------------------------------------------------------------------ pre-login

fn pre_login_request<'a>(name: &'a str, auth: Option<&'a PlayerAuth>) -> PreLoginRequest<'a> {
    PreLoginRequest {
        name,
        ip: "10.0.0.5",
        hostname: None,
        auth,
        online_same_name_other_uuid: false,
        tempbanned: false,
    }
}

#[test]
fn command_root_strips_slash_and_arguments() {
    assert_eq!(command_root("/Login secret"), "login");
    assert_eq!(command_root("  SAY hello"), "say");
    assert_eq!(command_root(""), "");
}

#[test]
fn allowlist_and_motd_hook() {
    let mut s = settings();
    s.restrictions.allow_commands = vec!["login".to_owned()];
    s.hooks.use_essentials_motd = false;
    assert!(command_in_allowlist(&s, "login"));
    assert!(!command_in_allowlist(&s, "motd"));
    s.hooks.use_essentials_motd = true;
    assert!(command_in_allowlist(&s, "MOTD"));
}

#[test]
fn quick_command_window() {
    assert!(quick_command_allowed(1000, 1500, 1000, false));
    assert!(!quick_command_allowed(1000, 1500, 1000, true));
    assert!(quick_command_allowed(1000, 2001, 1000, true));
    assert!(quick_command_allowed(1000, 1000, 0, true));
}

#[test]
fn registration_ip_limit_predicate() {
    let mut s = settings();
    s.restrictions.max_reg_per_ip = 1;
    let one = vec!["a".to_owned()];
    assert!(registration_ip_limit_exceeded(&s, false, "10.0.0.5", &one));
    assert!(!registration_ip_limit_exceeded(
        &s,
        false,
        "127.0.0.1",
        &one
    ));
    assert!(!registration_ip_limit_exceeded(&s, true, "10.0.0.5", &one));
    assert!(!registration_ip_limit_exceeded(&s, false, "10.0.0.5", &[]));
    s.restrictions.max_reg_per_ip = 0;
    assert!(!registration_ip_limit_exceeded(&s, false, "10.0.0.5", &one));
}

#[test]
fn tempban_active_window() {
    assert!(!tempban_active(None, 100));
    assert!(tempban_active(Some(101), 100));
    assert!(!tempban_active(Some(100), 100));
}

#[test]
fn pre_login_name_and_unrestricted_checks() {
    let s = settings();
    let decision = decide_pre_login(&s, &pre_login_request("ab", None));
    let PreLoginDecision::Kick { message, ban_ip } = decision else {
        panic!("expected kick");
    };
    assert_eq!(message.key, "on_join_validation.name_length");
    assert!(!ban_ip);

    let decision = decide_pre_login(&s, &pre_login_request("bad-name", None));
    let PreLoginDecision::Kick { message, .. } = decision else {
        panic!("expected kick");
    };
    assert_eq!(message.key, "on_join_validation.characters_in_name");
    assert_eq!(message.args, vec!["[a-zA-Z0-9_]*".to_owned()]);

    // Unrestricted names skip every AuthMe check, including name validation.
    let mut s = settings();
    s.restrictions.unrestricted_names = vec!["bad-name".to_owned()];
    let PreLoginDecision::Allowed(allowed) =
        decide_pre_login(&s, &pre_login_request("bad-name", None))
    else {
        panic!("expected allowed");
    };
    assert!(allowed.unrestricted);
    assert!(!allowed.registered);
}

#[test]
fn pre_login_kick_non_registered_and_name_restrictions() {
    let mut s = settings();
    s.restrictions.kick_non_registered = true;
    let decision = decide_pre_login(&s, &pre_login_request("Alice", None));
    let PreLoginDecision::Kick { message, .. } = decision else {
        panic!("expected kick");
    };
    assert_eq!(message.key, "registration.reg_only");

    let existing = row("Alice");
    assert!(matches!(
        decide_pre_login(&s, &pre_login_request("Alice", Some(&existing))),
        PreLoginDecision::Allowed(_)
    ));

    let mut s = settings();
    s.restrictions.allow_restricted_user = true;
    s.restrictions.allowed_restricted_users = vec!["Alice;127.0.0.1".to_owned()];
    let decision = decide_pre_login(&s, &pre_login_request("Alice", None));
    let PreLoginDecision::Kick { message, ban_ip } = decision else {
        panic!("expected kick");
    };
    assert_eq!(message.key, "on_join_validation.not_owner_error");
    assert!(!ban_ip);

    s.restrictions.ban_unsafed_ip = true;
    let PreLoginDecision::Kick { ban_ip, .. } =
        decide_pre_login(&s, &pre_login_request("Alice", None))
    else {
        panic!("expected kick");
    };
    assert!(ban_ip);

    let mut matching = pre_login_request("Alice", None);
    matching.ip = "127.0.0.1";
    assert!(matches!(
        decide_pre_login(&s, &matching),
        PreLoginDecision::Allowed(_)
    ));
}

#[test]
fn pre_login_name_case_and_single_session() {
    let mut s = settings();
    let mut auth = row("Alice");
    auth.real_name = "alice".to_owned();
    let decision = decide_pre_login(&s, &pre_login_request("ALICE", Some(&auth)));
    let PreLoginDecision::Kick { message, .. } = decision else {
        panic!("expected kick");
    };
    assert_eq!(message.key, "on_join_validation.invalid_name_case");
    assert_eq!(message.args, vec!["alice".to_owned(), "ALICE".to_owned()]);

    // Exact match passes.
    let mut auth_ok = auth.clone();
    auth_ok.real_name = "Alice".to_owned();
    let exact = PreLoginRequest {
        name: "Alice",
        auth: Some(&auth_ok),
        ..pre_login_request("Alice", None)
    };
    let PreLoginDecision::Allowed(allowed) = decide_pre_login(&s, &exact) else {
        panic!("expected allowed");
    };
    assert!(!allowed.update_real_name);

    // Blank or "Player" real names are scheduled for update instead of kicking.
    for placeholder in ["Player", ""] {
        let mut placeholder_auth = row("Alice");
        placeholder_auth.real_name = placeholder.to_owned();
        let PreLoginDecision::Allowed(allowed) = decide_pre_login(
            &s,
            &PreLoginRequest {
                name: "Alice",
                auth: Some(&placeholder_auth),
                ..pre_login_request("Alice", None)
            },
        ) else {
            panic!("expected allowed");
        };
        assert!(allowed.update_real_name);
    }

    // prevent_other_case = false accepts any case.
    s.registration.prevent_other_case = false;
    assert!(matches!(
        decide_pre_login(&s, &pre_login_request("ALICE", Some(&auth))),
        PreLoginDecision::Allowed(_)
    ));

    let mut mismatch = pre_login_request("Alice", Some(&auth_ok));
    mismatch.online_same_name_other_uuid = true;
    let PreLoginDecision::Kick { message, .. } = decide_pre_login(&s, &mismatch) else {
        panic!("expected kick");
    };
    assert_eq!(message.key, "on_join_validation.same_nick_online");

    s.restrictions.force_single_session = false;
    assert!(matches!(
        decide_pre_login(&s, &mismatch),
        PreLoginDecision::Allowed(_)
    ));
}

// ----------------------------------------------------------------------- join

fn join_request<'a>(registered: bool) -> JoinRequest<'a> {
    JoinRequest {
        name: "Alice",
        ip: "10.0.0.5",
        registered,
        others_on_ip: 0,
        allow_multiple_accounts: false,
        game_mode_survival: false,
        bypass_force_survival: false,
    }
}

#[test]
fn join_decisions_for_registered_new_and_unrestricted() {
    let s = settings();
    assert_eq!(
        decide_join(&s, &join_request(true)),
        JoinDecision::RequireLogin {
            set_survival: false
        }
    );
    assert_eq!(
        decide_join(&s, &join_request(false)),
        JoinDecision::RequireRegister {
            set_survival: false,
            registration_open: true
        }
    );

    let mut optional = s.clone();
    optional.registration.force = false;
    assert_eq!(
        decide_join(&optional, &join_request(false)),
        JoinDecision::OptionalRegistration {
            set_survival: false
        }
    );
    assert_eq!(
        decide_join(&optional, &join_request(true)),
        JoinDecision::RequireLogin {
            set_survival: false
        }
    );

    let mut unrestricted = s;
    unrestricted.restrictions.unrestricted_names = vec!["Alice".to_owned()];
    assert_eq!(
        decide_join(&unrestricted, &join_request(true)),
        JoinDecision::Unrestricted
    );
}

#[test]
fn join_survival_mode_rules() {
    let mut s = settings();
    s.restrictions.force_survival_mode = true;
    assert_eq!(
        decide_join(&s, &join_request(true)),
        JoinDecision::RequireLogin { set_survival: true }
    );
    let mut already_survival = join_request(true);
    already_survival.game_mode_survival = true;
    assert_eq!(
        decide_join(&s, &already_survival),
        JoinDecision::RequireLogin {
            set_survival: false
        }
    );
    let mut bypass = join_request(true);
    bypass.bypass_force_survival = true;
    assert_eq!(
        decide_join(&s, &bypass),
        JoinDecision::RequireLogin {
            set_survival: false
        }
    );
}

#[test]
fn join_ip_limit_with_loopback_bypass() {
    let mut s = settings();
    s.restrictions.max_join_per_ip = 2;
    let mut req = join_request(true);
    req.others_on_ip = 2;
    let JoinDecision::Kick { message } = decide_join(&s, &req) else {
        panic!("expected kick");
    };
    assert_eq!(message.key, "on_join_validation.same_ip_online");

    req.ip = "127.0.0.1";
    assert_eq!(
        decide_join(&s, &req),
        JoinDecision::RequireLogin {
            set_survival: false
        }
    );
    req.ip = "10.0.0.5";
    req.allow_multiple_accounts = true;
    assert_eq!(
        decide_join(&s, &req),
        JoinDecision::RequireLogin {
            set_survival: false
        }
    );
    req.allow_multiple_accounts = false;
    req.others_on_ip = 1;
    assert_eq!(
        decide_join(&s, &req),
        JoinDecision::RequireLogin {
            set_survival: false
        }
    );
}

// ------------------------------------------------------------------ protection

#[test]
fn protection_scope() {
    let mut s = settings();
    assert!(should_protect(&s, "Alice", false, true));
    assert!(should_protect(&s, "Alice", false, false));
    assert!(!should_protect(&s, "Alice", true, true));
    s.registration.force = false;
    assert!(should_protect(&s, "Alice", false, true));
    assert!(!should_protect(&s, "Alice", false, false));
    s.restrictions.unrestricted_names = vec!["Alice".to_owned()];
    assert!(!should_protect(&s, "alice", false, true));
}

fn command_check(command: &str, protected: bool) -> CommandCheck<'_> {
    CommandCheck {
        command,
        protected,
        authenticated: false,
        quick_command_protection: true,
        joined_at_ms: 10_000,
        now_ms: 12_000,
    }
}

#[test]
fn command_protection_allows_listed_commands_and_motd() {
    let mut s = settings();
    assert_eq!(
        decide_command(&s, &command_check("/login secret", true)),
        CommandDecision::Allow
    );
    assert_eq!(
        decide_command(&s, &command_check("LOGIN secret", true)),
        CommandDecision::Allow
    );
    assert_eq!(
        decide_command(&s, &command_check("register secret secret", true)),
        CommandDecision::Allow
    );
    assert_eq!(
        decide_command(&s, &command_check("say hi", true)),
        CommandDecision::Deny {
            message: soulshale_authmereloaded::validation::Message::new("error.denied_command")
        }
    );
    s.hooks.use_essentials_motd = true;
    assert_eq!(
        decide_command(&s, &command_check("motd", true)),
        CommandDecision::Allow
    );
}

#[test]
fn quick_command_window_only_applies_to_unauthenticated_protected_players() {
    let s = settings();
    let mut inside = command_check("say hi", true);
    inside.now_ms = 10_500;
    assert_eq!(
        decide_command(&s, &inside),
        CommandDecision::Kick {
            message: soulshale_authmereloaded::validation::Message::new(
                "on_join_validation.quick_command"
            )
        }
    );

    // At the exact window end the entry has expired (AuthMe ExpiringSet uses expiry > now).
    let mut at_boundary = command_check("say hi", true);
    at_boundary.joined_at_ms = 10_000;
    at_boundary.now_ms = 11_000;
    assert!(matches!(
        decide_command(&s, &at_boundary),
        CommandDecision::Deny { .. }
    ));

    // Without the permission, the grace window is not applied.
    let mut no_perm = command_check("say hi", true);
    no_perm.quick_command_protection = false;
    no_perm.now_ms = 10_500;
    assert!(matches!(
        decide_command(&s, &no_perm),
        CommandDecision::Deny { .. }
    ));

    // Already authenticated player inside the grace window is never kicked (plan 1.3.3).
    let mut authenticated = command_check("say hi", false);
    authenticated.authenticated = true;
    authenticated.now_ms = 10_500;
    assert_eq!(decide_command(&s, &authenticated), CommandDecision::Allow);
    let mut authenticated_flagged = command_check("say hi", true);
    authenticated_flagged.authenticated = true;
    authenticated_flagged.now_ms = 10_500;
    assert_eq!(
        decide_command(&s, &authenticated_flagged),
        CommandDecision::Allow
    );

    // Unprotected players are never limited.
    let mut unprotected = command_check("say hi", false);
    unprotected.now_ms = 10_500;
    assert_eq!(decide_command(&s, &unprotected), CommandDecision::Allow);
}

// -------------------------------------------------------------- teleport policy

#[test]
fn join_teleport_policy() {
    let mut s = settings();
    assert_eq!(decide_join_teleport(&s, false), TeleportDecision::Skip);
    s.restrictions.teleport_unauthed_to_spawn = true;
    assert_eq!(decide_join_teleport(&s, false), TeleportDecision::ToSpawn);
    assert_eq!(decide_join_teleport(&s, true), TeleportDecision::Skip);
    s.restrictions.no_teleport = true;
    assert_eq!(decide_join_teleport(&s, false), TeleportDecision::Skip);
}

#[test]
fn first_spawn_policy() {
    let mut s = settings();
    let request = FirstSpawnRequest {
        first_spawn_defined: true,
        played_before: false,
        registered: false,
    };
    assert_eq!(
        decide_first_spawn(&s, request),
        TeleportDecision::ToFirstSpawn
    );
    assert_eq!(
        decide_first_spawn(
            &s,
            FirstSpawnRequest {
                played_before: true,
                registered: true,
                ..request
            }
        ),
        TeleportDecision::Skip
    );
    assert_eq!(
        decide_first_spawn(
            &s,
            FirstSpawnRequest {
                played_before: true,
                registered: false,
                ..request
            }
        ),
        TeleportDecision::ToFirstSpawn
    );
    assert_eq!(
        decide_first_spawn(
            &s,
            FirstSpawnRequest {
                first_spawn_defined: true,
                ..request
            }
        ),
        TeleportDecision::ToFirstSpawn
    );
    assert_eq!(
        decide_first_spawn(
            &s,
            FirstSpawnRequest {
                first_spawn_defined: false,
                ..request
            }
        ),
        TeleportDecision::Skip
    );
    s.restrictions.no_teleport = true;
    assert_eq!(decide_first_spawn(&s, request), TeleportDecision::Skip);
}

#[test]
fn login_teleport_policy_matrix() {
    let mut s = settings();
    let current = location(0.0, 64.0, 0.0, "world");
    let join = location(100.0, 64.0, 100.0, "world");
    let quit = location(5.0, 70.0, 5.0, "world");

    let context = LoginRestoreContext {
        current_location: &current,
        join_location: Some(&join),
        stored_quit_location: &quit,
    };
    // Defaults: no_teleport false, teleport_unauthed_to_spawn false.
    assert_eq!(decide_login_teleport(&s, &context), TeleportDecision::Skip);

    // force_spawn_on_join with the join world listed.
    s.restrictions.force_spawn_on_join = true;
    assert_eq!(
        decide_login_teleport(&s, &context),
        TeleportDecision::ToSpawn
    );
    let nether_join = location(1.0, 64.0, 1.0, "custom");
    let nether_context = LoginRestoreContext {
        join_location: Some(&nether_join),
        ..context.clone()
    };
    assert_eq!(
        decide_login_teleport(&s, &nether_context),
        TeleportDecision::Skip
    );

    // force_spawn_on_join requires a known join location.
    s.restrictions.teleport_unauthed_to_spawn = true;
    let no_join = LoginRestoreContext {
        join_location: None,
        ..context.clone()
    };
    assert_eq!(decide_login_teleport(&s, &no_join), TeleportDecision::Skip);
    s.restrictions.force_spawn_on_join = false;
    assert_eq!(decide_login_teleport(&s, &no_join), TeleportDecision::Skip);

    // teleport_unauthed_to_spawn without save_quit_location uses the join location.
    assert_eq!(
        decide_login_teleport(&s, &context),
        TeleportDecision::ToJoinLocation
    );
    let at_join = LoginRestoreContext {
        current_location: &join,
        ..context.clone()
    };
    assert_eq!(decide_login_teleport(&s, &at_join), TeleportDecision::Skip);

    // With save_quit_location the stored quit location wins when it is not the sentinel.
    s.restrictions.save_quit_location = true;
    assert_eq!(
        decide_login_teleport(&s, &context),
        TeleportDecision::ToQuitLocation
    );
    let at_quit = LoginRestoreContext {
        current_location: &quit,
        ..context.clone()
    };
    assert_eq!(decide_login_teleport(&s, &at_quit), TeleportDecision::Skip);

    // Sentinel stored location falls back to the remembered join location.
    let sentinel = StoredLocation::default();
    let sentinel_context = LoginRestoreContext {
        stored_quit_location: &sentinel,
        ..context.clone()
    };
    assert_eq!(
        decide_login_teleport(&s, &sentinel_context),
        TeleportDecision::ToJoinLocation
    );
    let sentinel_no_join = LoginRestoreContext {
        join_location: None,
        stored_quit_location: &sentinel,
        ..context.clone()
    };
    assert_eq!(
        decide_login_teleport(&s, &sentinel_no_join),
        TeleportDecision::Skip
    );

    // no_teleport always skips.
    s.restrictions.no_teleport = true;
    assert_eq!(decide_login_teleport(&s, &context), TeleportDecision::Skip);
}

#[test]
fn quit_location_save_policy() {
    let mut s = settings();
    let live = location(5.0, 70.0, 5.0, "world");
    let respawn = location(0.0, 64.0, 0.0, "world");
    let request = QuitLocationRequest {
        authenticated: true,
        dead: false,
        live_location: &live,
        respawn_location: &respawn,
    };
    assert_eq!(quit_location_to_save(&s, &request), None);
    s.restrictions.save_quit_location = true;
    assert_eq!(quit_location_to_save(&s, &request), Some(live.clone()));
    let dead = QuitLocationRequest {
        dead: true,
        ..request
    };
    assert_eq!(quit_location_to_save(&s, &dead), Some(respawn.clone()));
    let unauthenticated = QuitLocationRequest {
        authenticated: false,
        ..request
    };
    assert_eq!(quit_location_to_save(&s, &unauthenticated), None);
}

#[test]
fn spawn_priority_is_parsed_in_order() {
    assert_eq!(
        parse_spawn_priority(" authme, , Essentials ,default "),
        vec![
            "authme".to_owned(),
            "essentials".to_owned(),
            "default".to_owned()
        ]
    );
    let s = settings();
    assert_eq!(
        parse_spawn_priority(&s.restrictions.spawn_priority),
        vec![
            "authme".to_owned(),
            "essentials".to_owned(),
            "cmi".to_owned(),
            "multiverse".to_owned(),
            "default".to_owned()
        ]
    );
}

// ------------------------------------------------------------------ limbo rules

fn limbo() -> Limbo {
    Limbo {
        join_location: location(1.0, 64.0, 2.0, "world"),
        allow_flight: true,
        may_fly: true,
        flying: true,
        walk_speed: 0.3,
        fly_speed: 0.15,
        persisted_at: 50,
    }
}

#[test]
fn restore_limbo_preserves_exact_speeds_in_restore_mode() {
    let mut s = settings();
    s.limbo.restore_walk_speed = SpeedRestore::Restore;
    s.limbo.restore_fly_speed = SpeedRestore::Restore;
    s.limbo.restore_allow_flight = AllowFlightRestore::Restore;
    let mut l = limbo();
    l.walk_speed = 0.0;
    l.fly_speed = 0.0;
    let plan = restore_limbo(&s, &l, 0.5, 0.5);
    assert!(plan.walk_speed.abs() < f32::EPSILON);
    assert!(plan.fly_speed.abs() < f32::EPSILON);
    assert_eq!(plan.allow_flight, Some(true));
    assert_eq!(plan.may_fly, Some(true));
    assert_eq!(plan.flying, Some(true));
    assert_eq!(plan.no_damage_ticks, 0);
    assert!(plan.remove_blindness);

    l.walk_speed = 0.27;
    l.fly_speed = 0.03;
    let plan = restore_limbo(&s, &l, 0.5, 0.5);
    assert!((plan.walk_speed - 0.27).abs() < f32::EPSILON);
    assert!((plan.fly_speed - 0.03).abs() < f32::EPSILON);
}

#[test]
fn restore_limbo_speed_modes() {
    let mut s = settings();
    // Defaults are RESTORE_NO_ZERO: values <= 0.01 become platform defaults.
    let plan = restore_limbo(&s, &limbo(), 0.5, 0.5);
    assert!((plan.walk_speed - 0.3).abs() < f32::EPSILON);
    assert!((plan.fly_speed - 0.15).abs() < f32::EPSILON);

    let mut l = limbo();
    l.walk_speed = 0.0;
    l.fly_speed = 0.01;
    let plan = restore_limbo(&s, &l, 0.5, 0.5);
    assert!((plan.walk_speed - DEFAULT_WALK_SPEED).abs() < f32::EPSILON);
    assert!((plan.fly_speed - DEFAULT_FLY_SPEED).abs() < f32::EPSILON);

    s.limbo.restore_walk_speed = SpeedRestore::Default;
    s.limbo.restore_fly_speed = SpeedRestore::Default;
    let plan = restore_limbo(&s, &limbo(), 0.5, 0.5);
    assert!((plan.walk_speed - DEFAULT_WALK_SPEED).abs() < f32::EPSILON);
    assert!((plan.fly_speed - DEFAULT_FLY_SPEED).abs() < f32::EPSILON);

    s.limbo.restore_walk_speed = SpeedRestore::MaxRestore;
    s.limbo.restore_fly_speed = SpeedRestore::MaxRestore;
    let plan = restore_limbo(&s, &limbo(), 0.5, 0.05);
    assert!((plan.walk_speed - 0.5).abs() < f32::EPSILON);
    assert!((plan.fly_speed - 0.15).abs() < f32::EPSILON);
}

#[test]
fn speed_defaults_match_platform() {
    assert!((DEFAULT_WALK_SPEED - 0.1).abs() < f32::EPSILON);
    assert!((DEFAULT_FLY_SPEED - 0.05).abs() < f32::EPSILON);
    let s = settings();
    let mut l = limbo();
    l.walk_speed = 0.0;
    l.fly_speed = 0.0;
    let plan = restore_limbo(&s, &l, 0.5, 0.5);
    assert!((plan.walk_speed - 0.1).abs() < f32::EPSILON);
    assert!((plan.fly_speed - 0.05).abs() < f32::EPSILON);
}

#[test]
fn restore_limbo_allow_flight_modes() {
    let mut s = settings();
    let l = limbo();

    s.limbo.restore_allow_flight = AllowFlightRestore::Enable;
    let plan = restore_limbo(&s, &l, 0.2, 0.1);
    assert_eq!(plan.allow_flight, Some(true));
    assert_eq!(plan.may_fly, Some(true));
    assert_eq!(plan.flying, None);

    s.limbo.restore_allow_flight = AllowFlightRestore::Disable;
    let plan = restore_limbo(&s, &l, 0.2, 0.1);
    assert_eq!(plan.allow_flight, Some(false));
    assert_eq!(plan.may_fly, Some(false));
    assert_eq!(plan.flying, Some(false));

    s.limbo.restore_allow_flight = AllowFlightRestore::Nothing;
    let plan = restore_limbo(&s, &l, 0.2, 0.1);
    assert_eq!(plan.allow_flight, None);
    assert_eq!(plan.may_fly, None);
    assert_eq!(plan.flying, None);
}

#[test]
fn merge_limbo_keeps_flight_capability_and_persisted_location() {
    let new = limbo();
    let mut old = limbo();
    old.join_location = location(9.0, 80.0, 9.0, "nether");
    old.allow_flight = false;
    old.walk_speed = 0.1;
    old.persisted_at = 10;
    let merged = merge_limbo(&new, Some(&old));
    assert!(merged.allow_flight);
    assert_eq!(merged.join_location.world, "nether");
    assert!((merged.walk_speed - new.walk_speed).abs() < f32::EPSILON);
    assert_eq!(merged.persisted_at, new.persisted_at);

    let mut no_fly = new.clone();
    no_fly.allow_flight = false;
    assert!(!merge_limbo(&no_fly, Some(&old)).allow_flight);
    assert_eq!(merge_limbo(&new, None), new);
}

// ----------------------------------------------------------------------- hooks

fn hook_context(name: &str, accounts: usize) -> HookContext<'_> {
    HookContext {
        player_name: name,
        nick: "Display",
        ip: "1.2.3.4",
        country: "",
        accounts_on_ip: accounts,
    }
}

#[test]
fn hooks_expand_placeholders_in_single_pass_with_defaults() {
    let entries = vec![
        HookEntry::Command("msg %p %nick %ip %country".to_owned()),
        HookEntry::Spec(HookSpec {
            command: "say %p".to_owned(),
            executor: "CONSOLE".to_owned(),
            delay: 5,
            ..HookSpec::default()
        }),
    ];
    let hooks = evaluate_hooks(&entries, &hook_context("%ip%", 0));
    assert_eq!(hooks.len(), 2);
    assert_eq!(hooks[0].command, "msg %ip% Display 1.2.3.4 ");
    assert_eq!(hooks[0].executor, HookExecutor::Player);
    assert_eq!(hooks[0].delay, 0);
    assert_eq!(hooks[1].command, "say %ip%");
    assert_eq!(hooks[1].executor, HookExecutor::Console);
    assert_eq!(hooks[1].delay, 5);
}

#[test]
fn hook_account_conditions_match_authme() {
    let entries = vec![
        HookEntry::Spec(HookSpec {
            command: "at_least".to_owned(),
            if_accounts_at_least: Some(2),
            ..HookSpec::default()
        }),
        HookEntry::Spec(HookSpec {
            command: "less_than".to_owned(),
            if_accounts_less_than: Some(3),
            ..HookSpec::default()
        }),
        HookEntry::Command("always".to_owned()),
    ];
    let hooks = evaluate_hooks(&entries, &hook_context("Alice", 1));
    let commands: Vec<&str> = hooks.iter().map(|hook| hook.command.as_str()).collect();
    assert_eq!(commands, vec!["less_than", "always"]);

    let hooks = evaluate_hooks(&entries, &hook_context("Alice", 2));
    let commands: Vec<&str> = hooks.iter().map(|hook| hook.command.as_str()).collect();
    assert_eq!(commands, vec!["at_least", "less_than", "always"]);

    let hooks = evaluate_hooks(&entries, &hook_context("Alice", 3));
    let commands: Vec<&str> = hooks.iter().map(|hook| hook.command.as_str()).collect();
    assert_eq!(commands, vec!["at_least", "always"]);
}
