//! Pure session validity logic (slice 1C).
//!
//! Side-effect free check matching `AuthMe` `SessionService` (plan 2.5). The runtime
//! consumes/revokes the session flags only according to the functions here.

use crate::model::PlayerAuth;
use crate::settings::Settings;
use crate::validation::Message;

/// Result of validating a stored session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionCheck {
    /// Enabled, flagged, within the timeout window, and the IP matches.
    Valid,
    /// Sessions are disabled, the account has no session flag, or no row exists.
    NoSession,
    /// The session flag is set but `lastlogin` is missing, in the future, or too old.
    Expired,
    /// The session is within the time window but the IP differs.
    InvalidIp,
}

impl SessionCheck {
    pub fn is_valid(self) -> bool {
        self == Self::Valid
    }
}

/// Computes the session state without modifying anything.
///
/// `timeout_minutes == 0` means the session can never be valid, matching `AuthMe`
/// (`0 < elapsed < timeout * 60_000`). Elapsed is evaluated before the IP, so an
/// expired session on a new IP reports `Expired`.
pub fn check_session(
    settings: &Settings,
    auth: Option<&PlayerAuth>,
    current_ip: &str,
    now_ms: i64,
) -> SessionCheck {
    if !settings.sessions.enabled {
        return SessionCheck::NoSession;
    }
    let Some(auth) = auth else {
        return SessionCheck::NoSession;
    };
    if !auth.has_session {
        return SessionCheck::NoSession;
    }
    let Some(last_login) = auth.last_login else {
        return SessionCheck::Expired;
    };
    let timeout_ms = i128::from(settings.sessions.timeout_minutes) * 60_000;
    let elapsed = i128::from(now_ms) - i128::from(last_login);
    if elapsed <= 0 || elapsed >= timeout_ms {
        return SessionCheck::Expired;
    }
    if auth.ip.as_deref() != Some(current_ip) {
        return SessionCheck::InvalidIp;
    }
    SessionCheck::Valid
}

/// Whether the runtime should clear `hasSession`/`isLogged` for this check.
///
/// - `Expired` / `InvalidIp`: the stored session is unusable, clear it immediately.
/// - `Valid`: clear only after the restore event was not cancelled (plan 1.3.1).
/// - `NoSession`: nothing to clear.
pub fn should_clear_session_flags(check: SessionCheck, restore_event_cancelled: bool) -> bool {
    match check {
        SessionCheck::Valid => !restore_event_cancelled,
        SessionCheck::Expired | SessionCheck::InvalidIp => true,
        SessionCheck::NoSession => false,
    }
}

/// Whether to resume the session (authenticate, run session hooks, finish login).
pub fn should_resume_session(check: SessionCheck, restore_event_cancelled: bool) -> bool {
    check == SessionCheck::Valid && !restore_event_cancelled
}

/// Message to send for a failed session check, if any.
///
/// `AuthMe` sends `session.invalid_session` for an invalid/expired session. A cancelled
/// restore event falls through to limbo silently.
pub fn session_message(check: SessionCheck) -> Option<Message> {
    match check {
        SessionCheck::Expired | SessionCheck::InvalidIp => {
            Some(Message::new("session.invalid_session"))
        }
        SessionCheck::Valid | SessionCheck::NoSession => None,
    }
}

/// Message key for a successful session resume.
pub fn valid_session_message() -> Message {
    Message::new("session.valid_session")
}
