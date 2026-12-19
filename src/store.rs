//! SQLite store (slice 1A): `AuthMe` schema, queries and row mapping.

use std::fmt;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};

use crate::model::{PlayerAuth, PlayerId, StoredLocation, now_ms, uuid_from_str, uuid_to_string};

const TABLE: &str = "authme";

const CREATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS authme (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username VARCHAR(255) NOT NULL UNIQUE,
    realname VARCHAR(255) NOT NULL DEFAULT 'Player',
    password VARCHAR(255) NOT NULL DEFAULT '',
    salt VARCHAR(255),
    ip VARCHAR(40),
    lastlogin BIGINT,
    regdate BIGINT NOT NULL DEFAULT 0,
    regip VARCHAR(40),
    x DOUBLE NOT NULL DEFAULT '0.0',
    y DOUBLE NOT NULL DEFAULT '0.0',
    z DOUBLE NOT NULL DEFAULT '0.0',
    world VARCHAR(255) NOT NULL DEFAULT 'world',
    yaw FLOAT,
    pitch FLOAT,
    email VARCHAR(255),
    isLogged INT DEFAULT '0',
    hasSession INT NOT NULL DEFAULT '0',
    totp VARCHAR(16),
    playerUUID VARCHAR(36),
    premiumUUID VARCHAR(36)
)";

const ADDED_COLUMNS: &[(&str, &str)] = &[
    ("realname", "VARCHAR(255) NOT NULL DEFAULT 'Player'"),
    ("password", "VARCHAR(255) NOT NULL DEFAULT ''"),
    ("salt", "VARCHAR(255)"),
    ("ip", "VARCHAR(40)"),
    ("lastlogin", "TIMESTAMP"),
    ("regip", "VARCHAR(40)"),
    ("x", "DOUBLE NOT NULL DEFAULT '0.0'"),
    ("y", "DOUBLE NOT NULL DEFAULT '0.0'"),
    ("z", "DOUBLE NOT NULL DEFAULT '0.0'"),
    ("world", "VARCHAR(255) NOT NULL DEFAULT 'world'"),
    ("yaw", "FLOAT"),
    ("pitch", "FLOAT"),
    ("email", "VARCHAR(255)"),
    ("isLogged", "INT DEFAULT '0'"),
    ("hasSession", "INT NOT NULL DEFAULT '0'"),
    ("totp", "VARCHAR(16)"),
    ("playerUUID", "VARCHAR(36)"),
    ("premiumUUID", "VARCHAR(36)"),
];

const SELECT_COLUMNS: &str = "id, username, realname, password, salt, ip, lastlogin, regdate, regip, \
     x, y, z, world, yaw, pitch, email, isLogged, hasSession, totp, playerUUID, premiumUUID";

/// Store errors.
#[derive(Debug)]
pub enum StoreError {
    Sqlite(rusqlite::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(err) => write!(f, "sqlite error: {err}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(err) => Some(err),
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

/// Opens (creating if needed) the `AuthMe` SQLite database at `path`.
///
/// Ensures the exact `AuthMe` table and columns, WAL mode, the two indexes, and clears
/// stale `isLogged` flags left by a previous run.
///
/// # Errors
/// Returns a [`StoreError`] if SQLite cannot open, migrate or query the database.
pub fn open(path: &Path) -> Result<Connection, StoreError> {
    let mut conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_millis(5000))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    ensure_schema(&mut conn)?;
    conn.execute(
        "UPDATE authme SET isLogged = 0 WHERE isLogged IS NOT NULL AND isLogged <> 0",
        [],
    )?;
    conn.execute("CREATE INDEX IF NOT EXISTS authme_ip ON authme (ip)", [])?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS authme_lastlogin ON authme (lastlogin)",
        [],
    )?;
    Ok(conn)
}

fn ensure_schema(conn: &mut Connection) -> Result<(), StoreError> {
    conn.execute_batch(CREATE_TABLE)?;
    let existing = existing_columns(conn)?;
    let tx = conn.transaction()?;
    let mut added_regdate = false;
    for (column, definition) in ADDED_COLUMNS {
        if !existing
            .iter()
            .any(|name| name.eq_ignore_ascii_case(column))
        {
            tx.execute_batch(&format!(
                "ALTER TABLE {TABLE} ADD COLUMN {column} {definition}"
            ))?;
        }
    }
    if !existing
        .iter()
        .any(|name| name.eq_ignore_ascii_case("regdate"))
    {
        tx.execute_batch(&format!(
            "ALTER TABLE {TABLE} ADD COLUMN regdate BIGINT NOT NULL DEFAULT 0"
        ))?;
        added_regdate = true;
    }
    if added_regdate {
        tx.execute(
            &format!("UPDATE {TABLE} SET regdate = ?1 WHERE regdate = 0"),
            params![now_ms()],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn existing_columns(conn: &Connection) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({TABLE})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut names = Vec::new();
    for row in rows {
        names.push(row?);
    }
    Ok(names)
}

fn normalize_username(username: &str) -> String {
    username.to_lowercase()
}

fn map_auth(row: &rusqlite::Row<'_>) -> rusqlite::Result<PlayerAuth> {
    let id: Option<i64> = row.get(0)?;
    let raw_username: String = row.get(1)?;
    let real_name: Option<String> = row.get(2)?;
    let password: Option<String> = row.get(3)?;
    let salt: Option<String> = row.get(4)?;
    let ip: Option<String> = row.get(5)?;
    let last_login: Option<i64> = row.get(6)?;
    let reg_date: Option<i64> = row.get(7)?;
    let reg_ip: Option<String> = row.get(8)?;
    let x: Option<f64> = row.get(9)?;
    let y: Option<f64> = row.get(10)?;
    let z: Option<f64> = row.get(11)?;
    let world: Option<String> = row.get(12)?;
    let yaw: Option<f32> = row.get(13)?;
    let pitch: Option<f32> = row.get(14)?;
    let email: Option<String> = row.get(15)?;
    let logged: Option<i64> = row.get(16)?;
    let has_session: Option<i64> = row.get(17)?;
    let totp: Option<String> = row.get(18)?;
    let player_uuid: Option<String> = row.get(19)?;
    let premium_uuid: Option<String> = row.get(20)?;
    let email = email.filter(|value| !value.is_empty() && value != "your@email.com");
    let last_login = last_login.filter(|value| *value != 0);
    Ok(PlayerAuth {
        id: id.unwrap_or(0),
        username: normalize_username(&raw_username),
        real_name: real_name.unwrap_or_else(|| "Player".to_owned()),
        password: password.unwrap_or_default(),
        salt: salt.filter(|value| !value.is_empty()),
        ip: ip.filter(|value| !value.is_empty()),
        last_login,
        reg_date: reg_date.unwrap_or(0),
        reg_ip: reg_ip.filter(|value| !value.is_empty()),
        location: StoredLocation {
            x: x.unwrap_or(0.0),
            y: y.unwrap_or(0.0),
            z: z.unwrap_or(0.0),
            world: world.unwrap_or_else(|| "world".to_owned()),
            yaw: yaw.unwrap_or(0.0),
            pitch: pitch.unwrap_or(0.0),
        },
        email,
        logged: logged.unwrap_or(0) != 0,
        has_session: has_session.unwrap_or(0) != 0,
        totp: totp.filter(|value| !value.is_empty()),
        player_uuid: player_uuid.as_deref().and_then(uuid_from_str).map(PlayerId),
        premium_uuid: premium_uuid
            .as_deref()
            .and_then(uuid_from_str)
            .map(PlayerId),
    })
}

/// Reads the account row for `username` (case-insensitive), if it exists.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn get_auth(conn: &Connection, username: &str) -> Result<Option<PlayerAuth>, StoreError> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM {TABLE} WHERE username = ?1 COLLATE NOCASE");
    let auth = conn
        .query_row(&sql, params![username], map_auth)
        .optional()?;
    Ok(auth)
}

/// Returns whether an account row exists for `username` (case-insensitive).
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn exists(conn: &Connection, username: &str) -> Result<bool, StoreError> {
    let sql = format!("SELECT 1 FROM {TABLE} WHERE username = ?1 COLLATE NOCASE LIMIT 1");
    let found = conn
        .query_row(&sql, params![username], |_| Ok(()))
        .optional()?;
    Ok(found.is_some())
}

/// Returns the stored `(password, salt)` for `username`, if the account exists.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn get_password_hash(
    conn: &Connection,
    username: &str,
) -> Result<Option<(String, Option<String>)>, StoreError> {
    let sql = format!("SELECT password, salt FROM {TABLE} WHERE username = ?1 COLLATE NOCASE");
    let found = conn
        .query_row(&sql, params![username], |row| {
            let password: Option<String> = row.get(0)?;
            let salt: Option<String> = row.get(1)?;
            Ok((
                password.unwrap_or_default(),
                salt.filter(|value| !value.is_empty()),
            ))
        })
        .optional()?;
    Ok(found)
}

/// Inserts a new account row, storing the lowercase username and the `AuthMe` columns
/// written at registration.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn save_auth(conn: &Connection, auth: &PlayerAuth) -> Result<(), StoreError> {
    let sql = format!(
        "INSERT INTO {TABLE} (username, realname, password, salt, email, regdate, regip, playerUUID, \
         premiumUUID) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
    );
    let player_uuid = auth.player_uuid.map(|id| uuid_to_string(id.uuid()));
    let premium_uuid = auth.premium_uuid.map(|id| uuid_to_string(id.uuid()));
    conn.execute(
        &sql,
        params![
            normalize_username(&auth.username),
            auth.real_name,
            auth.password,
            auth.salt,
            auth.email,
            auth.reg_date,
            auth.reg_ip,
            player_uuid,
            premium_uuid,
        ],
    )?;
    Ok(())
}

/// Updates the session columns `ip`, `lastlogin` and `realname` for `username`.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn update_session(
    conn: &Connection,
    username: &str,
    ip: &str,
    last_login: Option<i64>,
    real_name: &str,
) -> Result<(), StoreError> {
    let sql = format!(
        "UPDATE {TABLE} SET ip = ?1, lastlogin = ?2, realname = ?3 \
         WHERE username = ?4 COLLATE NOCASE"
    );
    conn.execute(&sql, params![ip, last_login, real_name, username])?;
    Ok(())
}

/// Updates only the `realname` column for `username`.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn update_real_name(
    conn: &Connection,
    username: &str,
    real_name: &str,
) -> Result<(), StoreError> {
    let sql = format!("UPDATE {TABLE} SET realname = ?1 WHERE username = ?2 COLLATE NOCASE");
    conn.execute(&sql, params![real_name, username])?;
    Ok(())
}

/// Updates the stored quit location columns for `username`.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn update_quit_loc(
    conn: &Connection,
    username: &str,
    location: &StoredLocation,
) -> Result<(), StoreError> {
    let sql = format!(
        "UPDATE {TABLE} SET x = ?1, y = ?2, z = ?3, world = ?4, yaw = ?5, pitch = ?6 \
         WHERE username = ?7 COLLATE NOCASE"
    );
    conn.execute(
        &sql,
        params![
            location.x,
            location.y,
            location.z,
            location.world,
            location.yaw,
            location.pitch,
            username,
        ],
    )?;
    Ok(())
}

/// Sets the `isLogged` flag for `username`.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn set_logged(conn: &Connection, username: &str, logged: bool) -> Result<(), StoreError> {
    let sql = format!("UPDATE {TABLE} SET isLogged = ?1 WHERE username = ?2 COLLATE NOCASE");
    conn.execute(&sql, params![i64::from(logged), username])?;
    Ok(())
}

/// Sets the `hasSession` flag for `username`.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn set_session(conn: &Connection, username: &str, has_session: bool) -> Result<(), StoreError> {
    let sql = format!("UPDATE {TABLE} SET hasSession = ?1 WHERE username = ?2 COLLATE NOCASE");
    conn.execute(&sql, params![i64::from(has_session), username])?;
    Ok(())
}

/// Replaces the stored password hash and optional salt for `username`.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn update_password(
    conn: &Connection,
    username: &str,
    hash: &str,
    salt: Option<&str>,
) -> Result<(), StoreError> {
    let sql =
        format!("UPDATE {TABLE} SET password = ?1, salt = ?2 WHERE username = ?3 COLLATE NOCASE");
    conn.execute(&sql, params![hash, salt, username])?;
    Ok(())
}

/// Deletes the account row for `username`; returns whether a row was removed.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn delete_auth(conn: &Connection, username: &str) -> Result<bool, StoreError> {
    let sql = format!("DELETE FROM {TABLE} WHERE username = ?1 COLLATE NOCASE");
    let removed = conn.execute(&sql, params![username])?;
    Ok(removed > 0)
}

/// Lists account names whose registration IP is `ip`, falling back to the last `ip`
/// for legacy rows without a `regip`.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn accounts_by_ip(conn: &Connection, ip: &str) -> Result<Vec<String>, StoreError> {
    let sql = format!(
        "SELECT username FROM {TABLE} \
         WHERE COALESCE(NULLIF(regip, ''), ip) = ?1 COLLATE NOCASE ORDER BY username"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![ip], |row| row.get::<_, String>(0))?;
    let mut names = Vec::new();
    for row in rows {
        names.push(normalize_username(&row?));
    }
    Ok(names)
}

/// Deletes accounts whose last login and registration date are both older than `epoch_ms`;
/// returns the number of deleted rows.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn purge_before(conn: &Connection, epoch_ms: i64) -> Result<usize, StoreError> {
    let sql =
        format!("DELETE FROM {TABLE} WHERE MAX(COALESCE(lastlogin, 0), COALESCE(regdate, 0)) < ?1");
    let removed = conn.execute(&sql, params![epoch_ms])?;
    Ok(removed)
}

/// Resets every stored position to the `(0, 0, 0, "world")` sentinel; returns the number
/// of updated rows.
///
/// # Errors
/// Returns a [`StoreError`] on SQLite failures.
pub fn reset_positions(conn: &Connection) -> Result<usize, StoreError> {
    let sql = format!("UPDATE {TABLE} SET x = 0.0, y = 0.0, z = 0.0, world = 'world'");
    let updated = conn.execute(&sql, [])?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn open_creates_schema_and_clears_logged() -> Result<(), Box<dyn Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("fresh.db");
        let conn = open(&path)?;
        assert!(!exists(&conn, "nobody")?);
        let columns = existing_columns(&conn)?;
        for expected in [
            "id",
            "username",
            "realname",
            "password",
            "salt",
            "ip",
            "lastlogin",
            "regdate",
            "regip",
            "x",
            "y",
            "z",
            "world",
            "yaw",
            "pitch",
            "email",
            "isLogged",
            "hasSession",
            "totp",
            "playerUUID",
            "premiumUUID",
        ] {
            assert!(columns.iter().any(|c| c == expected), "missing {expected}");
        }
        drop(conn);
        let conn = open(&path)?;
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        assert_eq!(mode.to_lowercase(), "wal");
        Ok(())
    }

    #[test]
    fn crud_round_trip() -> Result<(), Box<dyn Error>> {
        let dir = tempfile::tempdir()?;
        let conn = open(&dir.path().join("crud.db"))?;
        let auth = PlayerAuth {
            id: 0,
            username: "Test_Player".to_owned(),
            real_name: "Test_Player".to_owned(),
            password: "hash".to_owned(),
            salt: Some("salt".to_owned()),
            ip: None,
            last_login: None,
            reg_date: 1000,
            reg_ip: Some("1.2.3.4".to_owned()),
            location: StoredLocation::default(),
            email: Some("a@b.c".to_owned()),
            logged: false,
            has_session: false,
            totp: None,
            player_uuid: None,
            premium_uuid: None,
        };
        save_auth(&conn, &auth)?;
        update_real_name(&conn, "TEST_PLAYER", "Test_Player")?;
        assert_eq!(
            get_auth(&conn, "test_player")?.map(|row| row.real_name),
            Some("Test_Player".to_owned())
        );
        assert_eq!(
            conn.query_row(&format!("SELECT COUNT(*) FROM {TABLE}"), [], |row| row
                .get::<_, i64>(0))?,
            1
        );
        assert!(exists(&conn, "test_player")?);
        assert!(
            get_password_hash(&conn, "TEST_PLAYER")?
                .is_some_and(|(h, s)| h == "hash" && s.as_deref() == Some("salt"))
        );
        update_session(&conn, "TEST_player", "5.6.7.8", Some(2000), "Test_Real")?;
        let loc = StoredLocation {
            x: 1.5,
            y: 2.5,
            z: 3.5,
            world: "nether".to_owned(),
            yaw: 4.5,
            pitch: 5.5,
        };
        update_quit_loc(&conn, "test_player", &loc)?;
        set_logged(&conn, "test_player", true)?;
        set_session(&conn, "test_player", true)?;
        update_password(&conn, "test_player", "hash2", None)?;
        let loaded = get_auth(&conn, "TEST_PLAYER")?.ok_or("missing row")?;
        assert_eq!(loaded.username, "test_player");
        assert_eq!(loaded.real_name, "Test_Real");
        assert_eq!(loaded.password, "hash2");
        assert_eq!(loaded.salt, None);
        assert_eq!(loaded.ip.as_deref(), Some("5.6.7.8"));
        assert_eq!(loaded.last_login, Some(2000));
        assert_eq!(loaded.location, loc);
        assert!(loaded.logged);
        assert!(loaded.has_session);
        let accounts = accounts_by_ip(&conn, "1.2.3.4")?;
        assert_eq!(accounts, vec!["test_player".to_owned()]);
        assert_eq!(accounts_by_ip(&conn, "9.9.9.9")?, Vec::<String>::new());
        assert_eq!(purge_before(&conn, 2500)?, 1);
        assert!(!exists(&conn, "test_player")?);
        assert!(!delete_auth(&conn, "test_player")?);
        Ok(())
    }

    #[test]
    fn reset_positions_and_purge_threshold() -> Result<(), Box<dyn Error>> {
        let dir = tempfile::tempdir()?;
        let conn = open(&dir.path().join("purge.db"))?;
        let mut auth = PlayerAuth {
            id: 0,
            username: "old".to_owned(),
            real_name: "Old".to_owned(),
            password: "p".to_owned(),
            salt: None,
            ip: Some("8.8.8.8".to_owned()),
            last_login: None,
            reg_date: 100,
            reg_ip: None,
            location: StoredLocation {
                x: 10.0,
                y: 20.0,
                z: 30.0,
                world: "world_nether".to_owned(),
                yaw: 1.0,
                pitch: 2.0,
            },
            email: None,
            logged: false,
            has_session: false,
            totp: None,
            player_uuid: None,
            premium_uuid: None,
        };
        save_auth(&conn, &auth)?;
        auth.username = "new".to_owned();
        auth.reg_date = 5000;
        save_auth(&conn, &auth)?;
        assert_eq!(purge_before(&conn, 1000)?, 1);
        assert!(exists(&conn, "new")?);
        update_session(&conn, "new", "8.8.8.8", None, "New")?;
        assert_eq!(accounts_by_ip(&conn, "8.8.8.8")?.len(), 1);
        update_quit_loc(&conn, "new", &auth.location)?;
        assert_eq!(reset_positions(&conn)?, 1);
        let loaded = get_auth(&conn, "new")?.ok_or("missing row")?;
        assert!(loaded.location.is_sentinel());
        Ok(())
    }
}
