//! Compatibility tests against `AuthMe`-generated hash vectors and a legacy SQLite fixture.

use std::error::Error;
use std::fs;
use std::path::Path;

use serde_json::Value;
use soulshale_authmereloaded::hash::{
    HashAlgorithm, HashConfig, HashError, VerifyOutcome, hash, verify, verify_configured,
};
use soulshale_authmereloaded::model::{PlayerAuth, StoredLocation};
use soulshale_authmereloaded::store;

const ALGORITHMS: &[&str] = &[
    "ARGON2",
    "ARGON2ID",
    "BCRYPT",
    "BCRYPT2Y",
    "CMW",
    "CRAZYCRYPT1",
    "DOUBLEMD5",
    "DOUBLE_SHA512",
    "IPB3",
    "IPB4",
    "JOOMLA",
    "MD5",
    "MD5VB",
    "MYBB",
    "PBKDF2",
    "PBKDF2BASE64",
    "PBKDF2DJANGO",
    "PHPBB",
    "PHPFUSION",
    "PLAINTEXT",
    "ROYALAUTH",
    "SALTED2MD5",
    "SALTEDSHA256",
    "SALTEDSHA512",
    "SHA1",
    "SHA256",
    "SHA512",
    "SMF",
    "WBB3",
    "WBB4",
    "WORDPRESS",
    "WORDPRESS68",
    "XFBCRYPT",
];

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn load_hashes() -> Result<Value, Box<dyn Error>> {
    let text = fs::read_to_string(fixture_path("hashes.json"))?;
    Ok(serde_json::from_str(&text)?)
}

fn string_field<'a>(value: &'a Value, key: &str) -> Result<&'a str, Box<dyn Error>> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field {key}").into())
}

#[test]
fn all_authme_vectors_verify() -> Result<(), Box<dyn Error>> {
    let fixture = load_hashes()?;
    let username = string_field(&fixture, "username")?;
    let passwords: Vec<String> = fixture
        .get("passwords")
        .and_then(Value::as_array)
        .ok_or("passwords")?
        .iter()
        .map(|value| value.as_str().map(str::to_owned).ok_or("password string"))
        .collect::<Result<_, _>>()?;
    let bogus: Vec<String> = fixture
        .get("bogus_hashes")
        .and_then(Value::as_array)
        .ok_or("bogus_hashes")?
        .iter()
        .map(|value| value.as_str().map(str::to_owned).ok_or("bogus string"))
        .collect::<Result<_, _>>()?;
    let vectors = fixture
        .get("vectors")
        .and_then(Value::as_object)
        .ok_or("vectors")?;
    assert_eq!(vectors.len(), ALGORITHMS.len());

    for name in ALGORITHMS {
        let algo = HashAlgorithm::parse(name).ok_or("unknown algorithm")?;
        assert!(algo.is_supported(), "{name} should be supported");
        let entries = vectors
            .get(*name)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("missing vectors for {name}"))?;
        assert_eq!(entries.len(), passwords.len(), "{name}");
        for (index, entry) in entries.iter().enumerate() {
            let stored_hash = string_field(entry, "hash")?;
            let stored_salt = entry.get("salt").and_then(Value::as_str);
            let password = &passwords[index];
            assert!(
                verify(algo, password, username, stored_hash, stored_salt),
                "{name} positive vector #{index} failed"
            );
            assert!(
                !verify(algo, "wrong-password", username, stored_hash, stored_salt),
                "{name} accepted wrong password #{index}"
            );
            for bad in &bogus {
                assert!(
                    !verify(algo, password, username, bad, stored_salt),
                    "{name} accepted bogus hash with salt: {bad:?}"
                );
                assert!(
                    !verify(algo, password, username, bad, None),
                    "{name} accepted bogus hash without salt: {bad:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn unsupported_algorithms_are_rejected() -> Result<(), Box<dyn Error>> {
    for name in ["CUSTOM", "TWO_FACTOR"] {
        let algo = HashAlgorithm::parse(name).ok_or("unknown algorithm")?;
        assert!(!algo.is_supported());
        assert!(!verify(
            algo,
            "password",
            "test_player00",
            "$SHA$00$00",
            None
        ));
        assert!(matches!(
            hash(algo, "password", "test_player00", &HashConfig::default()),
            Err(HashError::Unsupported(found)) if found == algo
        ));
    }
    Ok(())
}

#[test]
fn newly_generated_hashes_round_trip() -> Result<(), Box<dyn Error>> {
    let cfg = HashConfig {
        pbkdf2_rounds: 100,
        double_md5_salt_length: 8,
        bcrypt_log2_rounds: 4,
    };
    let username = "test_player00";
    let password = "Secret_Pw_1";
    for name in ALGORITHMS {
        let algo = HashAlgorithm::parse(name).ok_or("unknown algorithm")?;
        let (stored_hash, salt) = hash(algo, password, username, &cfg)?;
        assert!(
            verify(algo, password, username, &stored_hash, salt.as_deref()),
            "{name} generated hash failed to verify: {stored_hash}"
        );
        assert!(
            !verify(algo, "Other_Pw_1", username, &stored_hash, salt.as_deref()),
            "{name} generated hash verified a wrong password"
        );
        let expects_salt = matches!(
            algo,
            HashAlgorithm::Salted2Md5
                | HashAlgorithm::SaltedSha256
                | HashAlgorithm::SaltedSha512
                | HashAlgorithm::DoubleSha512
                | HashAlgorithm::Wbb3
                | HashAlgorithm::Smf
                | HashAlgorithm::Ipb3
                | HashAlgorithm::MyBb
                | HashAlgorithm::Ipb4
                | HashAlgorithm::PhpFusion
        );
        assert_eq!(salt.is_some(), expects_salt, "{name} salt presence");
        if algo == HashAlgorithm::Salted2Md5 {
            assert_eq!(
                salt.as_deref().map(str::len),
                Some(cfg.double_md5_salt_length)
            );
        }
        if algo == HashAlgorithm::Bcrypt {
            assert!(stored_hash.starts_with("$2a$04$"), "bcrypt cost from cfg");
        }
        if algo == HashAlgorithm::Ipb4 {
            assert!(stored_hash.starts_with("$2a$13$"), "ipb4 cost");
            assert_eq!(salt.as_deref().map(str::len), Some(22));
        }
        if algo == HashAlgorithm::Wbb4 {
            assert!(stored_hash.starts_with("$2a$08$"), "wbb4 cost");
        }
        if algo == HashAlgorithm::Wordpress68 {
            assert!(stored_hash.starts_with("$wp$2y$10$"), "wordpress68 prefix");
        }
        if matches!(algo, HashAlgorithm::Argon2 | HashAlgorithm::Argon2id) {
            assert!(stored_hash.starts_with('$'));
            assert!(stored_hash.contains("$v=19$m=65536,t=2,p=1$"));
        }
    }
    Ok(())
}

#[test]
fn verify_configured_prefers_current_then_legacy_order() -> Result<(), Box<dyn Error>> {
    let fixture = load_hashes()?;
    let username = string_field(&fixture, "username")?;
    let password = fixture
        .get("passwords")
        .and_then(Value::as_array)
        .and_then(|values| values.first())
        .and_then(Value::as_str)
        .ok_or("password")?;
    let vectors = fixture
        .get("vectors")
        .and_then(Value::as_object)
        .ok_or("vectors")?;
    let sha256 = vectors
        .get("SHA256")
        .and_then(Value::as_array)
        .and_then(|v| v.first())
        .ok_or("sha256")?;
    let md5 = vectors
        .get("MD5")
        .and_then(Value::as_array)
        .and_then(|v| v.first())
        .ok_or("md5")?;
    let sha256_hash = string_field(sha256, "hash")?;
    let md5_hash = string_field(md5, "hash")?;

    assert_eq!(
        verify_configured(
            HashAlgorithm::Sha256,
            &[HashAlgorithm::Md5, HashAlgorithm::Bcrypt],
            password,
            username,
            sha256_hash,
            None
        ),
        VerifyOutcome::Current
    );
    assert_eq!(
        verify_configured(
            HashAlgorithm::Sha256,
            &[HashAlgorithm::Bcrypt, HashAlgorithm::Md5],
            password,
            username,
            md5_hash,
            None
        ),
        VerifyOutcome::Legacy(HashAlgorithm::Md5)
    );
    assert_eq!(
        verify_configured(
            HashAlgorithm::Md5,
            &[HashAlgorithm::Md5],
            password,
            username,
            md5_hash,
            None
        ),
        VerifyOutcome::Current
    );
    assert_eq!(
        verify_configured(
            HashAlgorithm::Sha256,
            &[HashAlgorithm::Md5],
            "wrong",
            username,
            md5_hash,
            None
        ),
        VerifyOutcome::NoMatch
    );
    assert_eq!(
        verify_configured(
            HashAlgorithm::Custom,
            &[HashAlgorithm::TwoFactor, HashAlgorithm::Md5],
            password,
            username,
            md5_hash,
            None
        ),
        VerifyOutcome::Legacy(HashAlgorithm::Md5)
    );
    assert_eq!(
        verify_configured(
            HashAlgorithm::Sha256,
            &[HashAlgorithm::Custom, HashAlgorithm::TwoFactor],
            password,
            username,
            md5_hash,
            None
        ),
        VerifyOutcome::NoMatch
    );
    Ok(())
}

#[test]
fn legacy_fixture_reads_and_normalizes_rows() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("authme_legacy.db");
    fs::copy(fixture_path("authme_legacy.db"), &db_path)?;
    let conn = store::open(&db_path)?;

    assert!(store::exists(&conn, "MYSQL1")?);
    let first = store::get_auth(&conn, "mysql1")?.ok_or("mysql1 missing")?;
    assert_eq!(first.username, "mysql1");
    assert_eq!(first.real_name, "mysql1");
    assert_eq!(first.email.as_deref(), Some("user1@example.com"));
    assert_eq!(first.ip.as_deref(), Some("192.168.4.41"));
    assert_eq!(first.last_login, Some(1_472_992_664_137));
    assert_eq!(first.location.world, "world1");
    assert!(first.password.starts_with("$SHA$"));

    let third = store::get_auth(&conn, "mysql3")?.ok_or("mysql3 missing")?;
    assert_eq!(
        third.email, None,
        "your@email.com sentinel must normalize to empty"
    );

    let upper = store::get_auth(&conn, "MYSQL4")?.ok_or("mysql4 missing")?;
    assert_eq!(upper.username, "mysql4");
    assert_eq!(upper.real_name, "MySQL4");
    assert_eq!(upper.location.x, 25.0);
    assert_eq!(upper.location.z, 17.0);

    // Legacy DB is missing salt/hasSession/totp/playerUUID columns; open must add them.
    store::set_logged(&conn, "mysql1", true)?;
    store::set_session(&conn, "mysql1", true)?;
    store::update_password(&conn, "mysql1", "newhash", Some("newsalt"))?;
    let updated = store::get_auth(&conn, "mysql1")?.ok_or("mysql1 missing")?;
    assert_eq!(updated.password, "newhash");
    assert_eq!(updated.salt.as_deref(), Some("newsalt"));
    assert!(updated.logged);
    assert!(updated.has_session);
    drop(conn);

    let reopened = store::open(&db_path)?;
    let cleared = store::get_auth(&reopened, "mysql1")?.ok_or("mysql1 missing")?;
    assert!(!cleared.logged, "startup must clear isLogged");
    assert!(cleared.has_session, "startup must keep hasSession");
    Ok(())
}

#[test]
fn store_round_trip_and_purge() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let conn = store::open(&dir.path().join("roundtrip.db"))?;
    let auth = PlayerAuth {
        id: 0,
        username: "Round_Trip".to_owned(),
        real_name: "Round_Trip".to_owned(),
        password: "hash1".to_owned(),
        salt: Some("salt1".to_owned()),
        ip: None,
        last_login: None,
        reg_date: 10,
        reg_ip: Some("10.0.0.1".to_owned()),
        location: StoredLocation::default(),
        email: Some("round@trip.test".to_owned()),
        logged: false,
        has_session: false,
        totp: None,
        player_uuid: None,
        premium_uuid: None,
    };
    store::save_auth(&conn, &auth)?;
    assert!(store::exists(&conn, "round_trip")?);
    store::update_session(&conn, "ROUND_TRIP", "10.0.0.2", Some(15), "Round_Real")?;
    let location = StoredLocation {
        x: 4.0,
        y: 5.0,
        z: 6.0,
        world: "custom".to_owned(),
        yaw: 7.0,
        pitch: 8.0,
    };
    store::update_quit_loc(&conn, "round_trip", &location)?;
    store::set_logged(&conn, "round_trip", true)?;
    store::set_session(&conn, "round_trip", true)?;
    store::update_password(&conn, "round_trip", "hash2", Some("salt2"))?;
    let loaded = store::get_auth(&conn, "round_trip")?.ok_or("missing")?;
    assert_eq!(loaded.real_name, "Round_Real");
    assert_eq!(loaded.password, "hash2");
    assert_eq!(loaded.salt.as_deref(), Some("salt2"));
    assert_eq!(loaded.ip.as_deref(), Some("10.0.0.2"));
    assert_eq!(loaded.last_login, Some(15));
    assert_eq!(loaded.location, location);
    assert!(loaded.logged);
    assert!(loaded.has_session);
    assert_eq!(
        store::accounts_by_ip(&conn, "10.0.0.1")?,
        vec!["round_trip".to_owned()]
    );
    assert!(store::get_password_hash(&conn, "round_trip")?.is_some());
    assert_eq!(store::reset_positions(&conn)?, 1);
    let reset = store::get_auth(&conn, "round_trip")?.ok_or("missing")?;
    assert!(reset.location.is_sentinel());
    assert_eq!(store::purge_before(&conn, 20)?, 1);
    assert!(!store::exists(&conn, "round_trip")?);
    assert!(!store::delete_auth(&conn, "round_trip")?);
    Ok(())
}
