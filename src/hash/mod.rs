//! Password hashing and verification compatible with `AuthMeReloaded`.
//!
//! Wave 0 contract; slice 1A implements the algorithms in `src/hash/`.

use std::fmt;

use serde::{Deserialize, Serialize};

mod util;

use util::{
    argon2_derive, ascii_lossy_bytes, b64_decode, b64_decode_nopad, b64_encode, b64_encode_nopad,
    bcrypt_b64_decode, bcrypt_hash, bcrypt_hash_with_salt, bcrypt_verify, crypt_wordpress, ct_eq,
    ct_eq_str, from_hex, hmac_sha256, hmac_sha384, latin1_bytes, md5_hex, pbkdf2_sha256,
    phpass_phpbb_verify, random_alnum, random_bytes, random_hex, random_lower_alnum, sha1_hex,
    sha256_hex, sha512_hex, sha512_raw, split_java, tagged_hash, to_hex, to_hex_upper,
    wordpress_setting,
};

const ARGON2_MEMORY_KB: u32 = 65536;
const ARGON2_ITERATIONS: u32 = 2;
const ARGON2_PARALLELISM: u32 = 1;
const ARGON2_SALT_BYTES: usize = 16;
const ARGON2_HASH_BYTES: usize = 32;
const PBKDF2_DEFAULT_ROUNDS: u32 = 10_000;
const PBKDF2_BASE64_DEFAULT_ROUNDS: u32 = 120_000;
const PBKDF2_DJANGO_ROUNDS: u32 = 24_000;

/// `AuthMe` `HashAlgorithm` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum HashAlgorithm {
    Argon2,
    Argon2id,
    Bcrypt,
    Bcrypt2y,
    Cmw,
    CrazyCrypt1,
    Ipb3,
    Ipb4,
    Joomla,
    Md5vb,
    MyBb,
    Pbkdf2,
    Pbkdf2Base64,
    Pbkdf2Django,
    PhpBb,
    PhpFusion,
    RoyalAuth,
    Salted2Md5,
    SaltedSha256,
    SaltedSha512,
    Sha256,
    DoubleSha512,
    Smf,
    TwoFactor,
    Wbb3,
    Wbb4,
    Wordpress,
    Wordpress68,
    XfbCrypt,
    Custom,
    DoubleMd5,
    Md5,
    PlainText,
    Sha1,
    Sha512,
}

impl HashAlgorithm {
    /// Parses an `AuthMe` algorithm name, case-insensitively.
    pub fn parse(text: &str) -> Option<Self> {
        let upper = text.trim().to_ascii_uppercase();
        Some(match upper.as_str() {
            "ARGON2" => Self::Argon2,
            "ARGON2ID" => Self::Argon2id,
            "BCRYPT" => Self::Bcrypt,
            "BCRYPT2Y" => Self::Bcrypt2y,
            "CMW" => Self::Cmw,
            "CRAZYCRYPT1" => Self::CrazyCrypt1,
            "IPB3" => Self::Ipb3,
            "IPB4" => Self::Ipb4,
            "JOOMLA" => Self::Joomla,
            "MD5VB" => Self::Md5vb,
            "MYBB" => Self::MyBb,
            "PBKDF2" => Self::Pbkdf2,
            "PBKDF2BASE64" => Self::Pbkdf2Base64,
            "PBKDF2DJANGO" => Self::Pbkdf2Django,
            "PHPBB" => Self::PhpBb,
            "PHPFUSION" => Self::PhpFusion,
            "ROYALAUTH" => Self::RoyalAuth,
            "SALTED2MD5" => Self::Salted2Md5,
            "SALTEDSHA256" => Self::SaltedSha256,
            "SALTEDSHA512" => Self::SaltedSha512,
            "SHA256" => Self::Sha256,
            "DOUBLE_SHA512" => Self::DoubleSha512,
            "SMF" => Self::Smf,
            "TWO_FACTOR" => Self::TwoFactor,
            "WBB3" => Self::Wbb3,
            "WBB4" => Self::Wbb4,
            "WORDPRESS" => Self::Wordpress,
            "WORDPRESS68" => Self::Wordpress68,
            "XFBCRYPT" => Self::XfbCrypt,
            "CUSTOM" => Self::Custom,
            "DOUBLEMD5" => Self::DoubleMd5,
            "MD5" => Self::Md5,
            "PLAINTEXT" => Self::PlainText,
            "SHA1" => Self::Sha1,
            "SHA512" => Self::Sha512,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Argon2 => "ARGON2",
            Self::Argon2id => "ARGON2ID",
            Self::Bcrypt => "BCRYPT",
            Self::Bcrypt2y => "BCRYPT2Y",
            Self::Cmw => "CMW",
            Self::CrazyCrypt1 => "CRAZYCRYPT1",
            Self::Ipb3 => "IPB3",
            Self::Ipb4 => "IPB4",
            Self::Joomla => "JOOMLA",
            Self::Md5vb => "MD5VB",
            Self::MyBb => "MYBB",
            Self::Pbkdf2 => "PBKDF2",
            Self::Pbkdf2Base64 => "PBKDF2BASE64",
            Self::Pbkdf2Django => "PBKDF2DJANGO",
            Self::PhpBb => "PHPBB",
            Self::PhpFusion => "PHPFUSION",
            Self::RoyalAuth => "ROYALAUTH",
            Self::Salted2Md5 => "SALTED2MD5",
            Self::SaltedSha256 => "SALTEDSHA256",
            Self::SaltedSha512 => "SALTEDSHA512",
            Self::Sha256 => "SHA256",
            Self::DoubleSha512 => "DOUBLE_SHA512",
            Self::Smf => "SMF",
            Self::TwoFactor => "TWO_FACTOR",
            Self::Wbb3 => "WBB3",
            Self::Wbb4 => "WBB4",
            Self::Wordpress => "WORDPRESS",
            Self::Wordpress68 => "WORDPRESS68",
            Self::XfbCrypt => "XFBCRYPT",
            Self::Custom => "CUSTOM",
            Self::DoubleMd5 => "DOUBLEMD5",
            Self::Md5 => "MD5",
            Self::PlainText => "PLAINTEXT",
            Self::Sha1 => "SHA1",
            Self::Sha512 => "SHA512",
        }
    }

    /// Whether this crate can verify and create hashes for the algorithm.
    pub fn is_supported(self) -> bool {
        !matches!(self, Self::Custom | Self::TwoFactor)
    }
}

impl TryFrom<String> for HashAlgorithm {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or_else(|| format!("unknown hash algorithm {value:?}"))
    }
}

impl From<HashAlgorithm> for String {
    fn from(value: HashAlgorithm) -> Self {
        value.as_str().to_owned()
    }
}

/// Parameters for algorithms that create new hashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashConfig {
    pub pbkdf2_rounds: u32,
    pub double_md5_salt_length: usize,
    pub bcrypt_log2_rounds: u32,
}

impl Default for HashConfig {
    fn default() -> Self {
        Self {
            pbkdf2_rounds: 10000,
            double_md5_salt_length: 8,
            bcrypt_log2_rounds: 12,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashError {
    Unsupported(HashAlgorithm),
    InvalidHash(String),
    Rng,
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(algo) => {
                write!(f, "hash algorithm {} is not supported", algo.as_str())
            }
            Self::InvalidHash(reason) => write!(f, "invalid hash: {reason}"),
            Self::Rng => write!(f, "failed to obtain random bytes"),
        }
    }
}

impl std::error::Error for HashError {}

/// Result of checking a password against the configured and legacy algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// Matched the configured algorithm.
    Current,
    /// Matched a legacy algorithm; the caller rehashes with the configured one.
    Legacy(HashAlgorithm),
    /// No match.
    NoMatch,
}

fn sha256_tagged(password: &str, salt: &str) -> String {
    let inner = sha256_hex(password.as_bytes());
    tagged_hash(
        "$SHA$",
        salt,
        &sha256_hex(format!("{inner}{salt}").as_bytes()),
    )
}

fn md5vb_tagged(password: &str, salt: &str) -> String {
    let inner = md5_hex(password.as_bytes());
    tagged_hash(
        "$MD5vb$",
        salt,
        &md5_hex(format!("{inner}{salt}").as_bytes()),
    )
}

fn md5_salted(password: &str, salt: &str) -> String {
    let inner = md5_hex(password.as_bytes());
    md5_hex(format!("{inner}{salt}").as_bytes())
}

fn sha512_double_salted(password: &str, salt: &str) -> String {
    let inner = sha512_hex(password.as_bytes());
    sha512_hex(format!("{inner}{salt}").as_bytes())
}

fn joomla_hash(password: &str, salt: &str) -> String {
    let digest = md5_hex(format!("{password}{salt}").as_bytes());
    format!("{digest}:{salt}")
}

fn wbb3_hash(password: &str, salt: &str) -> String {
    let inner = sha1_hex(password.as_bytes());
    let middle = sha1_hex(format!("{salt}{inner}").as_bytes());
    sha1_hex(format!("{salt}{middle}").as_bytes())
}

fn md5_double_salt_hash(password: &str, salt: &str) -> String {
    let salt_digest = md5_hex(salt.as_bytes());
    let password_digest = md5_hex(password.as_bytes());
    md5_hex(format!("{salt_digest}{password_digest}").as_bytes())
}

fn phpfusion_hash(password: &str, salt: &str) -> Option<String> {
    let key = sha1_hex(salt.as_bytes());
    let digest = hmac_sha256(key.as_bytes(), &ascii_lossy_bytes(password))?;
    Some(to_hex(&digest))
}

fn crazycrypt1_hash(password: &str, name: &str) -> String {
    let text = format!("ÜÄaeut//&/=I {password}7421€547{name}__+IÄIH§%NK {password}");
    // AuthMe passes String.length() (UTF-16 code units) as the byte count: preserve the truncation.
    let length = text.encode_utf16().count();
    let bytes = text.as_bytes();
    let end = length.min(bytes.len());
    to_hex(&sha512_raw(&bytes[..end]))
}

fn royalauth_hash(password: &str) -> String {
    let mut current = password.to_owned();
    for _ in 0..25 {
        current = sha512_hex(current.as_bytes());
    }
    current
}

fn smf_hash(password: &str, name: &str) -> String {
    sha1_hex(format!("{}{password}", name.to_lowercase()).as_bytes())
}

fn wordpress68_prehash(password: &str) -> Option<String> {
    let digest = hmac_sha384(b"wp-sha384", password.as_bytes())?;
    Some(b64_encode(&digest))
}

fn wbb4_hash(password: &str, salt: [u8; 16]) -> Result<String, HashError> {
    let first = bcrypt_hash_with_salt(password.as_bytes(), bcrypt::Version::TwoA, 8, salt)?;
    bcrypt_hash_with_salt(first.as_bytes(), bcrypt::Version::TwoA, 8, salt)
}

fn verify_sha256_tagged(password: &str, stored: &str) -> bool {
    let parts = split_java(stored, '$');
    if parts.len() != 4 {
        return false;
    }
    ct_eq_str(stored, &sha256_tagged(password, parts[2]))
}

fn verify_md5vb_tagged(password: &str, stored: &str) -> bool {
    let parts = split_java(stored, '$');
    if parts.len() != 4 {
        return false;
    }
    ct_eq_str(stored, &md5vb_tagged(password, parts[2]))
}

fn verify_joomla(password: &str, stored: &str) -> bool {
    let parts = split_java(stored, ':');
    if parts.len() != 2 {
        return false;
    }
    ct_eq_str(stored, &joomla_hash(password, parts[1]))
}

fn parse_argon2_params(text: &str) -> Option<(u32, u32, u32)> {
    let mut memory = 0u32;
    let mut iterations = 0u32;
    let mut parallelism = 0u32;
    for item in text.split(',') {
        let (key, value) = item.split_once('=')?;
        let value = value.parse::<u32>().ok()?;
        match key {
            "m" => memory = value,
            "t" => iterations = value,
            "p" => parallelism = value,
            _ => {}
        }
    }
    if memory == 0 || iterations == 0 || parallelism == 0 {
        return None;
    }
    Some((memory, iterations, parallelism))
}

fn verify_argon2(password: &str, stored: &str, ident: &str, algorithm: argon2::Algorithm) -> bool {
    let parts = split_java(stored, '$');
    if parts.len() != 6 || parts[1] != ident {
        return false;
    }
    let Some((memory, iterations, parallelism)) = parse_argon2_params(parts[3]) else {
        return false;
    };
    let Some(salt) = b64_decode_nopad(parts[4]) else {
        return false;
    };
    let Some(expected) = b64_decode_nopad(parts[5]) else {
        return false;
    };
    if expected.is_empty() {
        return false;
    }
    let Some(computed) = argon2_derive(
        algorithm,
        password.as_bytes(),
        &salt,
        memory,
        iterations,
        parallelism,
        expected.len(),
    ) else {
        return false;
    };
    ct_eq(&computed, &expected)
}

fn verify_pbkdf2(password: &str, stored: &str) -> bool {
    let parts = split_java(stored, '$');
    if parts.len() != 4 {
        return false;
    }
    let Ok(iterations) = parts[1].parse::<u32>() else {
        return false;
    };
    let Some(expected) = from_hex(parts[3]) else {
        return false;
    };
    let computed = pbkdf2_sha256(
        password.as_bytes(),
        parts[2].as_bytes(),
        iterations,
        expected.len(),
    );
    ct_eq(&computed, &expected)
}

fn verify_pbkdf2_base64(password: &str, stored: &str) -> bool {
    let parts = split_java(stored, '$');
    if parts.len() != 4 {
        return false;
    }
    let Ok(iterations) = parts[1].parse::<u32>() else {
        return false;
    };
    let Some(salt) = b64_decode(parts[2]) else {
        return false;
    };
    let Some(expected) = b64_decode(parts[3]) else {
        return false;
    };
    let computed = pbkdf2_sha256(password.as_bytes(), &salt, iterations, expected.len());
    ct_eq(&computed, &expected)
}

fn verify_pbkdf2_django(password: &str, stored: &str) -> bool {
    let parts = split_java(stored, '$');
    if parts.len() != 4 {
        return false;
    }
    let Ok(iterations) = parts[1].parse::<u32>() else {
        return false;
    };
    let Some(expected) = b64_decode(parts[3]) else {
        return false;
    };
    let salt = ascii_lossy_bytes(parts[2]);
    let computed = pbkdf2_sha256(
        &ascii_lossy_bytes(password),
        &salt,
        iterations,
        expected.len(),
    );
    ct_eq(&computed, &expected)
}

fn verify_phpbb(password: &str, stored: &str) -> bool {
    if stored.len() == 60 && stored.starts_with("$2") {
        bcrypt_verify(password, stored)
    } else if stored.len() == 34 {
        phpass_phpbb_verify(password, stored)
    } else {
        ct_eq_str(stored, &md5_hex(&latin1_bytes(password)))
    }
}

fn verify_wordpress68(password: &str, stored: &str) -> bool {
    let Some(hash) = stored.strip_prefix("$wp") else {
        return false;
    };
    wordpress68_prehash(password).is_some_and(|prehash| bcrypt_verify(&prehash, hash))
}

fn verify_wbb4(password: &str, stored: &str) -> bool {
    let Some(salt_text) = stored.get(7..29) else {
        return false;
    };
    let Some(salt_bytes) = bcrypt_b64_decode(salt_text) else {
        return false;
    };
    let Ok(salt) = <[u8; 16]>::try_from(salt_bytes.as_slice()) else {
        return false;
    };
    wbb4_hash(password, salt).is_ok_and(|computed| ct_eq_str(stored, &computed))
}

fn verify_plaintext(password: &str, stored: &str) -> bool {
    ct_eq_str(stored, password) || ct_eq(stored.as_bytes(), &ascii_lossy_bytes(password))
}

/// Verifies one password against a stored hash and optional salt.
pub fn verify(
    algo: HashAlgorithm,
    password: &str,
    name_lowercase: &str,
    stored_hash: &str,
    stored_salt: Option<&str>,
) -> bool {
    match algo {
        HashAlgorithm::Custom | HashAlgorithm::TwoFactor => false,
        HashAlgorithm::Sha256 => verify_sha256_tagged(password, stored_hash),
        HashAlgorithm::Md5vb => verify_md5vb_tagged(password, stored_hash),
        HashAlgorithm::Salted2Md5 => {
            stored_salt.is_some_and(|salt| ct_eq_str(stored_hash, &md5_salted(password, salt)))
        }
        HashAlgorithm::SaltedSha256 => stored_salt.is_some_and(|salt| {
            ct_eq_str(
                stored_hash,
                &sha256_hex(format!("{password}{salt}").as_bytes()),
            )
        }),
        HashAlgorithm::SaltedSha512 => stored_salt.is_some_and(|salt| {
            ct_eq_str(
                stored_hash,
                &sha512_hex(format!("{password}{salt}").as_bytes()),
            )
        }),
        HashAlgorithm::DoubleSha512 => stored_salt
            .is_some_and(|salt| ct_eq_str(stored_hash, &sha512_double_salted(password, salt))),
        HashAlgorithm::DoubleMd5 => ct_eq_str(
            stored_hash,
            &md5_hex(md5_hex(password.as_bytes()).as_bytes()),
        ),
        HashAlgorithm::Md5 => ct_eq_str(stored_hash, &md5_hex(password.as_bytes())),
        HashAlgorithm::Sha1 => ct_eq_str(stored_hash, &sha1_hex(password.as_bytes())),
        HashAlgorithm::Sha512 => ct_eq_str(stored_hash, &sha512_hex(password.as_bytes())),
        HashAlgorithm::PlainText => verify_plaintext(password, stored_hash),
        HashAlgorithm::Cmw => ct_eq_str(
            stored_hash,
            &md5_hex(sha1_hex(password.as_bytes()).as_bytes()),
        ),
        HashAlgorithm::RoyalAuth => ct_eq_str(stored_hash, &royalauth_hash(password)),
        HashAlgorithm::CrazyCrypt1 => {
            ct_eq_str(stored_hash, &crazycrypt1_hash(password, name_lowercase))
        }
        HashAlgorithm::Joomla => verify_joomla(password, stored_hash),
        HashAlgorithm::Wbb3 => {
            stored_salt.is_some_and(|salt| ct_eq_str(stored_hash, &wbb3_hash(password, salt)))
        }
        HashAlgorithm::Smf => ct_eq_str(stored_hash, &smf_hash(password, name_lowercase)),
        HashAlgorithm::Ipb3 | HashAlgorithm::MyBb => stored_salt
            .is_some_and(|salt| ct_eq_str(stored_hash, &md5_double_salt_hash(password, salt))),
        HashAlgorithm::Ipb4
        | HashAlgorithm::Bcrypt
        | HashAlgorithm::Bcrypt2y
        | HashAlgorithm::XfbCrypt => bcrypt_verify(password, stored_hash),
        HashAlgorithm::PhpBb => verify_phpbb(password, stored_hash),
        HashAlgorithm::PhpFusion => stored_salt.is_some_and(|salt| {
            phpfusion_hash(password, salt).is_some_and(|hash| ct_eq_str(stored_hash, &hash))
        }),
        HashAlgorithm::Pbkdf2 => verify_pbkdf2(password, stored_hash),
        HashAlgorithm::Pbkdf2Base64 => verify_pbkdf2_base64(password, stored_hash),
        HashAlgorithm::Pbkdf2Django => verify_pbkdf2_django(password, stored_hash),
        HashAlgorithm::Argon2 => {
            verify_argon2(password, stored_hash, "argon2i", argon2::Algorithm::Argon2i)
        }
        HashAlgorithm::Argon2id => verify_argon2(
            password,
            stored_hash,
            "argon2id",
            argon2::Algorithm::Argon2id,
        ),
        HashAlgorithm::Wordpress => ct_eq_str(stored_hash, &crypt_wordpress(password, stored_hash)),
        HashAlgorithm::Wordpress68 => verify_wordpress68(password, stored_hash),
        HashAlgorithm::Wbb4 => verify_wbb4(password, stored_hash),
    }
}

fn argon2_hash(
    algorithm: argon2::Algorithm,
    ident: &str,
    password: &str,
) -> Result<(String, Option<String>), HashError> {
    let mut salt = [0u8; ARGON2_SALT_BYTES];
    random_bytes(&mut salt)?;
    let derived = argon2_derive(
        algorithm,
        password.as_bytes(),
        &salt,
        ARGON2_MEMORY_KB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        ARGON2_HASH_BYTES,
    )
    .ok_or_else(|| HashError::InvalidHash("argon2 derivation failed".to_owned()))?;
    let salt_b64 = b64_encode_nopad(&salt);
    let hash_b64 = b64_encode_nopad(&derived);
    let hash = format!(
        "${ident}$v=19$m={ARGON2_MEMORY_KB},t={ARGON2_ITERATIONS},p={ARGON2_PARALLELISM}${salt_b64}${hash_b64}"
    );
    Ok((hash, None))
}

/// Creates a new hash and optional salt with the configured algorithm.
pub fn hash(
    algo: HashAlgorithm,
    password: &str,
    name_lowercase: &str,
    cfg: &HashConfig,
) -> Result<(String, Option<String>), HashError> {
    match algo {
        HashAlgorithm::Custom | HashAlgorithm::TwoFactor => Err(HashError::Unsupported(algo)),
        HashAlgorithm::Sha256 => {
            let salt = random_hex(16)?;
            Ok((sha256_tagged(password, &salt), None))
        }
        HashAlgorithm::Md5vb => {
            let salt = random_hex(16)?;
            Ok((md5vb_tagged(password, &salt), None))
        }
        HashAlgorithm::Salted2Md5 => {
            let salt = random_hex(cfg.double_md5_salt_length)?;
            Ok((md5_salted(password, &salt), Some(salt)))
        }
        HashAlgorithm::SaltedSha256 => {
            let salt = random_hex(32)?;
            let hash = sha256_hex(format!("{password}{salt}").as_bytes());
            Ok((hash, Some(salt)))
        }
        HashAlgorithm::SaltedSha512 => {
            let salt = random_hex(32)?;
            let hash = sha512_hex(format!("{password}{salt}").as_bytes());
            Ok((hash, Some(salt)))
        }
        HashAlgorithm::DoubleSha512 => {
            let salt = random_hex(32)?;
            Ok((sha512_double_salted(password, &salt), Some(salt)))
        }
        HashAlgorithm::DoubleMd5 => Ok((md5_hex(md5_hex(password.as_bytes()).as_bytes()), None)),
        HashAlgorithm::Md5 => Ok((md5_hex(password.as_bytes()), None)),
        HashAlgorithm::Sha1 => Ok((sha1_hex(password.as_bytes()), None)),
        HashAlgorithm::Sha512 => Ok((sha512_hex(password.as_bytes()), None)),
        HashAlgorithm::PlainText => Ok((password.to_owned(), None)),
        HashAlgorithm::Cmw => Ok((md5_hex(sha1_hex(password.as_bytes()).as_bytes()), None)),
        HashAlgorithm::RoyalAuth => Ok((royalauth_hash(password), None)),
        HashAlgorithm::CrazyCrypt1 => Ok((crazycrypt1_hash(password, name_lowercase), None)),
        HashAlgorithm::Joomla => {
            let salt = random_hex(32)?;
            Ok((joomla_hash(password, &salt), None))
        }
        HashAlgorithm::Wbb3 => {
            let salt = random_hex(40)?;
            Ok((wbb3_hash(password, &salt), Some(salt)))
        }
        HashAlgorithm::Smf => {
            let salt = random_lower_alnum(4)?;
            Ok((smf_hash(password, name_lowercase), Some(salt)))
        }
        HashAlgorithm::Ipb3 => {
            let salt = random_hex(5)?;
            Ok((md5_double_salt_hash(password, &salt), Some(salt)))
        }
        HashAlgorithm::MyBb => {
            let salt = random_alnum(8)?;
            Ok((md5_double_salt_hash(password, &salt), Some(salt)))
        }
        HashAlgorithm::Ipb4 => {
            let mut raw_salt = [0u8; 16];
            random_bytes(&mut raw_salt)?;
            let parts = bcrypt::hash_with_salt(password.as_bytes(), 13, raw_salt)
                .map_err(|err| HashError::InvalidHash(format!("bcrypt: {err}")))?;
            let hash = parts.format_for_version(bcrypt::Version::TwoA);
            Ok((hash, Some(parts.get_salt())))
        }
        HashAlgorithm::Bcrypt => {
            let hash = bcrypt_hash(
                password.as_bytes(),
                bcrypt::Version::TwoA,
                cfg.bcrypt_log2_rounds,
            )?;
            Ok((hash, None))
        }
        HashAlgorithm::Bcrypt2y | HashAlgorithm::PhpBb => {
            let hash = bcrypt_hash(password.as_bytes(), bcrypt::Version::TwoY, 10)?;
            Ok((hash, None))
        }
        HashAlgorithm::XfbCrypt => {
            let hash = bcrypt_hash(password.as_bytes(), bcrypt::Version::TwoA, 10)?;
            Ok((hash, None))
        }
        HashAlgorithm::Wbb4 => {
            let mut salt = [0u8; 16];
            random_bytes(&mut salt)?;
            Ok((wbb4_hash(password, salt)?, None))
        }
        HashAlgorithm::PhpFusion => {
            let salt = random_hex(12)?;
            let hash = phpfusion_hash(password, &salt)
                .ok_or_else(|| HashError::InvalidHash("hmac failed".to_owned()))?;
            Ok((hash, Some(salt)))
        }
        HashAlgorithm::Pbkdf2 => {
            let rounds = if cfg.pbkdf2_rounds > 0 {
                cfg.pbkdf2_rounds
            } else {
                PBKDF2_DEFAULT_ROUNDS
            };
            let salt = random_hex(16)?;
            let derived = pbkdf2_sha256(password.as_bytes(), salt.as_bytes(), rounds, 64);
            let hash = format!("pbkdf2_sha256${rounds}${salt}${}", to_hex_upper(&derived));
            Ok((hash, None))
        }
        HashAlgorithm::Pbkdf2Base64 => {
            let rounds = if cfg.pbkdf2_rounds > 0 {
                cfg.pbkdf2_rounds
            } else {
                PBKDF2_BASE64_DEFAULT_ROUNDS
            };
            let mut raw_salt = [0u8; 16];
            random_bytes(&mut raw_salt)?;
            let salt = b64_encode(&raw_salt);
            let derived = pbkdf2_sha256(password.as_bytes(), &raw_salt, rounds, 32);
            let hash = format!("pbkdf2${rounds}${salt}${}", b64_encode(&derived));
            Ok((hash, None))
        }
        HashAlgorithm::Pbkdf2Django => {
            let salt = random_hex(12)?;
            let derived = pbkdf2_sha256(
                &ascii_lossy_bytes(password),
                salt.as_bytes(),
                PBKDF2_DJANGO_ROUNDS,
                32,
            );
            let hash = format!(
                "pbkdf2_sha256${PBKDF2_DJANGO_ROUNDS}${salt}${}",
                b64_encode(&derived)
            );
            Ok((hash, None))
        }
        HashAlgorithm::Argon2 => argon2_hash(argon2::Algorithm::Argon2i, "argon2i", password),
        HashAlgorithm::Argon2id => argon2_hash(argon2::Algorithm::Argon2id, "argon2id", password),
        HashAlgorithm::Wordpress => {
            let setting = wordpress_setting()?;
            Ok((crypt_wordpress(password, &setting), None))
        }
        HashAlgorithm::Wordpress68 => {
            let prehash = wordpress68_prehash(password)
                .ok_or_else(|| HashError::InvalidHash("hmac failed".to_owned()))?;
            let bcrypt = bcrypt_hash(prehash.as_bytes(), bcrypt::Version::TwoY, 10)?;
            Ok((format!("$wp{bcrypt}"), None))
        }
    }
}

/// Verifies against the configured algorithm first, then each legacy algorithm in order.
pub fn verify_configured(
    current: HashAlgorithm,
    legacy: &[HashAlgorithm],
    password: &str,
    name_lowercase: &str,
    stored_hash: &str,
    stored_salt: Option<&str>,
) -> VerifyOutcome {
    if current.is_supported() && verify(current, password, name_lowercase, stored_hash, stored_salt)
    {
        return VerifyOutcome::Current;
    }
    for algo in legacy {
        if *algo != current
            && algo.is_supported()
            && verify(*algo, password, name_lowercase, stored_hash, stored_salt)
        {
            return VerifyOutcome::Legacy(*algo);
        }
    }
    VerifyOutcome::NoMatch
}
