//! Password hashing and verification compatible with `AuthMeReloaded`.
//!
//! Wave 0 contract; slice 1A implements the algorithms in `src/hash/`.

use std::fmt;

use serde::{Deserialize, Serialize};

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

/// Verifies one password against a stored hash and optional salt.
pub fn verify(
    _algo: HashAlgorithm,
    _password: &str,
    _name_lowercase: &str,
    _stored_hash: &str,
    _stored_salt: Option<&str>,
) -> bool {
    false
}

/// Creates a new hash and optional salt with the configured algorithm.
pub fn hash(
    algo: HashAlgorithm,
    _password: &str,
    _name_lowercase: &str,
    _cfg: &HashConfig,
) -> Result<(String, Option<String>), HashError> {
    Err(HashError::Unsupported(algo))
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
