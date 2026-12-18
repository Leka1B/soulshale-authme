//! Internal helpers shared by the `AuthMe` hash implementations.

use base64::Engine as _;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::HashError;

const HEX: &[u8; 16] = b"0123456789abcdef";
const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const ALNUM: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER_ALNUM: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

const BCRYPT_B64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::BCRYPT,
    base64::engine::general_purpose::NO_PAD,
);

pub(super) fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

pub(super) fn from_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(super) fn md5_hex(data: &[u8]) -> String {
    to_hex(&Md5::digest(data))
}

pub(super) fn sha1_hex(data: &[u8]) -> String {
    to_hex(&Sha1::digest(data))
}

pub(super) fn sha256_hex(data: &[u8]) -> String {
    to_hex(&Sha256::digest(data))
}

pub(super) fn sha512_hex(data: &[u8]) -> String {
    to_hex(&Sha512::digest(data))
}

pub(super) fn sha512_raw(data: &[u8]) -> Vec<u8> {
    Sha512::digest(data).to_vec()
}

pub(super) fn hmac_sha256(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    mac.update(data);
    Some(mac.finalize().into_bytes().to_vec())
}

pub(super) fn hmac_sha384(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut mac = Hmac::<Sha384>::new_from_slice(key).ok()?;
    mac.update(data);
    Some(mac.finalize().into_bytes().to_vec())
}

pub(super) fn pbkdf2_sha256(password: &[u8], salt: &[u8], rounds: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, rounds, &mut out);
    out
}

pub(super) fn argon2_derive(
    algorithm: argon2::Algorithm,
    password: &[u8],
    salt: &[u8],
    memory_kb: u32,
    iterations: u32,
    parallelism: u32,
    hash_len: usize,
) -> Option<Vec<u8>> {
    let params = argon2::Params::new(memory_kb, iterations, parallelism, Some(hash_len)).ok()?;
    let argon = argon2::Argon2::new(algorithm, argon2::Version::V0x13, params);
    let mut out = vec![0u8; hash_len];
    argon.hash_password_into(password, salt, &mut out).ok()?;
    Some(out)
}

pub(super) fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (l, r) in left.iter().zip(right) {
        diff |= l ^ r;
    }
    diff == 0
}

pub(super) fn ct_eq_str(left: &str, right: &str) -> bool {
    ct_eq(left.as_bytes(), right.as_bytes())
}

pub(super) fn random_bytes(buffer: &mut [u8]) -> Result<(), HashError> {
    getrandom::getrandom(buffer).map_err(|_| HashError::Rng)
}

pub(super) fn random_hex(len: usize) -> Result<String, HashError> {
    random_from(len, HEX)
}

pub(super) fn random_alnum(len: usize) -> Result<String, HashError> {
    random_from(len, ALNUM)
}

pub(super) fn random_lower_alnum(len: usize) -> Result<String, HashError> {
    random_from(len, LOWER_ALNUM)
}

fn random_from(len: usize, chars: &[u8]) -> Result<String, HashError> {
    let mut out = String::with_capacity(len);
    let mut buffer = [0u8; 32];
    while out.len() < len {
        random_bytes(&mut buffer)?;
        for &byte in &buffer {
            if out.len() == len {
                break;
            }
            let index = usize::from(byte) % chars.len();
            out.push(char::from(chars[index]));
        }
    }
    Ok(out)
}

pub(super) fn b64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub(super) fn b64_encode_nopad(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(data)
}

pub(super) fn b64_decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

/// Decodes `Base64` that may omit trailing `=` padding, like `Java`'s `Base64` wrapper in
/// `AuthMe`'s `Argon2` implementation.
pub(super) fn b64_decode_nopad(text: &str) -> Option<Vec<u8>> {
    let mut padded = text.to_owned();
    match padded.len() % 4 {
        2 => padded.push_str("=="),
        3 => padded.push('='),
        _ => {}
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded)
        .ok()
}

pub(super) fn bcrypt_b64_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() != 22 {
        return None;
    }
    BCRYPT_B64.decode(text).ok()
}

/// Mirrors `Java`'s `String.split`: trailing empty fields are dropped.
pub(super) fn split_java(text: &str, delimiter: char) -> Vec<&str> {
    let mut parts: Vec<&str> = text.split(delimiter).collect();
    while parts.last().is_some_and(|part| part.is_empty()) {
        parts.pop();
    }
    parts
}

/// Mirrors `Java`'s `String.getBytes(StandardCharsets.US_ASCII)` replacement behaviour.
pub(super) fn ascii_lossy_bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(b'?'))
        .collect()
}

/// Mirrors `Java`'s `String.getBytes("ISO-8859-1")` replacement behaviour.
pub(super) fn latin1_bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(c).unwrap_or(b'?'))
        .collect()
}

pub(super) fn bcrypt_hash(
    password: &[u8],
    version: bcrypt::Version,
    cost: u32,
) -> Result<String, HashError> {
    let mut salt = [0u8; 16];
    random_bytes(&mut salt)?;
    bcrypt_hash_with_salt(password, version, cost, salt)
}

pub(super) fn bcrypt_hash_with_salt(
    password: &[u8],
    version: bcrypt::Version,
    cost: u32,
    salt: [u8; 16],
) -> Result<String, HashError> {
    let parts = bcrypt::hash_with_salt(password, cost, salt)
        .map_err(|err| HashError::InvalidHash(format!("bcrypt: {err}")))?;
    Ok(parts.format_for_version(version))
}

pub(super) fn bcrypt_verify(password: &str, hash: &str) -> bool {
    if hash.len() != 60 || !hash.starts_with("$2") {
        return false;
    }
    bcrypt::verify(password, hash).unwrap_or(false)
}

fn b64_char(value: i32) -> char {
    let index = usize::try_from(value & 0x3f).unwrap_or(0);
    char::from(ITOA64[index])
}

/// `phpass`/`WordPress` base64 encoding used by both `Wordpress` and `PhpBB`'s salted MD5.
pub(super) fn phpass_encode64(input: &[u8], count: usize) -> String {
    let mut out = String::with_capacity(count * 4 / 3 + 4);
    let mut i = 0;
    loop {
        let mut value = i32::from(input[i]);
        i += 1;
        out.push(b64_char(value));
        if i < count {
            value |= i32::from(input[i]) << 8;
        }
        out.push(b64_char(value >> 6));
        if i >= count {
            break;
        }
        i += 1;
        if i < count {
            value |= i32::from(input[i]) << 16;
        }
        out.push(b64_char(value >> 12));
        if i >= count {
            break;
        }
        i += 1;
        out.push(b64_char(value >> 18));
        if i >= count {
            break;
        }
    }
    out
}

/// `WordPress` `phpass` `crypt()` over the `$P$` / `$H$` format.
pub(super) fn crypt_wordpress(password: &str, setting: &str) -> String {
    let output = if setting
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("*0"))
    {
        "*1".to_owned()
    } else {
        "*0".to_owned()
    };
    let id = setting.get(..3).unwrap_or(setting);
    if id != "$P$" && id != "$H$" {
        return output;
    }
    let Some(byte) = setting.as_bytes().get(3) else {
        return output;
    };
    let Some(count_log2) = ITOA64.iter().position(|candidate| candidate == byte) else {
        return output;
    };
    if !(7..=30).contains(&count_log2) {
        return output;
    }
    let Some(salt) = setting.get(4..12) else {
        return output;
    };
    if salt.len() != 8 {
        return output;
    }
    let password_bytes = password.as_bytes();
    let mut hash = Md5::digest(format!("{salt}{password}").as_bytes()).to_vec();
    let mut count = 1usize << count_log2;
    loop {
        let mut input = Vec::with_capacity(hash.len() + password_bytes.len());
        input.extend_from_slice(&hash);
        input.extend_from_slice(password_bytes);
        hash = Md5::digest(&input).to_vec();
        count -= 1;
        if count == 0 {
            break;
        }
    }
    let Some(prefix) = setting.get(..12) else {
        return output;
    };
    format!("{prefix}{}", phpass_encode64(&hash, 16))
}

/// Generates a fresh `WordPress` `$P$` setting string (cost `2^13`).
pub(super) fn wordpress_setting() -> Result<String, HashError> {
    let mut raw = [0u8; 6];
    random_bytes(&mut raw)?;
    Ok(format!(
        "$P${}{}",
        char::from(ITOA64[13]),
        phpass_encode64(&raw, 6)
    ))
}

/// `phpBB`'s salted MD5 (`phpass` `$H$`) verification.
pub(super) fn phpass_phpbb_verify(password: &str, hash: &str) -> bool {
    if hash.get(..3) != Some("$H$") {
        return false;
    }
    let Some(byte) = hash.as_bytes().get(3) else {
        return false;
    };
    let Some(count_log2) = ITOA64.iter().position(|candidate| candidate == byte) else {
        return false;
    };
    if !(7..=30).contains(&count_log2) {
        return false;
    }
    let Some(salt) = hash.get(4..12) else {
        return false;
    };
    if salt.len() != 8 {
        return false;
    }
    let Some(prefix) = hash.get(..12) else {
        return false;
    };
    let password_bytes = latin1_bytes(password);
    let mut salted = latin1_bytes(salt);
    salted.extend_from_slice(&password_bytes);
    let initial = md5_hex(&salted);
    let Some(mut packed) = from_hex(&initial) else {
        return false;
    };
    let mut count = 1usize << count_log2;
    loop {
        let mut input = Vec::with_capacity(packed.len() + password_bytes.len());
        input.extend_from_slice(&packed);
        input.extend_from_slice(&password_bytes);
        let digest = md5_hex(&input);
        let Some(next) = from_hex(&digest) else {
            return false;
        };
        packed = next;
        count -= 1;
        if count == 0 {
            break;
        }
    }
    let computed = format!("{prefix}{}", phpass_encode64(&packed, 16));
    ct_eq_str(hash, &computed)
}

/// Formats a byte string as `AuthMe`'s `$SHA$`/`$MD5vb$` tagged hashes.
pub(super) fn tagged_hash(prefix: &str, salt: &str, payload: &str) -> String {
    format!("{prefix}{salt}${payload}")
}

/// `Java`-compatible uppercase hex for `PBKDF2`.
pub(super) fn to_hex_upper(bytes: &[u8]) -> String {
    to_hex(bytes).to_ascii_uppercase()
}
