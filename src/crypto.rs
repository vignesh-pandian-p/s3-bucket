use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use rand_core::RngCore;
use scrypt::{scrypt as scrypt_kdf, Params as ScryptParams};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Verify result telling the caller whether to transparently upgrade the stored hash to Argon2id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordVerifyResult {
    ValidArgon2id,
    ValidNeedsRehash,
    Invalid,
}

/// Hash a password with Argon2id (OWASP recommended baseline: 19 MiB, t=2, p=1).
pub fn hash_password_argon2id(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let params = Params::new(19 * 1024, 2, 1, None)
        .map_err(|e| anyhow!("Failed to construct Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("Argon2id hashing failed: {e}"))?;
    Ok(hash.to_string())
}

/// Verify either an Argon2id PHC hash or a legacy Python scrypt hash.
/// Supported legacy scrypt formats:
/// - Werkzeug: `scrypt:N:r:p$salt$hash_hex` (e.g. `scrypt:32768:8:1$abc123$deadbeef...`)
/// - Dollar-delimited: `scrypt$N$r$p$salt_b64_or_raw$hash_b64_or_hex`
/// - PHC-style: `$scrypt$ln=15,r=8,p=1$salt_b64$hash_b64`
pub fn verify_password(password: &str, stored_hash: &str) -> PasswordVerifyResult {
    let trimmed = stored_hash.trim();
    if trimmed.starts_with("$argon2id$") {
        let Ok(parsed) = PasswordHash::new(trimmed) else {
            return PasswordVerifyResult::Invalid;
        };
        if Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
        {
            return PasswordVerifyResult::ValidArgon2id;
        }
        return PasswordVerifyResult::Invalid;
    }

    if trimmed.starts_with("scrypt:")
        || trimmed.starts_with("scrypt$")
        || trimmed.starts_with("$scrypt$")
    {
        return match verify_legacy_scrypt(password, trimmed) {
            Ok(true) => PasswordVerifyResult::ValidNeedsRehash,
            _ => PasswordVerifyResult::Invalid,
        };
    }

    PasswordVerifyResult::Invalid
}

pub fn verify_legacy_scrypt(password: &str, stored_hash: &str) -> Result<bool> {
    if let Some(rest) = stored_hash.strip_prefix("scrypt:") {
        // Werkzeug format: scrypt:N:r:p$salt$hex_digest
        let parts: Vec<&str> = rest.split('$').collect();
        if parts.len() != 3 {
            bail!("Invalid werkzeug scrypt format");
        }
        let param_parts: Vec<&str> = parts[0].split(':').collect();
        if param_parts.len() != 3 {
            bail!("Invalid werkzeug scrypt parameters");
        }
        let n: u64 = param_parts[0].parse().context("Invalid scrypt N")?;
        let r: u32 = param_parts[1].parse().context("Invalid scrypt r")?;
        let p: u32 = param_parts[2].parse().context("Invalid scrypt p")?;
        let salt = parts[1].as_bytes();
        let expected = hex::decode(parts[2]).context("Invalid scrypt hex digest")?;
        return run_scrypt_check(password.as_bytes(), salt, n, r, p, &expected);
    }

    if let Some(rest) = stored_hash.strip_prefix("scrypt$") {
        // Custom format: scrypt$N$r$p$salt$digest
        let parts: Vec<&str> = rest.split('$').collect();
        if parts.len() != 5 {
            bail!("Invalid custom scrypt format");
        }
        let n: u64 = parts[0].parse().context("Invalid scrypt N")?;
        let r: u32 = parts[1].parse().context("Invalid scrypt r")?;
        let p: u32 = parts[2].parse().context("Invalid scrypt p")?;
        let salt = decode_flex_bytes(parts[3]);
        let expected = decode_strict_digest(parts[4])?;
        return run_scrypt_check(password.as_bytes(), &salt, n, r, p, &expected);
    }

    if let Some(rest) = stored_hash.strip_prefix("$scrypt$") {
        // PHC format: $scrypt$ln=15,r=8,p=1$salt_b64$hash_b64
        let parts: Vec<&str> = rest.split('$').collect();
        if parts.len() != 3 {
            bail!("Invalid PHC scrypt format");
        }
        let mut log_n: Option<u8> = None;
        let mut r: Option<u32> = None;
        let mut p: Option<u32> = None;
        for kv in parts[0].split(',') {
            if let Some(v) = kv.strip_prefix("ln=") {
                log_n = Some(v.parse().context("Invalid ln")?);
            } else if let Some(v) = kv.strip_prefix("r=") {
                r = Some(v.parse().context("Invalid r")?);
            } else if let Some(v) = kv.strip_prefix("p=") {
                p = Some(v.parse().context("Invalid p")?);
            }
        }
        let log_n = log_n.ok_or_else(|| anyhow!("Missing ln in PHC scrypt"))?;
        let r = r.ok_or_else(|| anyhow!("Missing r in PHC scrypt"))?;
        let p = p.ok_or_else(|| anyhow!("Missing p in PHC scrypt"))?;
        let salt = decode_b64_any(parts[1]).context("Invalid PHC scrypt salt")?;
        let expected = decode_b64_any(parts[2]).context("Invalid PHC scrypt digest")?;
        let n = 1u64
            .checked_shl(log_n as u32)
            .ok_or_else(|| anyhow!("scrypt ln out of range"))?;
        return run_scrypt_check(password.as_bytes(), &salt, n, r, p, &expected);
    }

    bail!("Unsupported scrypt format")
}

fn run_scrypt_check(
    password: &[u8],
    salt: &[u8],
    n: u64,
    r: u32,
    p: u32,
    expected: &[u8],
) -> Result<bool> {
    if !n.is_power_of_two() || !(2..=(1 << 20)).contains(&n) {
        bail!("scrypt N out of safe bounds");
    }
    if r == 0 || r > 64 || p == 0 || p > 16 {
        bail!("scrypt r/p out of safe bounds");
    }
    if expected.is_empty() || expected.len() > 256 {
        bail!("scrypt digest length out of bounds");
    }
    let log_n = n.trailing_zeros() as u8;
    let params = ScryptParams::new(log_n, r, p, expected.len())
        .map_err(|e| anyhow!("Invalid scrypt params: {e}"))?;
    let mut derived = vec![0u8; expected.len()];
    scrypt_kdf(password, salt, &params, &mut derived)
        .map_err(|e| anyhow!("scrypt computation failed: {e}"))?;
    Ok(bool::from(derived.ct_eq(expected)))
}

fn decode_b64_any(s: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    STANDARD_NO_PAD
        .decode(s)
        .or_else(|_| STANDARD.decode(s))
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .or_else(|_| URL_SAFE.decode(s))
        .map_err(|e| anyhow!("Invalid base64: {e}"))
}

fn decode_strict_digest(s: &str) -> Result<Vec<u8>> {
    if let Ok(b) = hex::decode(s) {
        if b.len() >= 16 {
            return Ok(b);
        }
    }
    decode_b64_any(s)
}

fn decode_flex_bytes(s: &str) -> Vec<u8> {
    // Werkzeug/stdlib often uses UTF-8 salt strings directly.
    s.as_bytes().to_vec()
}

/// Generate a cryptographically random URL-safe token (32 bytes -> 43 chars).
pub fn generate_token() -> String {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    B64URL.encode(buf)
}

/// SHA-256 hex hash for storing session tokens safely in SQLite.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time string equality check (for CSRF tokens, etc.).
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Encrypt a secret value (e.g. S3 secret access key) at rest with AES-256-GCM.
/// Returns `(ciphertext_b64, nonce_b64)`.
pub fn encrypt_secret(key: &[u8; 32], plaintext: &str) -> Result<(String, String)> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("AES key error: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| anyhow!("AES-GCM encryption failed: {e}"))?;
    Ok((B64.encode(ciphertext), B64.encode(nonce_bytes)))
}

/// Decrypt a secret value stored with AES-256-GCM.
pub fn decrypt_secret(key: &[u8; 32], ciphertext_b64: &str, nonce_b64: &str) -> Result<String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("AES key error: {e}"))?;
    let ciphertext = B64
        .decode(ciphertext_b64)
        .context("Invalid ciphertext base64")?;
    let nonce_bytes = B64.decode(nonce_b64).context("Invalid nonce base64")?;
    if nonce_bytes.len() != 12 {
        bail!("Invalid AES-GCM nonce length");
    }
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|_| anyhow!("AES-GCM decryption failed (wrong key or tampered ciphertext)"))?;
    String::from_utf8(plaintext).context("Decrypted secret is not valid UTF-8")
}

/// Helper to determine hash algorithm tag for DB storage.
pub fn detect_hash_algo(hash: &str) -> &'static str {
    if hash.trim().starts_with("$argon2id$") {
        "argon2id"
    } else {
        "scrypt_legacy"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_roundtrip() {
        let h = hash_password_argon2id("CorrectHorseBatteryStaple!2026").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert_eq!(
            verify_password("CorrectHorseBatteryStaple!2026", &h),
            PasswordVerifyResult::ValidArgon2id
        );
        assert_eq!(
            verify_password("WrongPassword!", &h),
            PasswordVerifyResult::Invalid
        );
    }

    #[test]
    fn werkzeug_scrypt_legacy_verify_and_upgrade_signal() {
        // Compute a real scrypt digest matching Werkzeug's format scrypt:N:r:p$salt$hex
        let password = "LegacyPortalPassword#99";
        let salt = "a1b2c3d4e5f6g7h8";
        let params = ScryptParams::new(14, 8, 1, 64).unwrap();
        let mut dk = [0u8; 64];
        scrypt_kdf(password.as_bytes(), salt.as_bytes(), &params, &mut dk).unwrap();
        let stored = format!("scrypt:16384:8:1${salt}${}", hex::encode(dk));

        assert_eq!(
            verify_password(password, &stored),
            PasswordVerifyResult::ValidNeedsRehash
        );
        assert_eq!(
            verify_password("wrong-password", &stored),
            PasswordVerifyResult::Invalid
        );
    }

    #[test]
    fn aes_gcm_secret_roundtrip() {
        let key = [42u8; 32];
        let secret = "super-secret-garage-s3-key-abcdef0123456789";
        let (ct, nonce) = encrypt_secret(&key, secret).unwrap();
        assert_ne!(ct, secret);
        let recovered = decrypt_secret(&key, &ct, &nonce).unwrap();
        assert_eq!(recovered, secret);
        // Wrong key must fail
        let wrong_key = [7u8; 32];
        assert!(decrypt_secret(&wrong_key, &ct, &nonce).is_err());
    }
}
