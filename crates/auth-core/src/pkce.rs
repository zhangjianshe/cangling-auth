use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::error::AuthError;

/// Validate an RFC 7636 PKCE `code_verifier` against a stored `S256` `code_challenge`.
pub fn verify_s256(code_verifier: &str, code_challenge: &str) -> Result<(), AuthError> {
    let len = code_verifier.len();
    if !(43..=128).contains(&len) {
        return Err(AuthError::InvalidGrant(
            "PKCE code_verifier length must be between 43 and 128 characters".into(),
        ));
    }
    if !code_verifier.bytes().all(is_pkce_unreserved) {
        return Err(AuthError::InvalidGrant(
            "PKCE code_verifier contains characters outside RFC 7636 unreserved set".into(),
        ));
    }

    let computed = compute_s256_challenge(code_verifier);
    if computed
        .as_bytes()
        .ct_eq(code_challenge.trim().as_bytes())
        .into()
    {
        Ok(())
    } else {
        Err(AuthError::InvalidGrant(
            "PKCE S256 code_verifier does not match code_challenge".into(),
        ))
    }
}

pub fn validate_s256_challenge_format(code_challenge: &str) -> Result<(), AuthError> {
    let trimmed = code_challenge.trim();
    if trimmed.len() != 43 {
        return Err(AuthError::InvalidRequest(
            "PKCE S256 code_challenge must be a 43-character base64url SHA-256 digest".into(),
        ));
    }
    let decoded = URL_SAFE_NO_PAD.decode(trimmed).map_err(|_| {
        AuthError::InvalidRequest("PKCE code_challenge is not valid base64url".into())
    })?;
    if decoded.len() != 32 {
        return Err(AuthError::InvalidRequest(
            "PKCE S256 code_challenge must decode to 32 bytes".into(),
        ));
    }
    Ok(())
}

pub fn compute_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generate a cryptographically random `(code_verifier, code_challenge)` pair for PKCE `S256`.
pub fn generate_pkce_pair() -> (String, String) {
    let mut bytes = [0u8; 48];
    rand::thread_rng().fill_bytes(&mut bytes);
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    let challenge = compute_s256_challenge(&verifier);
    (verifier, challenge)
}

/// Compute OIDC Core 1.0 §3.1.3.6 `at_hash` (left-most 128 bits of SHA-256 of ASCII access_token).
pub fn compute_at_hash(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..16])
}

/// Hash an opaque token (auth code, refresh token, session token, DCR token) with SHA-256 hex.
pub fn sha256_hex(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Constant-time comparison of two ASCII/hex strings.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Generate a high-entropy URL-safe opaque token with an explicit type prefix (e.g. `ca_rt_...`).
pub fn generate_opaque_token(prefix: &str, byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    rand::thread_rng().fill_bytes(&mut buf);
    format!("{}{}", prefix, URL_SAFE_NO_PAD.encode(buf))
}

/// Validate a redirect URI according to OAuth 2.1 §4.1.3 & §7.5:
/// - Must be a valid absolute URI without a `#fragment`
/// - `https://` is permitted for any host
/// - `http://` is permitted strictly for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`)
/// - Custom private-use native schemes (e.g. `cangling://callback` or `cn.cangling.client:/oauth`) are permitted
pub fn validate_oauth21_redirect_uri(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AuthError::InvalidRedirectUri(
            "redirect_uri cannot be empty".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        AuthError::InvalidRedirectUri(format!("Invalid redirect_uri '{trimmed}': {e}"))
    })?;
    if parsed.fragment().is_some() {
        return Err(AuthError::InvalidRedirectUri(
            "OAuth 2.1 forbids URI fragments (#) in redirect_uri".into(),
        ));
    }
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().unwrap_or("").is_empty() {
                return Err(AuthError::InvalidRedirectUri(
                    "https redirect_uri must include a host".into(),
                ));
            }
        }
        "http" => {
            let host = parsed.host_str().unwrap_or("");
            let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
            if !is_loopback {
                return Err(AuthError::InvalidRedirectUri(
                    "OAuth 2.1 permits plain http:// redirect_uri only for loopback (localhost / 127.0.0.1 / [::1])".into(),
                ));
            }
        }
        "javascript" | "data" | "file" | "vbscript" => {
            return Err(AuthError::InvalidRedirectUri(format!(
                "Disallowed redirect_uri scheme '{}'",
                parsed.scheme()
            )));
        }
        _custom => {}
    }
    Ok(trimmed.to_string())
}

fn is_pkce_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}
