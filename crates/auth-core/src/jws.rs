use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::{
    EncodedPoint, PublicKey as EcPublicKey, SecretKey as EcSecretKey,
    ecdsa::{
        Signature as EcSignature, SigningKey as EcSigningKey, VerifyingKey as EcVerifyingKey,
        signature::{Signer as _, Verifier as _},
    },
    pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding},
};
use rsa::{
    BigUint, RsaPrivateKey, RsaPublicKey,
    pkcs1v15::{
        Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
    },
    traits::PublicKeyParts as _,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use uuid::Uuid;

use crate::error::AuthError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    RS256,
    ES256,
}

impl SigningAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::ES256 => "ES256",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "RS256" => Ok(Self::RS256),
            "ES256" => Ok(Self::ES256),
            other => Err(AuthError::InvalidRequest(format!(
                "Unsupported signing algorithm '{other}' (supported: RS256, ES256)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    pub typ: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    pub alg: String,
    // RSA fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    // EC P-256 fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone)]
pub struct GeneratedKeyPair {
    pub kid: String,
    pub alg: SigningAlgorithm,
    pub private_pem: String,
    pub public_jwk: Jwk,
}

pub fn generate_keypair(alg: SigningAlgorithm) -> Result<GeneratedKeyPair, AuthError> {
    let short_id = Uuid::new_v4().simple().to_string();
    let kid = format!(
        "ca-{}-{}",
        alg.as_str().to_ascii_lowercase(),
        &short_id[..12]
    );
    match alg {
        SigningAlgorithm::RS256 => {
            let mut rng = rand::thread_rng();
            let priv_key = RsaPrivateKey::new(&mut rng, 2048)
                .map_err(|e| AuthError::Crypto(format!("RSA-2048 key generation failed: {e}")))?;
            let pub_key = RsaPublicKey::from(&priv_key);
            let private_pem = priv_key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| AuthError::Crypto(format!("RSA PKCS#8 PEM encode failed: {e}")))?
                .to_string();
            let public_jwk = Jwk {
                kty: "RSA".into(),
                key_use: "sig".into(),
                kid: kid.clone(),
                alg: "RS256".into(),
                n: Some(URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be())),
                e: Some(URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be())),
                crv: None,
                x: None,
                y: None,
            };
            Ok(GeneratedKeyPair {
                kid,
                alg,
                private_pem,
                public_jwk,
            })
        }
        SigningAlgorithm::ES256 => {
            let mut rng = rand::thread_rng();
            let secret = EcSecretKey::random(&mut rng);
            let public = secret.public_key();
            let encoded = EncodedPoint::from(public);
            let x = encoded
                .x()
                .ok_or_else(|| AuthError::Crypto("EC P-256 point missing X coordinate".into()))?;
            let y = encoded
                .y()
                .ok_or_else(|| AuthError::Crypto("EC P-256 point missing Y coordinate".into()))?;
            let private_pem = secret
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| AuthError::Crypto(format!("EC PKCS#8 PEM encode failed: {e}")))?
                .to_string();
            let public_jwk = Jwk {
                kty: "EC".into(),
                key_use: "sig".into(),
                kid: kid.clone(),
                alg: "ES256".into(),
                n: None,
                e: None,
                crv: Some("P-256".into()),
                x: Some(URL_SAFE_NO_PAD.encode(x)),
                y: Some(URL_SAFE_NO_PAD.encode(y)),
            };
            Ok(GeneratedKeyPair {
                kid,
                alg,
                private_pem,
                public_jwk,
            })
        }
    }
}

pub fn sign_jwt<T: Serialize>(
    alg: SigningAlgorithm,
    kid: &str,
    typ: &str,
    private_pem: &str,
    claims: &T,
) -> Result<String, AuthError> {
    let header = JwtHeader {
        alg: alg.as_str().to_string(),
        typ: typ.to_string(),
        kid: Some(kid.to_string()),
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&header)
            .map_err(|e| AuthError::Crypto(format!("JWT header serialize failed: {e}")))?,
    );
    let claims_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(claims)
            .map_err(|e| AuthError::Crypto(format!("JWT claims serialize failed: {e}")))?,
    );
    let signing_input = format!("{header_b64}.{claims_b64}");

    let sig_bytes: Vec<u8> = match alg {
        SigningAlgorithm::RS256 => {
            use rsa::signature::SignatureEncoding as _;
            let priv_key = RsaPrivateKey::from_pkcs8_pem(private_pem)
                .map_err(|e| AuthError::Crypto(format!("Invalid RSA PKCS#8 PEM: {e}")))?;
            let signing_key = RsaSigningKey::<Sha256>::new(priv_key);
            let sig = signing_key.sign(signing_input.as_bytes());
            sig.to_vec()
        }
        SigningAlgorithm::ES256 => {
            let secret = EcSecretKey::from_pkcs8_pem(private_pem)
                .map_err(|e| AuthError::Crypto(format!("Invalid EC PKCS#8 PEM: {e}")))?;
            let signing_key = EcSigningKey::from(secret);
            let sig: EcSignature = signing_key.sign(signing_input.as_bytes());
            sig.to_bytes().to_vec()
        }
    };

    let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
    Ok(format!("{signing_input}.{sig_b64}"))
}

pub fn decode_jwt_header(token: &str) -> Result<JwtHeader, AuthError> {
    let header_part = token
        .split('.')
        .next()
        .ok_or_else(|| AuthError::Unauthorized("Malformed JWT".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(header_part)
        .map_err(|_| AuthError::Unauthorized("Malformed JWT header base64url".into()))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| AuthError::Unauthorized("Malformed JWT header JSON".into()))
}

pub fn decode_jwt_unverified_payload(token: &str) -> Result<serde_json::Value, AuthError> {
    let mut parts = token.split('.');
    let _h = parts.next();
    let payload_part = parts
        .next()
        .ok_or_else(|| AuthError::Unauthorized("Malformed JWT payload".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_part)
        .map_err(|_| AuthError::Unauthorized("Malformed JWT payload base64url".into()))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| AuthError::Unauthorized("Malformed JWT payload JSON".into()))
}

pub fn verify_jwt_with_jwk<T: DeserializeOwned>(token: &str, jwk: &Jwk) -> Result<T, AuthError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::Unauthorized("JWT must have 3 segments".into()));
    }
    let header: JwtHeader = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| AuthError::Unauthorized("Invalid JWT header encoding".into()))?,
    )
    .map_err(|_| AuthError::Unauthorized("Invalid JWT header JSON".into()))?;

    if header.alg != jwk.alg {
        return Err(AuthError::Unauthorized(format!(
            "JWT alg '{}' does not match JWK alg '{}'",
            header.alg, jwk.alg
        )));
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| AuthError::Unauthorized("Invalid JWT signature base64url".into()))?;

    match jwk.alg.as_str() {
        "RS256" => {
            let n_b64 = jwk
                .n
                .as_deref()
                .ok_or_else(|| AuthError::Crypto("RSA JWK missing 'n'".into()))?;
            let e_b64 = jwk
                .e
                .as_deref()
                .ok_or_else(|| AuthError::Crypto("RSA JWK missing 'e'".into()))?;
            let n = BigUint::from_bytes_be(
                &URL_SAFE_NO_PAD
                    .decode(n_b64)
                    .map_err(|_| AuthError::Crypto("Invalid RSA JWK 'n'".into()))?,
            );
            let e = BigUint::from_bytes_be(
                &URL_SAFE_NO_PAD
                    .decode(e_b64)
                    .map_err(|_| AuthError::Crypto("Invalid RSA JWK 'e'".into()))?,
            );
            let pub_key = RsaPublicKey::new(n, e)
                .map_err(|e| AuthError::Crypto(format!("Invalid RSA public key: {e}")))?;
            let verifying_key = RsaVerifyingKey::<Sha256>::new(pub_key);
            let signature = RsaSignature::try_from(sig_bytes.as_slice())
                .map_err(|_| AuthError::Unauthorized("Invalid RS256 signature length".into()))?;
            verifying_key
                .verify(signing_input.as_bytes(), &signature)
                .map_err(|_| {
                    AuthError::Unauthorized("RS256 JWT signature verification failed".into())
                })?;
        }
        "ES256" => {
            let x_b64 = jwk
                .x
                .as_deref()
                .ok_or_else(|| AuthError::Crypto("EC JWK missing 'x'".into()))?;
            let y_b64 = jwk
                .y
                .as_deref()
                .ok_or_else(|| AuthError::Crypto("EC JWK missing 'y'".into()))?;
            let x = URL_SAFE_NO_PAD
                .decode(x_b64)
                .map_err(|_| AuthError::Crypto("Invalid EC JWK 'x'".into()))?;
            let y = URL_SAFE_NO_PAD
                .decode(y_b64)
                .map_err(|_| AuthError::Crypto("Invalid EC JWK 'y'".into()))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(AuthError::Crypto(
                    "EC P-256 JWK coordinates must be 32 bytes each".into(),
                ));
            }
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            let pub_key = EcPublicKey::from_sec1_bytes(&uncompressed)
                .map_err(|e| AuthError::Crypto(format!("Invalid EC P-256 public key: {e}")))?;
            let verifying_key = EcVerifyingKey::from(&pub_key);
            let signature = EcSignature::from_slice(&sig_bytes)
                .map_err(|_| AuthError::Unauthorized("Invalid ES256 signature format".into()))?;
            verifying_key
                .verify(signing_input.as_bytes(), &signature)
                .map_err(|_| {
                    AuthError::Unauthorized("ES256 JWT signature verification failed".into())
                })?;
        }
        other => {
            return Err(AuthError::Unauthorized(format!(
                "Unsupported JWK algorithm '{other}'"
            )));
        }
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| AuthError::Unauthorized("Invalid JWT payload base64url".into()))?;
    serde_json::from_slice(&payload_bytes)
        .map_err(|e| AuthError::Unauthorized(format!("JWT claims deserialization failed: {e}")))
}

pub fn verify_jwt_with_jwks<T: DeserializeOwned>(
    token: &str,
    jwks: &JwksDocument,
) -> Result<(JwtHeader, T), AuthError> {
    let header = decode_jwt_header(token)?;
    if let Some(ref kid) = header.kid {
        let jwk = jwks.keys.iter().find(|k| k.kid == *kid).ok_or_else(|| {
            AuthError::Unauthorized(format!("Signing key kid '{kid}' not found in JWKS"))
        })?;
        let claims = verify_jwt_with_jwk(token, jwk)?;
        return Ok((header, claims));
    }

    for jwk in jwks.keys.iter().filter(|k| k.alg == header.alg) {
        if let Ok(claims) = verify_jwt_with_jwk(token, jwk) {
            return Ok((header, claims));
        }
    }
    Err(AuthError::Unauthorized(
        "No matching verification key in JWKS verified the token".into(),
    ))
}
