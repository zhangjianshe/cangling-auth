pub mod error;
pub mod jws;
pub mod models;
pub mod pkce;

pub use error::{AuthError, OAuthErrorResponse};
pub use jws::{
    GeneratedKeyPair, Jwk, JwksDocument, JwtHeader, SigningAlgorithm, decode_jwt_header,
    decode_jwt_unverified_payload, generate_keypair, sign_jwt, verify_jwt_with_jwk,
    verify_jwt_with_jwks,
};
pub use models::*;
pub use pkce::{
    compute_at_hash, compute_s256_challenge, constant_time_eq_str, generate_opaque_token,
    generate_pkce_pair, sha256_hex, validate_oauth21_redirect_uri, validate_s256_challenge_format,
    verify_s256,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_rfc7636_test_vector_and_roundtrip() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_s256_challenge(verifier), expected_challenge);
        assert!(verify_s256(verifier, expected_challenge).is_ok());
        assert!(validate_s256_challenge_format(expected_challenge).is_ok());

        // Generated pair roundtrip
        let (gen_v, gen_c) = generate_pkce_pair();
        assert!(verify_s256(&gen_v, &gen_c).is_ok());
        assert!(verify_s256("too-short", &gen_c).is_err());
    }

    #[test]
    fn oauth21_redirect_uri_rules() {
        assert!(validate_oauth21_redirect_uri("https://catalog.cangling.cn/callback").is_ok());
        assert!(validate_oauth21_redirect_uri("http://127.0.0.1:7605/oauth/callback").is_ok());
        assert!(validate_oauth21_redirect_uri("http://localhost:3000/cb").is_ok());
        assert!(validate_oauth21_redirect_uri("cangling-client://oauth/callback").is_ok());

        // Fragments and non-loopback plain HTTP must fail under OAuth 2.1
        assert!(validate_oauth21_redirect_uri("https://catalog.cangling.cn/cb#frag").is_err());
        assert!(validate_oauth21_redirect_uri("http://catalog.cangling.cn/cb").is_err());
        assert!(validate_oauth21_redirect_uri("javascript:alert(1)").is_err());
    }

    #[test]
    fn es256_and_rs256_jws_sign_and_jwks_verify() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct DemoClaims {
            iss: String,
            sub: String,
            exp: i64,
        }

        let claims = DemoClaims {
            iss: "http://127.0.0.1:7608".into(),
            sub: "user-123".into(),
            exp: 2_000_000_000,
        };

        let es_kp = generate_keypair(SigningAlgorithm::ES256).expect("es256 keygen");
        let rs_kp = generate_keypair(SigningAlgorithm::RS256).expect("rs256 keygen");
        let jwks = JwksDocument {
            keys: vec![es_kp.public_jwk.clone(), rs_kp.public_jwk.clone()],
        };

        let es_jwt = sign_jwt(
            SigningAlgorithm::ES256,
            &es_kp.kid,
            "at+jwt",
            &es_kp.private_pem,
            &claims,
        )
        .expect("es256 sign");
        let (_, verified_es): (_, DemoClaims) =
            verify_jwt_with_jwks(&es_jwt, &jwks).expect("es256 verify");
        assert_eq!(verified_es, claims);

        let rs_jwt = sign_jwt(
            SigningAlgorithm::RS256,
            &rs_kp.kid,
            "JWT",
            &rs_kp.private_pem,
            &claims,
        )
        .expect("rs256 sign");
        let (_, verified_rs): (_, DemoClaims) =
            verify_jwt_with_jwks(&rs_jwt, &jwks).expect("rs256 verify");
        assert_eq!(verified_rs, claims);
    }
}
