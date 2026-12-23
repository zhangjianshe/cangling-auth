use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use auth_core::{
    AccessTokenClaims, AuthError, DynamicClientRegistrationRequest,
    DynamicClientRegistrationResponse, IdTokenClaims, IntrospectionResponse, JwksDocument,
    OAuthErrorResponse, OidcDiscoveryDocument, TokenResponse, UserInfoClaims, compute_at_hash,
    decode_jwt_header, generate_opaque_token, generate_pkce_pair, verify_jwt_with_jwks,
};
use chrono::Utc;
use tokio::sync::RwLock;
use url::Url;

#[derive(Debug, Clone)]
pub struct AuthorizationRequestInit {
    pub authorization_url: String,
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub code_challenge: String,
}

struct CachedJwks {
    jwks: JwksDocument,
    fetched_at: Instant,
}

/// Reusable OIDC 1.0 & OAuth 2.1 SDK for Cangling microservices & desktop/CLI clients.
#[derive(Clone)]
pub struct CanglingAuthClient {
    issuer: String,
    http: reqwest::Client,
    discovery: OidcDiscoveryDocument,
    jwks_cache: Arc<RwLock<CachedJwks>>,
    jwks_ttl: Duration,
}

impl CanglingAuthClient {
    /// Discover an OIDC / OAuth 2.1 authorization server via `/.well-known/openid-configuration`
    /// and prefetch its active JWKS public keys.
    pub async fn discover(issuer_url: &str) -> Result<Self, AuthError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| AuthError::Internal(format!("HTTP client build failed: {e}")))?;
        Self::discover_with_client(issuer_url, http).await
    }

    pub async fn discover_with_client(
        issuer_url: &str,
        http: reqwest::Client,
    ) -> Result<Self, AuthError> {
        let normalized = issuer_url.trim_end_matches('/').to_string();
        let well_known = format!("{normalized}/.well-known/openid-configuration");
        let discovery: OidcDiscoveryDocument = http
            .get(&well_known)
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("OIDC discovery request failed: {e}")))?
            .error_for_status()
            .map_err(|e| AuthError::Internal(format!("OIDC discovery HTTP error: {e}")))?
            .json()
            .await
            .map_err(|e| AuthError::Internal(format!("OIDC discovery JSON parse error: {e}")))?;

        let jwks: JwksDocument = http
            .get(&discovery.jwks_uri)
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("JWKS fetch failed: {e}")))?
            .error_for_status()
            .map_err(|e| AuthError::Internal(format!("JWKS HTTP error: {e}")))?
            .json()
            .await
            .map_err(|e| AuthError::Internal(format!("JWKS JSON parse error: {e}")))?;

        Ok(Self {
            issuer: discovery.issuer.clone(),
            http,
            discovery,
            jwks_cache: Arc::new(RwLock::new(CachedJwks {
                jwks,
                fetched_at: Instant::now(),
            })),
            jwks_ttl: Duration::from_secs(300),
        })
    }

    pub fn discovery(&self) -> &OidcDiscoveryDocument {
        &self.discovery
    }

    /// Build an OAuth 2.1 Authorization Code + mandatory PKCE (`S256`) redirect URL.
    pub fn build_authorization_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
    ) -> Result<AuthorizationRequestInit, AuthError> {
        let (code_verifier, code_challenge) = generate_pkce_pair();
        let state = generate_opaque_token("st_", 18);
        let nonce = generate_opaque_token("nc_", 18);

        let mut url = Url::parse(&self.discovery.authorization_endpoint).map_err(|e| {
            AuthError::InvalidRequest(format!("Invalid authorization_endpoint: {e}"))
        })?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", scope)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(AuthorizationRequestInit {
            authorization_url: url.to_string(),
            state,
            nonce,
            code_verifier,
            code_challenge,
        })
    }

    /// Refresh the cached JWKS document from `jwks_uri`.
    pub async fn refresh_jwks(&self) -> Result<JwksDocument, AuthError> {
        let jwks: JwksDocument = self
            .http
            .get(&self.discovery.jwks_uri)
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("JWKS refresh failed: {e}")))?
            .error_for_status()
            .map_err(|e| AuthError::Internal(format!("JWKS refresh HTTP error: {e}")))?
            .json()
            .await
            .map_err(|e| AuthError::Internal(format!("JWKS refresh JSON error: {e}")))?;
        let mut guard = self.jwks_cache.write().await;
        guard.jwks = jwks.clone();
        guard.fetched_at = Instant::now();
        Ok(jwks)
    }

    async fn current_jwks(&self, required_kid: Option<&str>) -> Result<JwksDocument, AuthError> {
        {
            let guard = self.jwks_cache.read().await;
            let ttl_ok = guard.fetched_at.elapsed() < self.jwks_ttl;
            let kid_ok = required_kid
                .map(|kid| guard.jwks.keys.iter().any(|k| k.kid == kid))
                .unwrap_or(true);
            if ttl_ok && kid_ok {
                return Ok(guard.jwks.clone());
            }
        }
        self.refresh_jwks().await
    }

    /// Verify a JWT `access_token` offline against cached JWKS (auto-refreshing on key rotation).
    pub async fn verify_access_token(
        &self,
        token: &str,
        expected_audience: Option<&str>,
    ) -> Result<AccessTokenClaims, AuthError> {
        let header = decode_jwt_header(token)?;
        let jwks = self.current_jwks(header.kid.as_deref()).await?;
        let (_, claims): (_, AccessTokenClaims) = verify_jwt_with_jwks(token, &jwks)?;

        let now = Utc::now().timestamp();
        if claims.iss != self.issuer {
            return Err(AuthError::Unauthorized(format!(
                "Token issuer '{}' does not match expected '{}'",
                claims.iss, self.issuer
            )));
        }
        if claims.exp <= now - 30 {
            return Err(AuthError::Unauthorized("Access token has expired".into()));
        }
        if claims.nbf > now + 30 {
            return Err(AuthError::Unauthorized(
                "Access token is not yet valid".into(),
            ));
        }
        if let Some(aud) = expected_audience
            && !claims.aud.contains(aud)
        {
            return Err(AuthError::Unauthorized(format!(
                "Access token audience does not include '{aud}'"
            )));
        }
        Ok(claims)
    }

    /// Verify an OIDC `id_token` JWT, including `iss`, `aud`, `exp`, `nonce`, and `at_hash`.
    pub async fn verify_id_token(
        &self,
        id_token: &str,
        client_id: &str,
        expected_nonce: Option<&str>,
        access_token: Option<&str>,
    ) -> Result<IdTokenClaims, AuthError> {
        let header = decode_jwt_header(id_token)?;
        let jwks = self.current_jwks(header.kid.as_deref()).await?;
        let (_, claims): (_, IdTokenClaims) = verify_jwt_with_jwks(id_token, &jwks)?;

        let now = Utc::now().timestamp();
        if claims.iss != self.issuer {
            return Err(AuthError::Unauthorized("ID token issuer mismatch".into()));
        }
        if !claims.aud.contains(client_id) {
            return Err(AuthError::Unauthorized("ID token audience mismatch".into()));
        }
        if claims.exp <= now - 30 {
            return Err(AuthError::Unauthorized("ID token has expired".into()));
        }
        if let Some(nonce) = expected_nonce
            && claims.nonce.as_deref() != Some(nonce)
        {
            return Err(AuthError::Unauthorized("ID token nonce mismatch".into()));
        }
        if let (Some(at), Some(at_hash)) = (access_token, claims.at_hash.as_deref())
            && compute_at_hash(at) != at_hash
        {
            return Err(AuthError::Unauthorized("ID token at_hash mismatch".into()));
        }
        Ok(claims)
    }

    /// Exchange an authorization code + PKCE `code_verifier` at `/oauth2/token`.
    pub async fn exchange_code(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
        expected_nonce: Option<&str>,
    ) -> Result<(TokenResponse, Option<IdTokenClaims>), AuthError> {
        let mut params = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("code_verifier", code_verifier),
        ];
        let mut req = self.http.post(&self.discovery.token_endpoint);
        if let Some(secret) = client_secret {
            req = req.basic_auth(client_id, Some(secret));
        } else {
            params.retain(|_| true);
        }

        let resp = req
            .form(&params)
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("Token exchange HTTP failed: {e}")))?;
        let token_resp: TokenResponse = parse_oauth_json(resp).await?;

        let verified_id = if let Some(ref id_tok) = token_resp.id_token {
            Some(
                self.verify_id_token(
                    id_tok,
                    client_id,
                    expected_nonce,
                    Some(&token_resp.access_token),
                )
                .await?,
            )
        } else {
            None
        };
        Ok((token_resp, verified_id))
    }

    /// Refresh an access token using a rotating `refresh_token`.
    pub async fn refresh_token(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        refresh_token: &str,
        scope: Option<&str>,
    ) -> Result<TokenResponse, AuthError> {
        let mut params = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ];
        if let Some(s) = scope {
            params.push(("scope", s));
        }
        let mut req = self.http.post(&self.discovery.token_endpoint);
        if let Some(secret) = client_secret {
            req = req.basic_auth(client_id, Some(secret));
        }
        let resp = req
            .form(&params)
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("Refresh token HTTP failed: {e}")))?;
        parse_oauth_json(resp).await
    }

    /// Request an M2M service token via `grant_type=client_credentials`.
    pub async fn client_credentials(
        &self,
        client_id: &str,
        client_secret: &str,
        scope: Option<&str>,
    ) -> Result<TokenResponse, AuthError> {
        let mut params = vec![("grant_type", "client_credentials")];
        if let Some(s) = scope {
            params.push(("scope", s));
        }
        let resp = self
            .http
            .post(&self.discovery.token_endpoint)
            .basic_auth(client_id, Some(client_secret))
            .form(&params)
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("Client credentials HTTP failed: {e}")))?;
        parse_oauth_json(resp).await
    }

    /// RFC 7662 Token Introspection.
    pub async fn introspect(
        &self,
        client_id: &str,
        client_secret: &str,
        token: &str,
    ) -> Result<IntrospectionResponse, AuthError> {
        let resp = self
            .http
            .post(&self.discovery.introspection_endpoint)
            .basic_auth(client_id, Some(client_secret))
            .form(&[("token", token)])
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("Introspection HTTP failed: {e}")))?;
        parse_oauth_json(resp).await
    }

    /// RFC 7009 Token Revocation.
    pub async fn revoke(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        token: &str,
    ) -> Result<(), AuthError> {
        let mut req = self.http.post(&self.discovery.revocation_endpoint);
        if let Some(secret) = client_secret {
            req = req.basic_auth(client_id, Some(secret));
        }
        let resp = req
            .form(&[("token", token), ("client_id", client_id)])
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("Revocation HTTP failed: {e}")))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let err: OAuthErrorResponse = resp.json().await.unwrap_or(OAuthErrorResponse {
                error: "server_error".into(),
                error_description: Some("Token revocation failed".into()),
                state: None,
            });
            Err(AuthError::InvalidRequest(
                err.error_description.unwrap_or(err.error),
            ))
        }
    }

    /// Fetch OIDC `/oauth2/userinfo` claims with a Bearer access token.
    pub async fn fetch_userinfo(&self, access_token: &str) -> Result<UserInfoClaims, AuthError> {
        let resp = self
            .http
            .get(&self.discovery.userinfo_endpoint)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("UserInfo HTTP failed: {e}")))?;
        parse_oauth_json(resp).await
    }

    /// RFC 7591 Dynamic Client Registration.
    pub async fn register_dynamic_client(
        &self,
        initial_access_token: Option<&str>,
        request: &DynamicClientRegistrationRequest,
    ) -> Result<DynamicClientRegistrationResponse, AuthError> {
        let mut req = self
            .http
            .post(&self.discovery.registration_endpoint)
            .json(request);
        if let Some(tok) = initial_access_token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AuthError::Internal(format!("DCR HTTP failed: {e}")))?;
        parse_oauth_json(resp).await
    }
}

async fn parse_oauth_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, AuthError> {
    if resp.status().is_success() {
        resp.json::<T>()
            .await
            .map_err(|e| AuthError::Internal(format!("JSON response decode failed: {e}")))
    } else {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if let Ok(oauth_err) = serde_json::from_str::<OAuthErrorResponse>(&body) {
            let msg = oauth_err
                .error_description
                .unwrap_or_else(|| oauth_err.error.clone());
            return Err(match oauth_err.error.as_str() {
                "invalid_client" => AuthError::InvalidClient(msg),
                "invalid_grant" => AuthError::InvalidGrant(msg),
                "unauthorized_client" => AuthError::UnauthorizedClient(msg),
                "unsupported_grant_type" => AuthError::UnsupportedGrantType(msg),
                "invalid_scope" => AuthError::InvalidScope(msg),
                "invalid_redirect_uri" => AuthError::InvalidRedirectUri(msg),
                "invalid_client_metadata" => AuthError::InvalidClientMetadata(msg),
                "access_denied" => AuthError::AccessDenied(msg),
                _ => AuthError::InvalidRequest(msg),
            });
        }
        Err(AuthError::Internal(format!("HTTP {status}: {body}")))
    }
}
