use std::sync::Arc;

use auth_core::{
    AccessTokenClaims, AuthError, Jwk, JwksDocument, UserView, sha256_hex, verify_jwt_with_jwks,
};
use axum::{
    Json,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use sqlx::{Row, SqlitePool};
use tokio::sync::RwLock;

use crate::{db::load_user_with_claims, ldap::LdapAuthConfig};

pub const SSO_COOKIE_NAME: &str = "ca_sso_sid";

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub issuer_url: String,
    pub admin_bootstrap_token: Option<String>,
    pub ldap_config: Arc<RwLock<LdapAuthConfig>>,
    pub cookie_secure: bool,
    pub sso_ttl_secs: i64,
    pub auth_code_ttl_secs: i64,
}

impl AppState {
    pub async fn load_active_jwks(&self) -> Result<JwksDocument, AuthError> {
        let rows = sqlx::query(
            "SELECT public_jwk_json FROM ca_signing_keys WHERE status IN ('active', 'retired') ORDER BY status ASC, created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(crate::db::db_err)?;

        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            let raw: String = row.get("public_jwk_json");
            if let Ok(jwk) = serde_json::from_str::<Jwk>(&raw) {
                keys.push(jwk);
            }
        }
        Ok(JwksDocument { keys })
    }
}

pub struct ApiError(pub AuthError);

impl From<AuthError> for ApiError {
    fn from(value: AuthError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let err = self.0;
        let status = match &err {
            AuthError::InvalidRequest(_)
            | AuthError::InvalidGrant(_)
            | AuthError::UnauthorizedClient(_)
            | AuthError::UnsupportedGrantType(_)
            | AuthError::UnsupportedResponseType(_)
            | AuthError::InvalidScope(_)
            | AuthError::InvalidRedirectUri(_)
            | AuthError::InvalidClientMetadata(_) => StatusCode::BAD_REQUEST,
            AuthError::InvalidClient(_) | AuthError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            AuthError::AccessDenied(_) | AuthError::Forbidden(_) => StatusCode::FORBIDDEN,
            AuthError::NotFound(_) => StatusCode::NOT_FOUND,
            AuthError::Conflict(_) => StatusCode::CONFLICT,
            AuthError::Crypto(_) | AuthError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };

        let body = err.to_oauth_response(None);
        let mut resp = (status, Json(body)).into_response();
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        if matches!(err, AuthError::InvalidClient(_)) {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Basic realm=\"cangling-auth\""),
            );
        } else if matches!(err, AuthError::Unauthorized(_)) {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer realm=\"cangling-auth\""),
            );
        }
        resp
    }
}

pub fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return first.to_string();
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        return real_ip.trim().to_string();
    }
    "127.0.0.1".to_string()
}

pub fn extract_mount_prefix(headers: &HeaderMap, original_path: &str) -> String {
    if let Some(xfp) = headers
        .get("x-forwarded-prefix")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        let clean = xfp.trim_matches('/');
        if !clean.is_empty() && !clean.contains(['?', '#', '.']) {
            return format!("/{clean}");
        }
    }
    if original_path == "/auth" || original_path.starts_with("/auth/") {
        return "/auth".to_string();
    }
    String::new()
}

pub fn extract_user_agent(headers: &HeaderMap) -> String {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(256)
        .collect()
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let clean = v.trim();
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let rest = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let tok = rest.trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

pub fn build_sso_set_cookie(raw_token: &str, max_age_secs: i64, secure: bool) -> String {
    let secure_flag = if secure { "; Secure" } else { "" };
    format!(
        "{SSO_COOKIE_NAME}={raw_token}; Path=/; Max-Age={max_age_secs}; HttpOnly; SameSite=Lax{secure_flag}"
    )
}

pub fn build_sso_clear_cookie(secure: bool) -> String {
    let secure_flag = if secure { "; Secure" } else { "" };
    format!("{SSO_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure_flag}")
}

#[derive(Debug, Clone)]
pub struct ActiveSsoSession {
    pub session_id: String,
    pub user: UserView,
    pub auth_time: i64,
    pub amr: String,
}

pub async fn resolve_sso_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<ActiveSsoSession>, AuthError> {
    let Some(raw_cookie) = extract_cookie(headers, SSO_COOKIE_NAME) else {
        return Ok(None);
    };
    let token_hash = sha256_hex(&raw_cookie);
    let now_ts = Utc::now().timestamp();

    let row = sqlx::query(
        "SELECT id, user_id, auth_time, amr, expires_at FROM ca_sso_sessions WHERE token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(crate::db::db_err)?;

    let Some(r) = row else {
        return Ok(None);
    };
    let expires_at: i64 = r.get("expires_at");
    let session_id: String = r.get("id");
    if expires_at <= now_ts {
        let _ = sqlx::query("DELETE FROM ca_sso_sessions WHERE id = ?")
            .bind(&session_id)
            .execute(&state.pool)
            .await;
        return Ok(None);
    }

    let user_id: String = r.get("user_id");
    let Some(user) = load_user_with_claims(&state.pool, &user_id).await? else {
        return Ok(None);
    };
    if user.status != "active" {
        return Ok(None);
    }

    let _ = sqlx::query("UPDATE ca_sso_sessions SET last_active_at = ? WHERE id = ?")
        .bind(now_ts)
        .bind(&session_id)
        .execute(&state.pool)
        .await;

    Ok(Some(ActiveSsoSession {
        session_id,
        user,
        auth_time: r.get("auth_time"),
        amr: r.get("amr"),
    }))
}

pub async fn require_authenticated_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(UserView, Option<String>), AuthError> {
    if let Some(sess) = resolve_sso_session(state, headers).await? {
        return Ok((sess.user, Some(sess.session_id)));
    }
    if let Some(bearer) = extract_bearer_token(headers) {
        let claims = verify_local_access_token(state, &bearer).await?;
        if let Some(user) = load_user_with_claims(&state.pool, &claims.sub).await?
            && user.status == "active"
        {
            return Ok((user, None));
        }
    }
    Err(AuthError::Unauthorized(
        "Authentication required (SSO session or Bearer token)".into(),
    ))
}

#[derive(Debug, Clone)]
pub struct AdminActor {
    pub id: Option<String>,
    pub name: String,
}

pub async fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<AdminActor, AuthError> {
    if let (Some(expected), Some(actual)) = (
        state.admin_bootstrap_token.as_deref(),
        extract_bearer_token(headers),
    ) && !expected.is_empty()
        && auth_core::constant_time_eq_str(expected, &actual)
    {
        return Ok(AdminActor {
            id: None,
            name: "bootstrap-token".into(),
        });
    }

    let (user, _) = require_authenticated_user(state, headers).await?;
    if user.roles.iter().any(|r| r == "admin") {
        Ok(AdminActor {
            id: Some(user.id),
            name: user.username,
        })
    } else {
        Err(AuthError::Forbidden(
            "Administrator role ('admin') required".into(),
        ))
    }
}

pub async fn verify_local_access_token(
    state: &AppState,
    token: &str,
) -> Result<AccessTokenClaims, AuthError> {
    let jwks = state.load_active_jwks().await?;
    let (_, claims): (_, AccessTokenClaims) = verify_jwt_with_jwks(token, &jwks)?;
    let now = Utc::now().timestamp();
    if claims.iss != state.issuer_url {
        return Err(AuthError::Unauthorized("Invalid token issuer".into()));
    }
    if claims.exp <= now {
        return Err(AuthError::Unauthorized("Access token expired".into()));
    }
    let revoked: Option<String> =
        sqlx::query_scalar("SELECT jti FROM ca_revoked_tokens WHERE jti = ?")
            .bind(&claims.jti)
            .fetch_optional(&state.pool)
            .await
            .map_err(crate::db::db_err)?;
    if revoked.is_some() {
        return Err(AuthError::Unauthorized(
            "Access token has been revoked".into(),
        ));
    }
    Ok(claims)
}
