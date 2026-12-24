use std::collections::HashSet;

use auth_core::{
    AccessTokenClaims, AudienceClaim, AuthError, AuthorizeQuery, DcrPolicyConfig,
    DynamicClientRegistrationRequest, DynamicClientRegistrationResponse, IdTokenClaims,
    IntrospectionRequest, IntrospectionResponse, JwksDocument, LogoutQuery, OidcDiscoveryDocument,
    RevocationRequest, SigningAlgorithm, TokenFormRequest, TokenResponse, UserInfoClaims, UserView,
    compute_at_hash, constant_time_eq_str, decode_jwt_unverified_payload, generate_opaque_token,
    sha256_hex, sign_jwt, validate_oauth21_redirect_uri, validate_s256_challenge_format,
    verify_jwt_with_jwks, verify_s256,
};
use axum::{
    Form, Json,
    extract::{OriginalUri, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use url::Url;
use uuid::Uuid;

use crate::{
    db::{SETTING_DCR_POLICY, db_err, get_json_setting, load_user_with_claims, write_audit_log},
    state::{
        ActiveSsoSession, ApiError, AppState, SSO_COOKIE_NAME, build_sso_clear_cookie,
        extract_bearer_token, extract_client_ip, extract_cookie, extract_mount_prefix,
        require_admin, resolve_sso_session, verify_local_access_token,
    },
};

#[derive(Debug, Clone)]
pub struct StoredClient {
    pub client_id: String,
    pub client_secret_hash: Option<String>,
    pub client_name: String,
    pub description: String,
    pub logo_uri: String,
    pub client_uri: String,
    pub client_type: String,
    pub token_endpoint_auth_method: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub require_pkce: bool,
    pub skip_consent: bool,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub status: String,
}

pub async fn load_client(
    pool: &sqlx::SqlitePool,
    client_id: &str,
) -> Result<Option<StoredClient>, AuthError> {
    let row = sqlx::query("SELECT * FROM ca_oauth_clients WHERE client_id = ?")
        .bind(client_id)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?;
    let Some(r) = row else {
        return Ok(None);
    };
    let redirect_uris: Vec<String> =
        serde_json::from_str(r.get::<&str, _>("redirect_uris_json")).unwrap_or_default();
    let post_logout_redirect_uris: Vec<String> =
        serde_json::from_str(r.get::<&str, _>("post_logout_redirect_uris_json"))
            .unwrap_or_default();
    let grant_types: Vec<String> =
        serde_json::from_str(r.get::<&str, _>("grant_types_json")).unwrap_or_default();
    let response_types: Vec<String> =
        serde_json::from_str(r.get::<&str, _>("response_types_json")).unwrap_or_default();
    let allowed_scopes: Vec<String> = r
        .get::<String, _>("allowed_scopes")
        .split_whitespace()
        .map(str::to_string)
        .collect();

    Ok(Some(StoredClient {
        client_id: r.get("client_id"),
        client_secret_hash: r.get("client_secret_hash"),
        client_name: r.get("client_name"),
        description: r.get("description"),
        logo_uri: r.get("logo_uri"),
        client_uri: r.get("client_uri"),
        client_type: r.get("client_type"),
        token_endpoint_auth_method: r.get("token_endpoint_auth_method"),
        redirect_uris,
        post_logout_redirect_uris,
        grant_types,
        response_types,
        allowed_scopes,
        require_pkce: r.get::<i64, _>("require_pkce") != 0,
        skip_consent: r.get::<i64, _>("skip_consent") != 0,
        access_token_ttl_secs: r.get("access_token_ttl_secs"),
        refresh_token_ttl_secs: r.get("refresh_token_ttl_secs"),
        status: r.get("status"),
    }))
}

struct ActiveSigningKey {
    kid: String,
    alg: SigningAlgorithm,
    private_pem: String,
}

async fn load_active_signing_key(pool: &sqlx::SqlitePool) -> Result<ActiveSigningKey, AuthError> {
    let row = sqlx::query(
        "SELECT kid, alg, private_pem FROM ca_signing_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(db_err)?
    .ok_or_else(|| AuthError::Internal("No active signing key configured in ca_signing_keys".into()))?;

    let alg_str: String = row.get("alg");
    Ok(ActiveSigningKey {
        kid: row.get("kid"),
        alg: SigningAlgorithm::parse(&alg_str)?,
        private_pem: row.get("private_pem"),
    })
}

/// `GET /.well-known/openid-configuration` & `GET /.well-known/oauth-authorization-server`
pub async fn discovery_handler(
    State(state): State<AppState>,
) -> Result<Json<OidcDiscoveryDocument>, ApiError> {
    let scopes: Vec<String> =
        sqlx::query_scalar("SELECT name FROM ca_scopes ORDER BY is_builtin DESC, name ASC")
            .fetch_all(&state.pool)
            .await
            .map_err(db_err)?;

    let iss = state.issuer_url.trim_end_matches('/').to_string();
    Ok(Json(OidcDiscoveryDocument {
        issuer: iss.clone(),
        authorization_endpoint: format!("{iss}/oauth2/authorize"),
        token_endpoint: format!("{iss}/oauth2/token"),
        userinfo_endpoint: format!("{iss}/oauth2/userinfo"),
        jwks_uri: format!("{iss}/oauth2/jwks"),
        registration_endpoint: format!("{iss}/oauth2/register"),
        introspection_endpoint: format!("{iss}/oauth2/introspect"),
        revocation_endpoint: format!("{iss}/oauth2/revoke"),
        end_session_endpoint: format!("{iss}/oauth2/logout"),
        response_types_supported: vec!["code".into()],
        response_modes_supported: vec!["query".into()],
        grant_types_supported: vec![
            "authorization_code".into(),
            "refresh_token".into(),
            "client_credentials".into(),
        ],
        subject_types_supported: vec!["public".into()],
        id_token_signing_alg_values_supported: vec!["RS256".into(), "ES256".into()],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_basic".into(),
            "client_secret_post".into(),
            "none".into(),
        ],
        introspection_endpoint_auth_methods_supported: vec![
            "client_secret_basic".into(),
            "client_secret_post".into(),
        ],
        revocation_endpoint_auth_methods_supported: vec![
            "client_secret_basic".into(),
            "client_secret_post".into(),
            "none".into(),
        ],
        code_challenge_methods_supported: vec!["S256".into()],
        scopes_supported: scopes,
        claims_supported: vec![
            "iss".into(),
            "sub".into(),
            "aud".into(),
            "exp".into(),
            "iat".into(),
            "auth_time".into(),
            "nonce".into(),
            "at_hash".into(),
            "amr".into(),
            "preferred_username".into(),
            "name".into(),
            "email".into(),
            "email_verified".into(),
            "picture".into(),
            "roles".into(),
            "org_id".into(),
            "org_slug".into(),
            "org_name".into(),
        ],
        authorization_response_iss_parameter_supported: true,
        backchannel_logout_supported: false,
        frontchannel_logout_supported: false,
        request_parameter_supported: false,
    }))
}

/// `GET /oauth2/jwks` & `GET /jwks.json`
pub async fn jwks_handler(State(state): State<AppState>) -> Result<Json<JwksDocument>, ApiError> {
    let jwks = state.load_active_jwks().await?;
    Ok(Json(jwks))
}

#[derive(Debug)]
struct ValidatedAuthRequest {
    client: StoredClient,
    redirect_uri: String,
    scopes: Vec<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: String,
    prompts: HashSet<String>,
    max_age: Option<i64>,
}

async fn validate_authorize_params(
    state: &AppState,
    q: &AuthorizeQuery,
) -> Result<Result<ValidatedAuthRequest, Response>, AuthError> {
    let client_id = q
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AuthError::InvalidRequest("Missing required parameter 'client_id'".into())
        })?;

    let client = load_client(&state.pool, client_id)
        .await?
        .ok_or_else(|| AuthError::InvalidClient(format!("Unknown client_id '{client_id}'")))?;
    if client.status != "active" {
        return Err(AuthError::InvalidClient("OAuth client is disabled".into()));
    }

    let redirect_uri = match q
        .redirect_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(uri) => {
            // OAuth 2.1 §4.1.3: strict exact byte-for-byte redirect_uri match
            if !client.redirect_uris.iter().any(|r| r == uri) {
                return Err(AuthError::InvalidRedirectUri(
                    "redirect_uri does not exactly match any registered URI for this client".into(),
                ));
            }
            uri.to_string()
        }
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
        None => {
            return Err(AuthError::InvalidRequest(
                "Missing required parameter 'redirect_uri'".into(),
            ));
        }
    };

    // From this point on, client & redirect_uri are verified: protocol errors redirect to redirect_uri
    let state_param = q.state.clone().filter(|s| !s.is_empty());
    let iss = &state.issuer_url;

    if !client.grant_types.iter().any(|g| g == "authorization_code") {
        return Ok(Err(oauth_error_redirect(
            &redirect_uri,
            "unauthorized_client",
            "Client is not authorized for authorization_code grant",
            state_param.as_deref(),
            iss,
        )));
    }

    if let Some(ref mode) = q.response_mode
        && mode != "query"
    {
        return Ok(Err(oauth_error_redirect(
            &redirect_uri,
            "invalid_request",
            "Only response_mode=query is supported",
            state_param.as_deref(),
            iss,
        )));
    }

    match q.response_type.as_deref() {
        Some("code") => {}
        Some(_) => {
            return Ok(Err(oauth_error_redirect(
                &redirect_uri,
                "unsupported_response_type",
                "OAuth 2.1 requires response_type=code (implicit flow is prohibited)",
                state_param.as_deref(),
                iss,
            )));
        }
        None => {
            return Ok(Err(oauth_error_redirect(
                &redirect_uri,
                "invalid_request",
                "Missing response_type=code",
                state_param.as_deref(),
                iss,
            )));
        }
    }

    let method = q.code_challenge_method.as_deref().unwrap_or("");
    let challenge = q.code_challenge.as_deref().unwrap_or("").trim();
    if client.require_pkce || !challenge.is_empty() || !method.is_empty() {
        if method != "S256" {
            return Ok(Err(oauth_error_redirect(
                &redirect_uri,
                "invalid_request",
                "OAuth 2.1 mandates PKCE with code_challenge_method=S256",
                state_param.as_deref(),
                iss,
            )));
        }
        if let Err(e) = validate_s256_challenge_format(challenge) {
            return Ok(Err(oauth_error_redirect(
                &redirect_uri,
                "invalid_request",
                &e.to_string(),
                state_param.as_deref(),
                iss,
            )));
        }
    }

    let requested_scopes: Vec<String> = q
        .scope
        .as_deref()
        .unwrap_or("openid profile")
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if requested_scopes.is_empty() {
        return Ok(Err(oauth_error_redirect(
            &redirect_uri,
            "invalid_scope",
            "At least one scope must be requested",
            state_param.as_deref(),
            iss,
        )));
    }
    for sc in &requested_scopes {
        if !client.allowed_scopes.iter().any(|allowed| allowed == sc) {
            return Ok(Err(oauth_error_redirect(
                &redirect_uri,
                "invalid_scope",
                &format!("Scope '{sc}' is not allowed for this client"),
                state_param.as_deref(),
                iss,
            )));
        }
    }

    let prompts: HashSet<String> = q
        .prompt
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if prompts.contains("none") && prompts.len() > 1 {
        return Ok(Err(oauth_error_redirect(
            &redirect_uri,
            "invalid_request",
            "prompt=none cannot be combined with other prompt values",
            state_param.as_deref(),
            iss,
        )));
    }

    Ok(Ok(ValidatedAuthRequest {
        client,
        redirect_uri,
        scopes: requested_scopes,
        state: state_param,
        nonce: q.nonce.clone().filter(|s| !s.is_empty()),
        code_challenge: challenge.to_string(),
        prompts,
        max_age: q.max_age,
    }))
}

/// `GET /oauth2/authorize`
pub async fn authorize_handler(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Query(q): Query<AuthorizeQuery>,
) -> Result<Response, ApiError> {
    let mount_prefix = extract_mount_prefix(&headers, orig_uri.path());
    let validated = match validate_authorize_params(&state, &q).await? {
        Ok(v) => v,
        Err(redirect_resp) => return Ok(redirect_resp),
    };

    let sso_opt = resolve_sso_session(&state, &headers).await?;
    let now_ts = Utc::now().timestamp();

    let needs_fresh_login = match &sso_opt {
        None => true,
        Some(sess) => {
            if validated.prompts.contains("login") {
                true
            } else if let Some(max_age) = validated.max_age {
                now_ts - sess.auth_time > max_age
            } else {
                false
            }
        }
    };

    if needs_fresh_login {
        if validated.prompts.contains("none") {
            return Ok(oauth_error_redirect(
                &validated.redirect_uri,
                "login_required",
                "End-user is not currently authenticated",
                validated.state.as_deref(),
                &state.issuer_url,
            ));
        }

        // Strip `prompt=login` from return_to so returning after fresh login doesn't loop
        let mut next_q = q.clone();
        if validated.prompts.contains("login") {
            let remaining: Vec<String> = validated
                .prompts
                .iter()
                .filter(|p| p.as_str() != "login")
                .cloned()
                .collect();
            next_q.prompt = if remaining.is_empty() {
                None
            } else {
                Some(remaining.join(" "))
            };
        }
        let authorize_qs = serde_urlencoded::to_string(&next_q).unwrap_or_default();
        let return_to = format!("{mount_prefix}/oauth2/authorize?{authorize_qs}");
        let mut login_url = Url::parse("http://local/").expect("static url");
        login_url
            .query_pairs_mut()
            .append_pair("view", "login")
            .append_pair("return_to", &return_to);
        if let Some(ref hint) = q.login_hint {
            login_url.query_pairs_mut().append_pair("login_hint", hint);
        }
        let rel = format!(
            "{mount_prefix}/?{}",
            login_url.query().unwrap_or("view=login")
        );
        return Ok(Redirect::to(&rel).into_response());
    }

    let sess = sso_opt.expect("checked Some above");
    let has_saved_consent = check_user_consent(
        &state.pool,
        &sess.user.id,
        &validated.client.client_id,
        &validated.scopes,
    )
    .await?;

    let skip_consent = !validated.prompts.contains("consent")
        && (validated.client.skip_consent || has_saved_consent);

    if skip_consent {
        let ip = extract_client_ip(&headers);
        let redirect_target =
            issue_authorization_code_redirect(&state, &validated, &sess, &ip).await?;
        return Ok(Redirect::to(&redirect_target).into_response());
    }

    if validated.prompts.contains("none") {
        return Ok(oauth_error_redirect(
            &validated.redirect_uri,
            "consent_required",
            "User consent is required",
            validated.state.as_deref(),
            &state.issuer_url,
        ));
    }

    let consent_qs = serde_urlencoded::to_string(&q).unwrap_or_default();
    let rel = format!("{mount_prefix}/?view=consent&{consent_qs}");
    Ok(Redirect::to(&rel).into_response())
}

#[derive(Debug, Serialize)]
pub struct ConsentScopeDetail {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Serialize)]
pub struct ConsentContextResponse {
    pub client_id: String,
    pub client_name: String,
    pub client_description: String,
    pub client_uri: String,
    pub logo_uri: String,
    pub redirect_host: String,
    pub scopes: Vec<ConsentScopeDetail>,
    pub user: UserView,
}

/// `GET /api/v1/auth/consent-context`
pub async fn consent_context_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuthorizeQuery>,
) -> Result<Json<ConsentContextResponse>, ApiError> {
    let sess = resolve_sso_session(&state, &headers)
        .await?
        .ok_or_else(|| {
            AuthError::Unauthorized("SSO session expired; please sign in again".into())
        })?;
    let validated = match validate_authorize_params(&state, &q).await? {
        Ok(v) => v,
        Err(_) => {
            return Err(ApiError(AuthError::InvalidRequest(
                "Invalid OAuth 2.1 authorization request parameters".into(),
            )));
        }
    };

    let scope_rows = sqlx::query("SELECT name, description FROM ca_scopes")
        .fetch_all(&state.pool)
        .await
        .map_err(db_err)?;
    let mut desc_map = std::collections::HashMap::new();
    for r in scope_rows {
        desc_map.insert(
            r.get::<String, _>("name"),
            r.get::<String, _>("description"),
        );
    }

    let scopes = validated
        .scopes
        .iter()
        .map(|s| ConsentScopeDetail {
            name: s.clone(),
            description: desc_map
                .get(s)
                .cloned()
                .unwrap_or_else(|| format!("访问权限域: {s}")),
        })
        .collect();

    let redirect_host = Url::parse(&validated.redirect_uri)
        .ok()
        .map(|u| {
            let scheme = u.scheme();
            let host = u.host_str().unwrap_or("");
            match u.port() {
                Some(p) => format!("{scheme}://{host}:{p}"),
                None => format!("{scheme}://{host}"),
            }
        })
        .unwrap_or_else(|| validated.redirect_uri.clone());

    Ok(Json(ConsentContextResponse {
        client_id: validated.client.client_id,
        client_name: validated.client.client_name,
        client_description: validated.client.description,
        client_uri: validated.client.client_uri,
        logo_uri: validated.client.logo_uri,
        redirect_host,
        scopes,
        user: sess.user,
    }))
}

#[derive(Debug, Deserialize)]
pub struct ConsentDecisionPayload {
    pub approved: bool,
    #[serde(default = "default_true")]
    pub remember: bool,
    pub authorize: AuthorizeQuery,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct ConsentDecisionResponse {
    pub redirect_to: String,
}

/// `POST /api/v1/auth/consent-decision`
pub async fn consent_decision_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<ConsentDecisionPayload>,
) -> Result<Json<ConsentDecisionResponse>, ApiError> {
    let sess = resolve_sso_session(&state, &headers)
        .await?
        .ok_or_else(|| AuthError::Unauthorized("SSO session required".into()))?;
    let ip = extract_client_ip(&headers);

    let validated = match validate_authorize_params(&state, &payload.authorize).await? {
        Ok(v) => v,
        Err(_) => {
            return Err(ApiError(AuthError::InvalidRequest(
                "Invalid OAuth 2.1 authorization parameters".into(),
            )));
        }
    };

    if !payload.approved {
        write_audit_log(
            &state.pool,
            "oauth.consent_denied",
            Some(&sess.user.id),
            &sess.user.username,
            Some(&validated.client.client_id),
            &ip,
            "denied",
            json!({ "scopes": validated.scopes }),
        )
        .await;
        let url = build_oauth_error_redirect_url(
            &validated.redirect_uri,
            "access_denied",
            "The resource owner denied the authorization request",
            validated.state.as_deref(),
            &state.issuer_url,
        );
        return Ok(Json(ConsentDecisionResponse { redirect_to: url }));
    }

    if payload.remember {
        save_user_consent(
            &state.pool,
            &sess.user.id,
            &validated.client.client_id,
            &validated.scopes,
        )
        .await?;
    }

    let redirect_to = issue_authorization_code_redirect(&state, &validated, &sess, &ip).await?;
    Ok(Json(ConsentDecisionResponse { redirect_to }))
}

async fn check_user_consent(
    pool: &sqlx::SqlitePool,
    user_id: &str,
    client_id: &str,
    requested_scopes: &[String],
) -> Result<bool, AuthError> {
    let saved: Option<String> = sqlx::query_scalar(
        "SELECT granted_scopes FROM ca_user_consents WHERE user_id = ? AND client_id = ?",
    )
    .bind(user_id)
    .bind(client_id)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;

    let Some(raw) = saved else {
        return Ok(false);
    };
    let granted_set: HashSet<&str> = raw.split_whitespace().collect();
    Ok(requested_scopes
        .iter()
        .all(|s| granted_set.contains(s.as_str())))
}

async fn save_user_consent(
    pool: &sqlx::SqlitePool,
    user_id: &str,
    client_id: &str,
    requested_scopes: &[String],
) -> Result<(), AuthError> {
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT granted_scopes FROM ca_user_consents WHERE user_id = ? AND client_id = ?",
    )
    .bind(user_id)
    .bind(client_id)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;

    let mut merged: Vec<String> = existing
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect();
    for s in requested_scopes {
        if !merged.contains(s) {
            merged.push(s.clone());
        }
    }
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        r#"
        INSERT INTO ca_user_consents (user_id, client_id, granted_scopes, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(user_id, client_id) DO UPDATE SET
            granted_scopes = excluded.granted_scopes,
            updated_at = excluded.updated_at
        "#,
    )
    .bind(user_id)
    .bind(client_id)
    .bind(merged.join(" "))
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn issue_authorization_code_redirect(
    state: &AppState,
    validated: &ValidatedAuthRequest,
    sess: &ActiveSsoSession,
    ip: &str,
) -> Result<String, AuthError> {
    let raw_code = generate_opaque_token("ca_code_", 32);
    let code_hash = sha256_hex(&raw_code);
    let now_ts = Utc::now().timestamp();
    let expires_at = now_ts + state.auth_code_ttl_secs;
    let scope_str = validated.scopes.join(" ");
    let now_iso = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO ca_auth_codes (
            code_hash, client_id, user_id, session_id, redirect_uri, scope,
            code_challenge, code_challenge_method, nonce, auth_time, expires_at, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'S256', ?, ?, ?, ?)
        "#,
    )
    .bind(&code_hash)
    .bind(&validated.client.client_id)
    .bind(&sess.user.id)
    .bind(&sess.session_id)
    .bind(&validated.redirect_uri)
    .bind(&scope_str)
    .bind(&validated.code_challenge)
    .bind(validated.nonce.as_deref())
    .bind(sess.auth_time)
    .bind(expires_at)
    .bind(&now_iso)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "oauth.authorize_code_issued",
        Some(&sess.user.id),
        &sess.user.username,
        Some(&validated.client.client_id),
        ip,
        "success",
        json!({ "scope": scope_str, "redirect_uri": validated.redirect_uri }),
    )
    .await;

    let mut url = Url::parse(&validated.redirect_uri)
        .map_err(|e| AuthError::InvalidRedirectUri(format!("Invalid redirect_uri: {e}")))?;
    url.query_pairs_mut().append_pair("code", &raw_code);
    if let Some(ref st) = validated.state {
        url.query_pairs_mut().append_pair("state", st);
    }
    // RFC 9207 OAuth 2.0 Authorization Server Issuer Identification
    url.query_pairs_mut().append_pair("iss", &state.issuer_url);
    Ok(url.to_string())
}

fn build_oauth_error_redirect_url(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
    issuer: &str,
) -> String {
    let Ok(mut url) = Url::parse(redirect_uri) else {
        return "/".to_string();
    };
    url.query_pairs_mut()
        .append_pair("error", error)
        .append_pair("error_description", description);
    if let Some(st) = state {
        url.query_pairs_mut().append_pair("state", st);
    }
    url.query_pairs_mut().append_pair("iss", issuer);
    url.to_string()
}

fn oauth_error_redirect(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
    issuer: &str,
) -> Response {
    let target = build_oauth_error_redirect_url(redirect_uri, error, description, state, issuer);
    Redirect::to(&target).into_response()
}

/// Extract `(client_id, Option<client_secret>, used_basic)` from HTTP Basic or POST form.
fn extract_client_credentials(
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_client_secret: Option<&str>,
) -> Result<(String, Option<String>, bool), AuthError> {
    if let Some(auth_val) = headers.get(header::AUTHORIZATION) {
        let raw = auth_val
            .to_str()
            .map_err(|_| AuthError::InvalidClient("Invalid Authorization header".into()))?
            .trim();
        if let Some(b64) = raw
            .strip_prefix("Basic ")
            .or_else(|| raw.strip_prefix("basic "))
        {
            if form_client_secret.filter(|s| !s.is_empty()).is_some() {
                return Err(AuthError::InvalidRequest(
                    "RFC 6749 §2.3 forbids sending client credentials in both Authorization header and POST body"
                        .into(),
                ));
            }
            let decoded = BASE64_STD
                .decode(b64.trim())
                .map_err(|_| AuthError::InvalidClient("Malformed HTTP Basic credentials".into()))?;
            let cred_str = String::from_utf8(decoded).map_err(|_| {
                AuthError::InvalidClient("Invalid UTF-8 in Basic credentials".into())
            })?;
            let (raw_id, raw_sec) = cred_str.split_once(':').ok_or_else(|| {
                AuthError::InvalidClient("Basic auth missing ':' separator".into())
            })?;
            // RFC 6749 §2.3.1: client_id & client_secret in Basic auth may be form-urlencoded
            let cid = urlencoding_decode(raw_id);
            let csec = urlencoding_decode(raw_sec);
            if let Some(f_cid) = form_client_id.filter(|s| !s.is_empty())
                && f_cid != cid
            {
                return Err(AuthError::InvalidClient(
                    "Mismatched client_id between Basic header and form body".into(),
                ));
            }
            return Ok((cid, Some(csec), true));
        }
    }

    let cid = form_client_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::InvalidClient("Missing client authentication".into()))?
        .to_string();
    let csec = form_client_secret
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    Ok((cid, csec, false))
}

fn urlencoding_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("v={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| s.to_string())
}

async fn authenticate_client_for_endpoint(
    pool: &sqlx::SqlitePool,
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_client_secret: Option<&str>,
) -> Result<StoredClient, AuthError> {
    let (client_id, secret_opt, used_basic) =
        extract_client_credentials(headers, form_client_id, form_client_secret)?;
    let client = load_client(pool, &client_id)
        .await?
        .ok_or_else(|| AuthError::InvalidClient("Invalid client credentials".into()))?;
    if client.status != "active" {
        return Err(AuthError::InvalidClient("Client is disabled".into()));
    }

    match client.token_endpoint_auth_method.as_str() {
        "none" => {
            if secret_opt.is_some() {
                return Err(AuthError::InvalidClient(
                    "Public client configured with auth_method='none' must not send a client_secret"
                        .into(),
                ));
            }
        }
        "client_secret_basic" | "client_secret_post" => {
            if client.token_endpoint_auth_method == "client_secret_basic"
                && !used_basic
                && secret_opt.is_none()
            {
                return Err(AuthError::InvalidClient(
                    "Client requires HTTP Basic authentication".into(),
                ));
            }
            let provided = secret_opt.ok_or_else(|| {
                AuthError::InvalidClient(
                    "Confidential client must authenticate with client_secret".into(),
                )
            })?;
            let expected_hash = client.client_secret_hash.as_deref().ok_or_else(|| {
                AuthError::InvalidClient("Confidential client has no active secret".into())
            })?;
            let provided_hash = sha256_hex(&provided);
            if !constant_time_eq_str(&provided_hash, expected_hash) {
                return Err(AuthError::InvalidClient("Invalid client_secret".into()));
            }
        }
        other => {
            return Err(AuthError::InvalidClient(format!(
                "Unsupported client auth method '{other}'"
            )));
        }
    }

    Ok(client)
}

/// `POST /oauth2/token`
pub async fn token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenFormRequest>,
) -> Result<Response, ApiError> {
    let ip = extract_client_ip(&headers);
    let client = authenticate_client_for_endpoint(
        &state.pool,
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?;

    if !client.grant_types.iter().any(|g| g == &form.grant_type) {
        if form.grant_type == "password" {
            return Err(ApiError(AuthError::UnsupportedGrantType(
                "OAuth 2.1 removes Resource Owner Password Credentials (grant_type=password)"
                    .into(),
            )));
        }
        if !matches!(
            form.grant_type.as_str(),
            "authorization_code" | "refresh_token" | "client_credentials"
        ) {
            return Err(ApiError(AuthError::UnsupportedGrantType(format!(
                "Unsupported grant_type '{}'",
                form.grant_type
            ))));
        }
        return Err(ApiError(AuthError::UnauthorizedClient(format!(
            "Client '{}' is not authorized for grant_type '{}'",
            client.client_id, form.grant_type
        ))));
    }

    let token_resp = match form.grant_type.as_str() {
        "authorization_code" => {
            handle_authorization_code_grant(&state, &client, &form, &ip).await?
        }
        "refresh_token" => handle_refresh_token_grant(&state, &client, &form, &ip).await?,
        "client_credentials" => {
            handle_client_credentials_grant(&state, &client, &form, &ip).await?
        }
        other => {
            return Err(ApiError(AuthError::UnsupportedGrantType(format!(
                "Unsupported grant_type '{other}'"
            ))));
        }
    };

    let mut resp = (StatusCode::OK, Json(token_resp)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp.headers_mut()
        .insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
    Ok(resp)
}

async fn handle_authorization_code_grant(
    state: &AppState,
    client: &StoredClient,
    form: &TokenFormRequest,
    ip: &str,
) -> Result<TokenResponse, AuthError> {
    let raw_code = form
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::InvalidRequest("Missing 'code' parameter".into()))?;
    let code_hash = sha256_hex(raw_code);
    let now_ts = Utc::now().timestamp();

    let row = sqlx::query("SELECT * FROM ca_auth_codes WHERE code_hash = ?")
        .bind(&code_hash)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| AuthError::InvalidGrant("Unknown or expired authorization code".into()))?;

    let consumed_at: Option<i64> = row.get("consumed_at");
    let code_client_id: String = row.get("client_id");
    let user_id: String = row.get("user_id");

    // OAuth 2.1 §4.1.2: If an authorization code is used more than once, revoke all tokens issued from it!
    if consumed_at.is_some() {
        let issued_family: Option<String> = row.get("issued_family_id");
        let issued_jti: Option<String> = row.get("issued_access_jti");
        if let Some(ref fam) = issued_family {
            revoke_refresh_family(&state.pool, fam, now_ts, "auth_code_replay").await?;
        }
        if let Some(ref jti) = issued_jti {
            let _ = sqlx::query(
                "INSERT OR IGNORE INTO ca_revoked_tokens (jti, client_id, user_id, reason, expires_at, revoked_at) VALUES (?, ?, ?, 'auth_code_replay', ?, ?)",
            )
            .bind(jti)
            .bind(&code_client_id)
            .bind(&user_id)
            .bind(now_ts + client.access_token_ttl_secs)
            .bind(now_ts)
            .execute(&state.pool)
            .await;
        }
        write_audit_log(
            &state.pool,
            "oauth.code_replay_blocked",
            Some(&user_id),
            "",
            Some(&client.client_id),
            ip,
            "denied",
            json!({ "revoked_family_id": issued_family, "revoked_jti": issued_jti }),
        )
        .await;
        return Err(AuthError::InvalidGrant(
            "Authorization code has already been used; associated tokens have been revoked".into(),
        ));
    }

    let expires_at: i64 = row.get("expires_at");
    if expires_at <= now_ts {
        return Err(AuthError::InvalidGrant(
            "Authorization code has expired".into(),
        ));
    }
    if code_client_id != client.client_id {
        return Err(AuthError::InvalidGrant(
            "Authorization code was not issued to this client".into(),
        ));
    }

    let stored_redirect: String = row.get("redirect_uri");
    let provided_redirect = form.redirect_uri.as_deref().unwrap_or("");
    if provided_redirect != stored_redirect {
        return Err(AuthError::InvalidGrant(
            "redirect_uri does not match the authorization request".into(),
        ));
    }

    let stored_challenge: String = row.get("code_challenge");
    let verifier = form.code_verifier.as_deref().ok_or_else(|| {
        AuthError::InvalidRequest("OAuth 2.1 requires PKCE 'code_verifier'".into())
    })?;
    verify_s256(verifier, &stored_challenge)?;

    let user = load_user_with_claims(&state.pool, &user_id)
        .await?
        .ok_or_else(|| AuthError::InvalidGrant("User no longer exists".into()))?;
    if user.status != "active" {
        return Err(AuthError::InvalidGrant("User account is disabled".into()));
    }

    let scope: String = row.get("scope");
    let nonce: Option<String> = row.get("nonce");
    let auth_time: i64 = row.get("auth_time");
    let session_id: Option<String> = row.get("session_id");

    let signing_key = load_active_signing_key(&state.pool).await?;
    let access_jti = Uuid::new_v4().to_string();
    let family_id = Uuid::new_v4().to_string();

    // Atomically mark authorization code consumed before returning tokens
    let updated = sqlx::query(
        "UPDATE ca_auth_codes SET consumed_at = ?, issued_family_id = ?, issued_access_jti = ? WHERE code_hash = ? AND consumed_at IS NULL",
    )
    .bind(now_ts)
    .bind(&family_id)
    .bind(&access_jti)
    .bind(&code_hash)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;
    if updated.rows_affected() == 0 {
        return Err(AuthError::InvalidGrant(
            "Concurrent authorization code consumption rejected".into(),
        ));
    }

    let scopes_set: HashSet<&str> = scope.split_whitespace().collect();
    let access_token = mint_user_access_token(
        &state.issuer_url,
        &signing_key,
        client,
        &user,
        &scope,
        &scopes_set,
        &access_jti,
        "authorization_code",
        now_ts,
    )?;

    let id_token = if scopes_set.contains("openid") {
        Some(mint_id_token(
            &state.issuer_url,
            &signing_key,
            client,
            &user,
            &scopes_set,
            nonce,
            auth_time,
            &access_token,
            now_ts,
        )?)
    } else {
        None
    };

    let issue_refresh = client.grant_types.iter().any(|g| g == "refresh_token")
        && (scopes_set.contains("offline_access") || client.client_type == "confidential");
    let refresh_token = if issue_refresh {
        Some(
            insert_refresh_token(
                &state.pool,
                &family_id,
                None,
                client,
                &user.id,
                session_id.as_deref(),
                &scope,
                &access_jti,
                auth_time,
                now_ts,
            )
            .await?,
        )
    } else {
        None
    };

    write_audit_log(
        &state.pool,
        "oauth.token_issued",
        Some(&user.id),
        &user.username,
        Some(&client.client_id),
        ip,
        "success",
        json!({ "grant_type": "authorization_code", "scope": scope, "kid": signing_key.kid }),
    )
    .await;

    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in: client.access_token_ttl_secs,
        refresh_token,
        id_token,
        scope,
    })
}

async fn handle_refresh_token_grant(
    state: &AppState,
    client: &StoredClient,
    form: &TokenFormRequest,
    ip: &str,
) -> Result<TokenResponse, AuthError> {
    let raw_rt = form
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::InvalidRequest("Missing 'refresh_token' parameter".into()))?;
    let rt_hash = sha256_hex(raw_rt);
    let now_ts = Utc::now().timestamp();

    let row = sqlx::query("SELECT * FROM ca_refresh_tokens WHERE token_hash = ?")
        .bind(&rt_hash)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| AuthError::InvalidGrant("Unknown refresh token".into()))?;

    let rt_id: String = row.get("id");
    let family_id: String = row.get("family_id");
    let rt_client_id: String = row.get("client_id");
    let user_id: String = row.get("user_id");
    let rotated_at: Option<i64> = row.get("rotated_at");
    let revoked_at: Option<i64> = row.get("revoked_at");
    let expires_at: i64 = row.get("expires_at");

    if rt_client_id != client.client_id {
        return Err(AuthError::InvalidGrant(
            "Refresh token does not belong to this client".into(),
        ));
    }

    // OAuth 2.1 Refresh Token Rotation Replay Detection:
    // If an already-rotated refresh token is replayed, compromise is assumed -> revoke entire family!
    if rotated_at.is_some() {
        revoke_refresh_family(&state.pool, &family_id, now_ts, "refresh_token_replay").await?;
        write_audit_log(
            &state.pool,
            "oauth.refresh_replay_blocked",
            Some(&user_id),
            "",
            Some(&client.client_id),
            ip,
            "denied",
            json!({ "family_id": family_id, "replayed_token_id": rt_id }),
        )
        .await;
        return Err(AuthError::InvalidGrant(
            "Rotated refresh token reuse detected; token family revoked".into(),
        ));
    }

    if revoked_at.is_some() || expires_at <= now_ts {
        return Err(AuthError::InvalidGrant(
            "Refresh token is expired or revoked".into(),
        ));
    }

    let user = load_user_with_claims(&state.pool, &user_id)
        .await?
        .ok_or_else(|| AuthError::InvalidGrant("User no longer exists".into()))?;
    if user.status != "active" {
        return Err(AuthError::InvalidGrant("User account is disabled".into()));
    }

    let original_scope: String = row.get("scope");
    let orig_set: HashSet<&str> = original_scope.split_whitespace().collect();
    let effective_scope =
        if let Some(req_sc) = form.scope.as_deref().filter(|s| !s.trim().is_empty()) {
            let req_vec: Vec<&str> = req_sc.split_whitespace().collect();
            for s in &req_vec {
                if !orig_set.contains(s) {
                    return Err(AuthError::InvalidScope(format!(
                        "Requested scope '{s}' exceeds original grant"
                    )));
                }
            }
            req_vec.join(" ")
        } else {
            original_scope.clone()
        };

    let mark_rotated = sqlx::query(
        "UPDATE ca_refresh_tokens SET rotated_at = ? WHERE id = ? AND rotated_at IS NULL AND revoked_at IS NULL",
    )
    .bind(now_ts)
    .bind(&rt_id)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;
    if mark_rotated.rows_affected() == 0 {
        return Err(AuthError::InvalidGrant(
            "Concurrent refresh token rotation rejected".into(),
        ));
    }

    let auth_time: i64 = row.get("auth_time");
    let session_id: Option<String> = row.get("session_id");
    let signing_key = load_active_signing_key(&state.pool).await?;
    let access_jti = Uuid::new_v4().to_string();
    let scopes_set: HashSet<&str> = effective_scope.split_whitespace().collect();

    let access_token = mint_user_access_token(
        &state.issuer_url,
        &signing_key,
        client,
        &user,
        &effective_scope,
        &scopes_set,
        &access_jti,
        "refresh_token",
        now_ts,
    )?;

    let id_token = if scopes_set.contains("openid") {
        Some(mint_id_token(
            &state.issuer_url,
            &signing_key,
            client,
            &user,
            &scopes_set,
            None,
            auth_time,
            &access_token,
            now_ts,
        )?)
    } else {
        None
    };

    let new_refresh_token = insert_refresh_token(
        &state.pool,
        &family_id,
        Some(&rt_id),
        client,
        &user.id,
        session_id.as_deref(),
        &effective_scope,
        &access_jti,
        auth_time,
        now_ts,
    )
    .await?;

    write_audit_log(
        &state.pool,
        "oauth.token_refreshed",
        Some(&user.id),
        &user.username,
        Some(&client.client_id),
        ip,
        "success",
        json!({ "family_id": family_id, "scope": effective_scope }),
    )
    .await;

    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in: client.access_token_ttl_secs,
        refresh_token: Some(new_refresh_token),
        id_token,
        scope: effective_scope,
    })
}

async fn handle_client_credentials_grant(
    state: &AppState,
    client: &StoredClient,
    form: &TokenFormRequest,
    ip: &str,
) -> Result<TokenResponse, AuthError> {
    if client.client_type != "confidential" {
        return Err(AuthError::UnauthorizedClient(
            "Only confidential clients may use client_credentials grant".into(),
        ));
    }

    let requested: Vec<String> = match form.scope.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(raw) => {
            let list: Vec<String> = raw.split_whitespace().map(str::to_string).collect();
            for s in &list {
                if !client.allowed_scopes.iter().any(|a| a == s) {
                    return Err(AuthError::InvalidScope(format!(
                        "Scope '{s}' is not permitted for client '{}'",
                        client.client_id
                    )));
                }
            }
            list
        }
        None => client
            .allowed_scopes
            .iter()
            .filter(|s| !matches!(s.as_str(), "openid" | "offline_access"))
            .cloned()
            .collect(),
    };
    let scope_str = requested.join(" ");
    let signing_key = load_active_signing_key(&state.pool).await?;
    let now_ts = Utc::now().timestamp();
    let jti = Uuid::new_v4().to_string();

    let claims = AccessTokenClaims {
        iss: state.issuer_url.clone(),
        sub: client.client_id.clone(),
        aud: AudienceClaim::Single(client.client_id.clone()),
        client_id: client.client_id.clone(),
        exp: now_ts + client.access_token_ttl_secs,
        iat: now_ts,
        nbf: now_ts,
        jti,
        scope: scope_str.clone(),
        preferred_username: Some(client.client_id.clone()),
        email: None,
        roles: None,
        org_id: None,
        org_slug: None,
        grant_type: Some("client_credentials".into()),
    };

    let access_token = sign_jwt(
        signing_key.alg,
        &signing_key.kid,
        "at+jwt",
        &signing_key.private_pem,
        &claims,
    )?;

    write_audit_log(
        &state.pool,
        "oauth.client_credentials_issued",
        None,
        &client.client_name,
        Some(&client.client_id),
        ip,
        "success",
        json!({ "scope": scope_str, "kid": signing_key.kid }),
    )
    .await;

    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in: client.access_token_ttl_secs,
        refresh_token: None,
        id_token: None,
        scope: scope_str,
    })
}

#[allow(clippy::too_many_arguments)]
fn mint_user_access_token(
    issuer: &str,
    signing_key: &ActiveSigningKey,
    client: &StoredClient,
    user: &UserView,
    scope: &str,
    scopes_set: &HashSet<&str>,
    jti: &str,
    grant_type: &str,
    now_ts: i64,
) -> Result<String, AuthError> {
    let claims = AccessTokenClaims {
        iss: issuer.to_string(),
        sub: user.id.clone(),
        aud: AudienceClaim::Multiple(vec![client.client_id.clone(), issuer.to_string()]),
        client_id: client.client_id.clone(),
        exp: now_ts + client.access_token_ttl_secs,
        iat: now_ts,
        nbf: now_ts,
        jti: jti.to_string(),
        scope: scope.to_string(),
        preferred_username: scopes_set
            .contains("profile")
            .then(|| user.username.clone()),
        email: scopes_set
            .contains("email")
            .then(|| user.email.clone())
            .flatten(),
        roles: scopes_set.contains("roles").then(|| user.roles.clone()),
        org_id: scopes_set
            .contains("org")
            .then(|| user.org_id.clone())
            .flatten(),
        org_slug: scopes_set
            .contains("org")
            .then(|| user.org_slug.clone())
            .flatten(),
        grant_type: Some(grant_type.to_string()),
    };

    sign_jwt(
        signing_key.alg,
        &signing_key.kid,
        "at+jwt",
        &signing_key.private_pem,
        &claims,
    )
}

#[allow(clippy::too_many_arguments)]
fn mint_id_token(
    issuer: &str,
    signing_key: &ActiveSigningKey,
    client: &StoredClient,
    user: &UserView,
    scopes_set: &HashSet<&str>,
    nonce: Option<String>,
    auth_time: i64,
    access_token: &str,
    now_ts: i64,
) -> Result<String, AuthError> {
    let amr_val = if user.auth_source == "ldap" {
        vec!["ldap".to_string(), "pwd".to_string()]
    } else {
        vec!["pwd".to_string()]
    };
    let claims = IdTokenClaims {
        iss: issuer.to_string(),
        sub: user.id.clone(),
        aud: AudienceClaim::Single(client.client_id.clone()),
        exp: now_ts + client.access_token_ttl_secs,
        iat: now_ts,
        auth_time,
        jti: Uuid::new_v4().to_string(),
        nonce,
        at_hash: Some(compute_at_hash(access_token)),
        azp: Some(client.client_id.clone()),
        amr: Some(amr_val),
        preferred_username: scopes_set
            .contains("profile")
            .then(|| user.username.clone()),
        name: scopes_set.contains("profile").then(|| {
            if user.display_name.is_empty() {
                user.username.clone()
            } else {
                user.display_name.clone()
            }
        }),
        email: scopes_set
            .contains("email")
            .then(|| user.email.clone())
            .flatten(),
        email_verified: scopes_set.contains("email").then_some(user.email_verified),
        picture: (scopes_set.contains("profile") && !user.avatar_url.is_empty())
            .then(|| user.avatar_url.clone()),
        roles: scopes_set.contains("roles").then(|| user.roles.clone()),
        org_id: scopes_set
            .contains("org")
            .then(|| user.org_id.clone())
            .flatten(),
        org_slug: scopes_set
            .contains("org")
            .then(|| user.org_slug.clone())
            .flatten(),
        org_name: scopes_set
            .contains("org")
            .then(|| user.org_name.clone())
            .flatten(),
    };

    sign_jwt(
        signing_key.alg,
        &signing_key.kid,
        "JWT",
        &signing_key.private_pem,
        &claims,
    )
}

#[allow(clippy::too_many_arguments)]
async fn insert_refresh_token(
    pool: &sqlx::SqlitePool,
    family_id: &str,
    parent_id: Option<&str>,
    client: &StoredClient,
    user_id: &str,
    session_id: Option<&str>,
    scope: &str,
    access_jti: &str,
    auth_time: i64,
    now_ts: i64,
) -> Result<String, AuthError> {
    let raw_rt = generate_opaque_token("ca_rt_", 36);
    let rt_hash = sha256_hex(&raw_rt);
    let id = Uuid::new_v4().to_string();
    let expires_at = now_ts + client.refresh_token_ttl_secs;
    let now_iso = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO ca_refresh_tokens (
            id, token_hash, family_id, parent_id, client_id, user_id, session_id,
            scope, access_jti, auth_time, expires_at, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(&id)
    .bind(&rt_hash)
    .bind(family_id)
    .bind(parent_id)
    .bind(&client.client_id)
    .bind(user_id)
    .bind(session_id)
    .bind(scope)
    .bind(access_jti)
    .bind(auth_time)
    .bind(expires_at)
    .bind(&now_iso)
    .execute(pool)
    .await
    .map_err(db_err)?;

    Ok(raw_rt)
}

pub async fn revoke_refresh_family(
    pool: &sqlx::SqlitePool,
    family_id: &str,
    now_ts: i64,
    reason: &str,
) -> Result<(), AuthError> {
    let rows = sqlx::query(
        "SELECT access_jti, client_id, user_id FROM ca_refresh_tokens WHERE family_id = ?",
    )
    .bind(family_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;

    sqlx::query(
        "UPDATE ca_refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
    )
    .bind(now_ts)
    .bind(family_id)
    .execute(pool)
    .await
    .map_err(db_err)?;

    for r in rows {
        let jti: String = r.get("access_jti");
        let cid: String = r.get("client_id");
        let uid: String = r.get("user_id");
        let _ = sqlx::query(
            "INSERT OR IGNORE INTO ca_revoked_tokens (jti, client_id, user_id, reason, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(jti)
        .bind(cid)
        .bind(uid)
        .bind(reason)
        .bind(now_ts + 86400)
        .bind(now_ts)
        .execute(pool)
        .await;
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
pub struct UserInfoForm {
    pub access_token: Option<String>,
}

/// `GET|POST /oauth2/userinfo`
pub async fn userinfo_get_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<UserInfoClaims>, ApiError> {
    let token = extract_bearer_token(&headers)
        .ok_or_else(|| AuthError::Unauthorized("Missing Bearer access_token".into()))?;
    build_userinfo_response(&state, &token).await
}

pub async fn userinfo_post_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Result<Json<UserInfoClaims>, ApiError> {
    let token = extract_bearer_token(&headers)
        .or_else(|| {
            serde_urlencoded::from_str::<UserInfoForm>(&body)
                .ok()
                .and_then(|f| f.access_token)
                .filter(|s| !s.trim().is_empty())
        })
        .ok_or_else(|| AuthError::Unauthorized("Missing Bearer access_token".into()))?;
    build_userinfo_response(&state, &token).await
}

async fn build_userinfo_response(
    state: &AppState,
    token: &str,
) -> Result<Json<UserInfoClaims>, ApiError> {
    let claims = verify_local_access_token(state, token).await?;
    let scopes: HashSet<&str> = claims.scope.split_whitespace().collect();

    let Some(user) = load_user_with_claims(&state.pool, &claims.sub).await? else {
        return Ok(Json(UserInfoClaims {
            sub: claims.sub,
            preferred_username: claims.preferred_username,
            name: None,
            email: None,
            email_verified: None,
            picture: None,
            phone_number: None,
            roles: None,
            org_id: None,
            org_slug: None,
            org_name: None,
            auth_source: None,
            updated_at: None,
        }));
    };

    if user.status != "active" {
        return Err(ApiError(AuthError::Unauthorized(
            "User account is disabled".into(),
        )));
    }

    Ok(Json(UserInfoClaims {
        sub: user.id,
        preferred_username: scopes.contains("profile").then_some(user.username.clone()),
        name: scopes
            .contains("profile")
            .then_some(if user.display_name.is_empty() {
                user.username
            } else {
                user.display_name
            }),
        email: scopes.contains("email").then_some(user.email).flatten(),
        email_verified: scopes.contains("email").then_some(user.email_verified),
        picture: (scopes.contains("profile") && !user.avatar_url.is_empty())
            .then_some(user.avatar_url),
        phone_number: (scopes.contains("profile") && !user.phone.is_empty()).then_some(user.phone),
        roles: scopes.contains("roles").then_some(user.roles),
        org_id: scopes.contains("org").then_some(user.org_id).flatten(),
        org_slug: scopes.contains("org").then_some(user.org_slug).flatten(),
        org_name: scopes.contains("org").then_some(user.org_name).flatten(),
        auth_source: scopes.contains("profile").then_some(user.auth_source),
        updated_at: None,
    }))
}

/// `POST /oauth2/introspect` (RFC 7662)
pub async fn introspect_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(req): Form<IntrospectionRequest>,
) -> Result<Json<IntrospectionResponse>, ApiError> {
    // Allow either an authenticated confidential client OR an admin bearer token
    let caller_ok = if require_admin(&state, &headers).await.is_ok() {
        true
    } else {
        let client = authenticate_client_for_endpoint(
            &state.pool,
            &headers,
            req.client_id.as_deref(),
            req.client_secret.as_deref(),
        )
        .await?;
        client.client_type == "confidential"
    };
    if !caller_ok {
        return Err(ApiError(AuthError::InvalidClient(
            "Token introspection requires confidential client credentials or admin authorization"
                .into(),
        )));
    }

    let raw = req.token.trim();
    if raw.is_empty() {
        return Ok(Json(IntrospectionResponse::inactive()));
    }

    let now_ts = Utc::now().timestamp();
    if raw.starts_with("ca_rt_") {
        let rt_hash = sha256_hex(raw);
        let row = sqlx::query("SELECT * FROM ca_refresh_tokens WHERE token_hash = ?")
            .bind(&rt_hash)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?;

        let Some(r) = row else {
            return Ok(Json(IntrospectionResponse::inactive()));
        };
        let rotated: Option<i64> = r.get("rotated_at");
        let revoked: Option<i64> = r.get("revoked_at");
        let exp: i64 = r.get("expires_at");
        if rotated.is_some() || revoked.is_some() || exp <= now_ts {
            return Ok(Json(IntrospectionResponse::inactive()));
        }
        let user_id: String = r.get("user_id");
        let user = load_user_with_claims(&state.pool, &user_id).await?;
        let Some(u) = user.filter(|u| u.status == "active") else {
            return Ok(Json(IntrospectionResponse::inactive()));
        };
        let cid: String = r.get("client_id");
        return Ok(Json(IntrospectionResponse {
            active: true,
            scope: Some(r.get("scope")),
            client_id: Some(cid.clone()),
            username: Some(u.username),
            token_type: Some("refresh_token".into()),
            exp: Some(exp),
            iat: Some(r.get("auth_time")),
            nbf: None,
            sub: Some(u.id),
            aud: Some(AudienceClaim::Single(cid)),
            iss: Some(state.issuer_url.clone()),
            jti: Some(r.get("id")),
            roles: Some(u.roles),
            org_id: u.org_id,
        }));
    }

    match verify_local_access_token(&state, raw).await {
        Ok(claims) => Ok(Json(IntrospectionResponse {
            active: true,
            scope: Some(claims.scope),
            client_id: Some(claims.client_id),
            username: claims.preferred_username,
            token_type: Some("Bearer".into()),
            exp: Some(claims.exp),
            iat: Some(claims.iat),
            nbf: Some(claims.nbf),
            sub: Some(claims.sub),
            aud: Some(claims.aud),
            iss: Some(claims.iss),
            jti: Some(claims.jti),
            roles: claims.roles,
            org_id: claims.org_id,
        })),
        Err(_) => Ok(Json(IntrospectionResponse::inactive())),
    }
}

/// `POST /oauth2/revoke` (RFC 7009)
pub async fn revoke_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(req): Form<RevocationRequest>,
) -> Result<StatusCode, ApiError> {
    let ip = extract_client_ip(&headers);
    let client = authenticate_client_for_endpoint(
        &state.pool,
        &headers,
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
    )
    .await?;

    let raw = req.token.trim();
    if raw.is_empty() {
        return Ok(StatusCode::OK);
    }
    let now_ts = Utc::now().timestamp();

    if raw.starts_with("ca_rt_") {
        let rt_hash = sha256_hex(raw);
        if let Some(row) = sqlx::query(
            "SELECT family_id, client_id, user_id FROM ca_refresh_tokens WHERE token_hash = ?",
        )
        .bind(&rt_hash)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        {
            let rt_cid: String = row.get("client_id");
            if rt_cid == client.client_id {
                let family_id: String = row.get("family_id");
                let uid: String = row.get("user_id");
                revoke_refresh_family(&state.pool, &family_id, now_ts, "rfc7009_revoke").await?;
                write_audit_log(
                    &state.pool,
                    "oauth.token_revoked",
                    Some(&uid),
                    "",
                    Some(&client.client_id),
                    &ip,
                    "success",
                    json!({ "token_type": "refresh_token", "family_id": family_id }),
                )
                .await;
            }
        }
        return Ok(StatusCode::OK);
    }

    if let Ok(jwks) = state.load_active_jwks().await
        && let Ok((_, claims)) = verify_jwt_with_jwks::<AccessTokenClaims>(raw, &jwks)
        && claims.client_id == client.client_id
    {
        let _ = sqlx::query(
            "INSERT OR IGNORE INTO ca_revoked_tokens (jti, client_id, user_id, reason, expires_at, revoked_at) VALUES (?, ?, ?, 'rfc7009_revoke', ?, ?)",
        )
        .bind(&claims.jti)
        .bind(&client.client_id)
        .bind(&claims.sub)
        .bind(claims.exp)
        .bind(now_ts)
        .execute(&state.pool)
        .await;
        write_audit_log(
            &state.pool,
            "oauth.token_revoked",
            Some(&claims.sub),
            "",
            Some(&client.client_id),
            &ip,
            "success",
            json!({ "token_type": "access_token", "jti": claims.jti }),
        )
        .await;
    }

    Ok(StatusCode::OK)
}

/// `GET|POST /oauth2/logout` (OIDC RP-Initiated Logout 1.0)
pub async fn rp_logout_get_handler(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Query(q): Query<LogoutQuery>,
) -> Result<Response, ApiError> {
    let prefix = extract_mount_prefix(&headers, orig_uri.path());
    perform_rp_logout(&state, &headers, &prefix, q).await
}

pub async fn rp_logout_post_handler(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Form(q): Form<LogoutQuery>,
) -> Result<Response, ApiError> {
    let prefix = extract_mount_prefix(&headers, orig_uri.path());
    perform_rp_logout(&state, &headers, &prefix, q).await
}

async fn perform_rp_logout(
    state: &AppState,
    headers: &HeaderMap,
    mount_prefix: &str,
    q: LogoutQuery,
) -> Result<Response, ApiError> {
    let ip = extract_client_ip(headers);
    if let Some(raw_cookie) = extract_cookie(headers, SSO_COOKIE_NAME) {
        let token_hash = sha256_hex(&raw_cookie);
        let _ = sqlx::query("DELETE FROM ca_sso_sessions WHERE token_hash = ?")
            .bind(&token_hash)
            .execute(&state.pool)
            .await;
    }

    let mut verified_client_id = q.client_id.clone();
    if verified_client_id.is_none()
        && let Some(ref hint) = q.id_token_hint
    {
        if let Ok(jwks) = state.load_active_jwks().await
            && let Ok((_, id_claims)) = verify_jwt_with_jwks::<IdTokenClaims>(hint, &jwks)
        {
            verified_client_id = id_claims.azp.or(match id_claims.aud {
                AudienceClaim::Single(s) => Some(s),
                AudienceClaim::Multiple(v) => v.into_iter().next(),
            });
        } else if let Ok(payload) = decode_jwt_unverified_payload(hint)
            && let Some(azp) = payload.get("azp").and_then(|v| v.as_str())
        {
            verified_client_id = Some(azp.to_string());
        }
    }

    let mut redirect_target = format!("{mount_prefix}/?view=login&logged_out=1");
    if let (Some(post_uri), Some(cid)) = (
        q.post_logout_redirect_uri.as_deref(),
        verified_client_id.as_deref(),
    ) && let Some(client) = load_client(&state.pool, cid).await?
        && let Ok(mut parsed) = Url::parse(post_uri)
    {
        let explicit_match = client
            .post_logout_redirect_uris
            .iter()
            .any(|u| u == post_uri);
        let registered_origin_root_match = (parsed.path() == "/" || parsed.path().is_empty())
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && client.redirect_uris.iter().any(|ru| {
                Url::parse(ru)
                    .ok()
                    .is_some_and(|r| r.origin() == parsed.origin())
            });
        if explicit_match || registered_origin_root_match {
            if let Some(ref st) = q.state {
                parsed.query_pairs_mut().append_pair("state", st);
            }
            redirect_target = parsed.to_string();
        }
    }

    write_audit_log(
        &state.pool,
        "oidc.rp_logout",
        None,
        "",
        verified_client_id.as_deref(),
        &ip,
        "success",
        json!({ "redirect_to": redirect_target }),
    )
    .await;

    let clear_cookie = build_sso_clear_cookie(state.cookie_secure);
    let mut resp = Redirect::to(&redirect_target).into_response();
    if let Ok(hv) = header::HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

/// `POST /oauth2/register` (RFC 7591 Dynamic Client Registration)
pub async fn dcr_register_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DynamicClientRegistrationRequest>,
) -> Result<(StatusCode, Json<DynamicClientRegistrationResponse>), ApiError> {
    let ip = extract_client_ip(&headers);
    let policy: DcrPolicyConfig = get_json_setting(&state.pool, SETTING_DCR_POLICY).await;
    if !policy.enabled {
        return Err(ApiError(AuthError::AccessDenied(
            "Dynamic Client Registration (RFC 7591) is disabled on this server".into(),
        )));
    }

    let now_ts = Utc::now().timestamp();
    if policy.mode != "open" {
        // Require either Admin credentials OR a valid DCR Initial Access Token
        if require_admin(&state, &headers).await.is_err() {
            let bearer = extract_bearer_token(&headers).ok_or_else(|| {
                AuthError::Unauthorized(
                    "Dynamic Client Registration requires a Bearer Initial Access Token".into(),
                )
            })?;
            let tok_hash = sha256_hex(&bearer);
            let row = sqlx::query("SELECT * FROM ca_dcr_tokens WHERE token_hash = ?")
                .bind(&tok_hash)
                .fetch_optional(&state.pool)
                .await
                .map_err(db_err)?
                .ok_or_else(|| {
                    AuthError::Unauthorized("Invalid Dynamic Client Registration token".into())
                })?;

            let dcr_id: String = row.get("id");
            let revoked_at: Option<i64> = row.get("revoked_at");
            let expires_at: Option<i64> = row.get("expires_at");
            let max_uses: Option<i64> = row.get("max_uses");
            let used_count: i64 = row.get("used_count");

            if revoked_at.is_some() {
                return Err(ApiError(AuthError::Unauthorized(
                    "DCR Initial Access Token has been revoked".into(),
                )));
            }
            if let Some(exp) = expires_at
                && exp <= now_ts
            {
                return Err(ApiError(AuthError::Unauthorized(
                    "DCR Initial Access Token has expired".into(),
                )));
            }
            if let Some(max) = max_uses
                && used_count >= max
            {
                return Err(ApiError(AuthError::Unauthorized(
                    "DCR Initial Access Token quota exhausted".into(),
                )));
            }

            sqlx::query("UPDATE ca_dcr_tokens SET used_count = used_count + 1 WHERE id = ?")
                .bind(&dcr_id)
                .execute(&state.pool)
                .await
                .map_err(db_err)?;
        }
    }

    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("client_secret_basic")
        .trim()
        .to_string();
    if !matches!(
        auth_method.as_str(),
        "none" | "client_secret_basic" | "client_secret_post"
    ) {
        return Err(ApiError(AuthError::InvalidClientMetadata(format!(
            "Unsupported token_endpoint_auth_method '{auth_method}'"
        ))));
    }
    let client_type = if auth_method == "none" {
        "public"
    } else {
        if !policy.allow_confidential_clients {
            return Err(ApiError(AuthError::InvalidClientMetadata(
                "DCR policy permits public clients only".into(),
            )));
        }
        "confidential"
    };

    let grant_types = req
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".into(), "refresh_token".into()]);
    if grant_types.is_empty() {
        return Err(ApiError(AuthError::InvalidClientMetadata(
            "grant_types cannot be empty".into(),
        )));
    }
    for gt in &grant_types {
        if !matches!(
            gt.as_str(),
            "authorization_code" | "refresh_token" | "client_credentials"
        ) {
            return Err(ApiError(AuthError::InvalidClientMetadata(format!(
                "OAuth 2.1 forbids or does not support grant_type '{gt}'"
            ))));
        }
        if gt == "client_credentials"
            && (!policy.allow_client_credentials || client_type != "confidential")
        {
            return Err(ApiError(AuthError::InvalidClientMetadata(
                "client_credentials grant is not allowed by DCR policy or client_type".into(),
            )));
        }
    }

    let needs_redirect = grant_types.iter().any(|g| g == "authorization_code");
    if needs_redirect && req.redirect_uris.is_empty() {
        return Err(ApiError(AuthError::InvalidRedirectUri(
            "authorization_code clients must register at least one redirect_uri".into(),
        )));
    }
    let mut validated_redirects = Vec::with_capacity(req.redirect_uris.len());
    for uri in &req.redirect_uris {
        validated_redirects.push(validate_oauth21_redirect_uri(uri)?);
    }
    let mut validated_post_logout = Vec::with_capacity(req.post_logout_redirect_uris.len());
    for uri in &req.post_logout_redirect_uris {
        validated_post_logout.push(validate_oauth21_redirect_uri(uri)?);
    }

    let response_types = req.response_types.unwrap_or_else(|| {
        if needs_redirect {
            vec!["code".into()]
        } else {
            vec![]
        }
    });
    for rt in &response_types {
        if rt != "code" {
            return Err(ApiError(AuthError::InvalidClientMetadata(
                "OAuth 2.1 permits only response_type='code'".into(),
            )));
        }
    }

    let policy_allowed: HashSet<&str> = policy.default_allowed_scopes.split_whitespace().collect();
    let final_scope = if let Some(req_scope) = req.scope.as_deref().filter(|s| !s.trim().is_empty())
    {
        let mut list = Vec::new();
        for sc in req_scope.split_whitespace() {
            if !policy_allowed.contains(sc) {
                return Err(ApiError(AuthError::InvalidClientMetadata(format!(
                    "Requested scope '{sc}' is not permitted by DCR policy"
                ))));
            }
            list.push(sc);
        }
        list.join(" ")
    } else {
        policy.default_allowed_scopes.clone()
    };

    let client_id = format!("ca_app_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let (plain_secret, secret_hash) = if client_type == "confidential" {
        let sec = generate_opaque_token("ca_sec_", 32);
        let h = sha256_hex(&sec);
        (Some(sec), Some(h))
    } else {
        (None, None)
    };

    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Dynamically Registered Client")
        .to_string();
    let now_iso = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO ca_oauth_clients (
            client_id, client_secret_hash, client_name, description, client_uri, logo_uri,
            client_type, token_endpoint_auth_method, redirect_uris_json, post_logout_redirect_uris_json,
            grant_types_json, response_types_json, allowed_scopes, require_pkce, skip_consent,
            access_token_ttl_secs, refresh_token_ttl_secs, created_via, status, created_at, updated_at
        )
        VALUES (?, ?, ?, 'Registered via RFC 7591 DCR', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, 3600, 2592000, 'dcr', 'active', ?, ?)
        "#,
    )
    .bind(&client_id)
    .bind(secret_hash.as_deref())
    .bind(&client_name)
    .bind(req.client_uri.unwrap_or_default())
    .bind(req.logo_uri.unwrap_or_default())
    .bind(client_type)
    .bind(&auth_method)
    .bind(serde_json::to_string(&validated_redirects).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&validated_post_logout).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&grant_types).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&response_types).unwrap_or_else(|_| "[]".into()))
    .bind(&final_scope)
    .bind(&now_iso)
    .bind(&now_iso)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "oauth.dcr_client_registered",
        None,
        &client_name,
        Some(&client_id),
        &ip,
        "success",
        json!({ "client_type": client_type, "grant_types": grant_types }),
    )
    .await;

    let secret_expires = plain_secret.as_ref().map(|_| 0_i64);
    Ok((
        StatusCode::CREATED,
        Json(DynamicClientRegistrationResponse {
            client_id,
            client_secret: plain_secret,
            client_id_issued_at: now_ts,
            client_secret_expires_at: secret_expires,
            client_name,
            redirect_uris: validated_redirects,
            post_logout_redirect_uris: validated_post_logout,
            token_endpoint_auth_method: auth_method,
            grant_types,
            response_types,
            scope: final_scope,
        }),
    ))
}
