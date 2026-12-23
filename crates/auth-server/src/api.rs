use auth_core::{
    AuditLogView, AuthError, DcrPolicyConfig, DcrTokenView, Jwk, OAuthClientView, OrganizationView,
    RoleView, ScopeView, SigningAlgorithm, SigningKeyView, SsoSessionView, UserView,
    generate_keypair, generate_opaque_token, sha256_hex, validate_oauth21_redirect_uri,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    db::{
        SETTING_DCR_POLICY, SETTING_LDAP_CONFIG, db_err, get_json_setting, hash_password,
        load_user_with_claims, save_json_setting, verify_password, write_audit_log,
    },
    ldap::{
        LdapAuthConfig, LdapAuthPublicView, LdapDirectorySnapshot, LdapTestResult,
        authenticate_ldap_user, change_own_ldap_password, create_ldap_directory_user,
        delete_ldap_directory_user, delete_ldap_organizational_unit,
        ensure_ldap_organizational_unit, escape_ldap_dn_value, fetch_ldap_directory_snapshot,
        probe_ldap_users_root_dn, set_ldap_directory_password, split_ldap_dn_parent,
        test_ldap_connection, update_ldap_directory_user,
    },
    oidc::revoke_refresh_family,
    state::{
        ApiError, AppState, SSO_COOKIE_NAME, build_sso_clear_cookie, build_sso_set_cookie,
        extract_client_ip, extract_cookie, extract_user_agent, require_admin,
        require_authenticated_user, resolve_sso_session,
    },
};

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub service: &'static str,
    pub version: &'static str,
    pub status: &'static str,
    pub database: &'static str,
    pub issuer: String,
    pub active_kid: Option<String>,
    pub active_alg: Option<String>,
    pub ldap_enabled: bool,
    pub dcr_enabled: bool,
}

/// `GET /health`
pub async fn health_handler(
    State(state): State<AppState>,
) -> Result<Json<HealthResponse>, ApiError> {
    let key_row = sqlx::query(
        "SELECT kid, alg FROM ca_signing_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&state.pool)
    .await
    .map_err(db_err)?;

    let ldap_enabled = state.ldap_config.read().await.enabled;
    let dcr: DcrPolicyConfig = get_json_setting(&state.pool, SETTING_DCR_POLICY).await;

    Ok(Json(HealthResponse {
        service: "cangling-auth",
        version: env!("CARGO_PKG_VERSION"),
        status: "ok",
        database: "sqlite-wal",
        issuer: state.issuer_url.clone(),
        active_kid: key_row.as_ref().map(|r| r.get("kid")),
        active_alg: key_row.as_ref().map(|r| r.get("alg")),
        ldap_enabled,
        dcr_enabled: dcr.enabled,
    }))
}

#[derive(Debug, Serialize)]
pub struct PublicConfigResponse {
    pub service: &'static str,
    pub version: &'static str,
    pub issuer: String,
    pub ldap_enabled: bool,
    pub dcr_enabled: bool,
}

/// `GET /api/v1/auth/public-config`
pub async fn public_config_handler(
    State(state): State<AppState>,
) -> Result<Json<PublicConfigResponse>, ApiError> {
    let ldap_enabled = state.ldap_config.read().await.enabled;
    let dcr: DcrPolicyConfig = get_json_setting(&state.pool, SETTING_DCR_POLICY).await;
    Ok(Json(PublicConfigResponse {
        service: "cangling-auth",
        version: env!("CARGO_PKG_VERSION"),
        issuer: state.issuer_url,
        ldap_enabled,
        dcr_enabled: dcr.enabled,
    }))
}

#[derive(Debug, Deserialize)]
pub struct LoginPayload {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub user: UserView,
    pub session_id: String,
    pub is_admin: bool,
}

/// `POST /api/v1/auth/login`
pub async fn login_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<LoginPayload>,
) -> Result<Response, ApiError> {
    let ip = extract_client_ip(&headers);
    let ua = extract_user_agent(&headers);
    let login_id = payload.username.trim();
    if login_id.is_empty() || payload.password.is_empty() {
        return Err(ApiError(AuthError::InvalidRequest(
            "请输入账号与登录密码".into(),
        )));
    }

    // 1. Check local SQLite account first (by username or email)
    let local_row = sqlx::query(
        "SELECT id, username, password_hash, auth_source, status FROM ca_users WHERE username = ? OR email = ? LIMIT 1",
    )
    .bind(login_id)
    .bind(login_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_err)?;

    let mut authed_user_id: Option<String> = None;
    let mut amr = "pwd";

    if let Some(ref r) = local_row {
        let status: String = r.get("status");
        if status != "active" {
            write_audit_log(
                &state.pool,
                "auth.login",
                Some(r.get::<&str, _>("id")),
                r.get::<&str, _>("username"),
                None,
                &ip,
                "denied",
                json!({ "reason": "account_disabled" }),
            )
            .await;
            return Err(ApiError(AuthError::AccessDenied("该账号已被停用".into())));
        }
        let source: String = r.get("auth_source");
        if source == "local"
            && let Some(pwd_hash) = r.get::<Option<String>, _>("password_hash")
            && verify_password(&payload.password, &pwd_hash)
        {
            authed_user_id = Some(r.get("id"));
        }
    }

    // 2. Fallback / Federation via upstream LDAP / AD when enabled
    if authed_user_id.is_none() {
        let ldap_cfg = state.ldap_config.read().await.clone();
        if ldap_cfg.enabled
            && let Some(ldap_user) =
                authenticate_ldap_user(&ldap_cfg, login_id, &payload.password).await?
            && let Some(uid) =
                match sync_ldap_user_into_db(&state.pool, &ldap_cfg, &ldap_user).await? {
                    LdapUpsertOutcome::Created(id) | LdapUpsertOutcome::Updated(id) => Some(id),
                    LdapUpsertOutcome::SkippedLocalConflict => None,
                }
        {
            authed_user_id = Some(uid);
            amr = "ldap";
        }
    }

    let Some(user_id) = authed_user_id else {
        write_audit_log(
            &state.pool,
            "auth.login",
            None,
            login_id,
            None,
            &ip,
            "failure",
            json!({ "reason": "invalid_credentials" }),
        )
        .await;
        return Err(ApiError(AuthError::Unauthorized("账号或密码不正确".into())));
    };

    let now_iso = Utc::now().to_rfc3339();
    let now_ts = Utc::now().timestamp();
    sqlx::query("UPDATE ca_users SET last_login_at = ?, updated_at = ? WHERE id = ?")
        .bind(&now_iso)
        .bind(&now_iso)
        .bind(&user_id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;

    let user = load_user_with_claims(&state.pool, &user_id)
        .await?
        .ok_or_else(|| AuthError::Internal("Failed to load authenticated user".into()))?;
    if user.status != "active" {
        return Err(ApiError(AuthError::AccessDenied("该账号已被停用".into())));
    }

    let raw_session_token = generate_opaque_token("ca_sso_", 32);
    let token_hash = sha256_hex(&raw_session_token);
    let session_id = Uuid::new_v4().to_string();
    let expires_at = now_ts + state.sso_ttl_secs;

    sqlx::query(
        r#"
        INSERT INTO ca_sso_sessions (
            id, token_hash, user_id, amr, ip_addr, user_agent,
            auth_time, expires_at, last_active_at, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(&session_id)
    .bind(&token_hash)
    .bind(&user.id)
    .bind(amr)
    .bind(&ip)
    .bind(&ua)
    .bind(now_ts)
    .bind(expires_at)
    .bind(now_ts)
    .bind(&now_iso)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "auth.login",
        Some(&user.id),
        &user.username,
        None,
        &ip,
        "success",
        json!({ "amr": amr, "session_id": session_id }),
    )
    .await;

    let is_admin = user.roles.iter().any(|r| r == "admin");
    let cookie = build_sso_set_cookie(&raw_session_token, state.sso_ttl_secs, state.cookie_secure);
    let mut resp = (
        StatusCode::OK,
        Json(LoginResponse {
            user,
            session_id,
            is_admin,
        }),
    )
        .into_response();
    if let Ok(hv) = header::HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

enum LdapUpsertOutcome {
    Created(String),
    Updated(String),
    SkippedLocalConflict,
}

async fn sync_ldap_user_into_db(
    pool: &sqlx::SqlitePool,
    cfg: &LdapAuthConfig,
    ldap_user: &crate::ldap::LdapAuthenticatedUser,
) -> Result<LdapUpsertOutcome, AuthError> {
    let now = Utc::now().to_rfc3339();
    let existing = sqlx::query(
        "SELECT id, auth_source FROM ca_users WHERE username = ? OR (ldap_dn IS NOT NULL AND ldap_dn = ?) ORDER BY CASE WHEN username = ? THEN 0 ELSE 1 END LIMIT 1",
    )
    .bind(&ldap_user.username)
    .bind(&ldap_user.dn)
    .bind(&ldap_user.username)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;

    if let Some(ref r) = existing {
        let src: String = r.get("auth_source");
        if src == "local" {
            return Ok(LdapUpsertOutcome::SkippedLocalConflict);
        }
    }

    let current_id: Option<String> = existing.as_ref().map(|r| r.get("id"));

    // Guard against UNIQUE constraint failure when two LDAP entries share an email or collide with a local user's email
    let safe_email = if let Some(mail) = ldap_user
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let taken_by_other: Option<String> = if let Some(ref cid) = current_id {
            sqlx::query_scalar(
                "SELECT id FROM ca_users WHERE email = ? COLLATE NOCASE AND id != ? LIMIT 1",
            )
            .bind(mail)
            .bind(cid)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?
        } else {
            sqlx::query_scalar("SELECT id FROM ca_users WHERE email = ? COLLATE NOCASE LIMIT 1")
                .bind(mail)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?
        };
        if taken_by_other.is_some() {
            None
        } else {
            Some(mail)
        }
    } else {
        None
    };

    let default_org_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM ca_organizations WHERE id = ?")
            .bind(&cfg.default_org_id)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;

    // Resolve organization from user's parent LDAP sub-OU DN if mapped in ca_organizations
    let parent_ou_org: Option<String> =
        if let Some((_, parent_dn)) = split_ldap_dn_parent(&ldap_user.dn) {
            sqlx::query_scalar(
                "SELECT id FROM ca_organizations WHERE LOWER(ldap_ou_dn) = LOWER(?) LIMIT 1",
            )
            .bind(parent_dn)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?
        } else {
            None
        };
    let resolved_org_id: Option<&str> = parent_ou_org.as_deref().or(default_org_exists.as_deref());

    let (user_id, is_created) = if let Some(id) = current_id {
        // If user lives in a mapped LDAP sub-OU, update their org_id to that sub-org;
        // if user moved back to root ou=users (parent_ou_org is None) and their previous org had an ldap_ou_dn, reset to default_org_id.
        let prev_org_has_ou: bool = sqlx::query_scalar::<_, Option<String>>(
            "SELECT o.ldap_ou_dn FROM ca_users u LEFT JOIN ca_organizations o ON o.id = u.org_id WHERE u.id = ?",
        )
        .bind(&id)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?
        .flatten()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

        let should_override_org = parent_ou_org.is_some() || prev_org_has_ou;

        sqlx::query(
            r#"
            UPDATE ca_users
            SET display_name = COALESCE(?, display_name),
                email = COALESCE(?, email),
                email_verified = CASE WHEN ? IS NOT NULL THEN 1 ELSE email_verified END,
                phone = CASE WHEN (phone IS NULL OR phone = '') AND ? IS NOT NULL THEN ? ELSE phone END,
                org_id = CASE WHEN ? THEN ? ELSE COALESCE(org_id, ?) END,
                ldap_dn = ?,
                updated_at = ?
            WHERE id = ?
            "#,
        )
        .bind(ldap_user.display_name.as_deref())
        .bind(safe_email)
        .bind(safe_email)
        .bind(ldap_user.phone.as_deref())
        .bind(ldap_user.phone.as_deref())
        .bind(should_override_org)
        .bind(resolved_org_id)
        .bind(default_org_exists.as_deref())
        .bind(&ldap_user.dn)
        .bind(&now)
        .bind(&id)
        .execute(pool)
        .await
        .map_err(db_err)?;
        (id, false)
    } else {
        let id = Uuid::new_v4().to_string();
        sqlx::query(
            r#"
            INSERT INTO ca_users (
                id, username, email, email_verified, display_name, phone,
                auth_source, ldap_dn, org_id, status, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 'ldap', ?, ?, 'active', ?, ?)
            "#,
        )
        .bind(&id)
        .bind(&ldap_user.username)
        .bind(safe_email)
        .bind(if safe_email.is_some() { 1 } else { 0 })
        .bind(
            ldap_user
                .display_name
                .as_deref()
                .unwrap_or(&ldap_user.username),
        )
        .bind(ldap_user.phone.as_deref().unwrap_or(""))
        .bind(&ldap_user.dn)
        .bind(resolved_org_id)
        .bind(&now)
        .bind(&now)
        .execute(pool)
        .await
        .map_err(db_err)?;
        (id, true)
    };

    // Assign default_role if brand-new user or if existing user currently has 0 roles
    let role_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_user_roles WHERE user_id = ?")
            .bind(&user_id)
            .fetch_one(pool)
            .await
            .map_err(db_err)?;
    if is_created || role_count == 0 {
        let role_exists: Option<String> =
            sqlx::query_scalar("SELECT name FROM ca_roles WHERE name = ?")
                .bind(&cfg.default_role)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
        let default_role = role_exists.as_deref().unwrap_or("viewer");
        sqlx::query(
            "INSERT OR IGNORE INTO ca_user_roles (user_id, role_name, created_at) VALUES (?, ?, ?)",
        )
        .bind(&user_id)
        .bind(default_role)
        .bind(&now)
        .execute(pool)
        .await
        .map_err(db_err)?;
    }

    if ldap_user.is_admin_group {
        sqlx::query(
            "INSERT OR IGNORE INTO ca_user_roles (user_id, role_name, created_at) VALUES (?, 'admin', ?)",
        )
        .bind(&user_id)
        .bind(&now)
        .execute(pool)
        .await
        .map_err(db_err)?;
    }

    if is_created {
        Ok(LdapUpsertOutcome::Created(user_id))
    } else {
        Ok(LdapUpsertOutcome::Updated(user_id))
    }
}

/// `POST /api/v1/auth/logout`
pub async fn sso_logout_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let ip = extract_client_ip(&headers);
    if let Some(raw_cookie) = extract_cookie(&headers, SSO_COOKIE_NAME) {
        let token_hash = sha256_hex(&raw_cookie);
        if let Some(sess) = resolve_sso_session(&state, &headers).await? {
            write_audit_log(
                &state.pool,
                "auth.logout",
                Some(&sess.user.id),
                &sess.user.username,
                None,
                &ip,
                "success",
                json!({ "session_id": sess.session_id }),
            )
            .await;
        }
        let _ = sqlx::query("DELETE FROM ca_sso_sessions WHERE token_hash = ?")
            .bind(&token_hash)
            .execute(&state.pool)
            .await;
    }

    let clear = build_sso_clear_cookie(state.cookie_secure);
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(hv) = header::HeaderValue::from_str(&clear) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

#[derive(Debug, Serialize)]
pub struct MeResponse {
    pub authenticated: bool,
    pub is_admin: bool,
    pub session_id: Option<String>,
    pub user: Option<UserView>,
}

/// `GET /api/v1/auth/me`
pub async fn me_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MeResponse>, ApiError> {
    match require_authenticated_user(&state, &headers).await {
        Ok((user, session_id)) => {
            let is_admin = user.roles.iter().any(|r| r == "admin");
            Ok(Json(MeResponse {
                authenticated: true,
                is_admin,
                session_id,
                user: Some(user),
            }))
        }
        Err(_) => Ok(Json(MeResponse {
            authenticated: false,
            is_admin: false,
            session_id: None,
            user: None,
        })),
    }
}

// ============================================================================
// Self-Service Account Center APIs (/api/v1/account/*)
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct UpdateProfilePayload {
    pub display_name: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub avatar_url: Option<String>,
}

pub async fn update_my_profile_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<UpdateProfilePayload>,
) -> Result<Json<UserView>, ApiError> {
    let (user, _) = require_authenticated_user(&state, &headers).await?;
    let now = Utc::now().to_rfc3339();
    let email_clean = payload
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let phone_clean = payload.phone.unwrap_or_default();
    let phone_trimmed = phone_clean.trim();

    if let Some(mail) = email_clean {
        let taken: Option<String> = sqlx::query_scalar(
            "SELECT id FROM ca_users WHERE email = ? COLLATE NOCASE AND id != ? LIMIT 1",
        )
        .bind(mail)
        .bind(&user.id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?;
        if taken.is_some() {
            return Err(ApiError(AuthError::Conflict(format!(
                "电子邮箱 '{mail}' 已被其他账号占用"
            ))));
        }
    }

    let mut next_ldap_dn = user.ldap_dn.clone();
    if user.auth_source == "ldap" {
        let ldap_cfg = state.ldap_config.read().await.clone();
        if !ldap_cfg.url.trim().is_empty() && !ldap_cfg.manager_dn.trim().is_empty() {
            let resolved_dn = update_ldap_directory_user(
                &ldap_cfg,
                user.ldap_dn.as_deref(),
                &user.username,
                payload.display_name.trim(),
                email_clean,
                Some(phone_trimmed),
                None,
            )
            .await?;
            next_ldap_dn = Some(resolved_dn);
        }
    }

    sqlx::query(
        r#"
        UPDATE ca_users
        SET display_name = ?, email = ?, phone = ?, avatar_url = ?, ldap_dn = ?, updated_at = ?
        WHERE id = ?
        "#,
    )
    .bind(payload.display_name.trim())
    .bind(email_clean)
    .bind(phone_trimmed)
    .bind(payload.avatar_url.unwrap_or_default().trim())
    .bind(next_ldap_dn.as_deref())
    .bind(&now)
    .bind(&user.id)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    let updated = load_user_with_claims(&state.pool, &user.id)
        .await?
        .ok_or_else(|| AuthError::NotFound("User not found".into()))?;
    Ok(Json(updated))
}

#[derive(Debug, Deserialize)]
pub struct ChangeMyPasswordPayload {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_my_password_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<ChangeMyPasswordPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (user, current_sid) = require_authenticated_user(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    if payload.new_password.len() < 8 {
        return Err(ApiError(AuthError::InvalidRequest(
            "新密码长度至少需要 8 位字符".into(),
        )));
    }

    if user.auth_source == "ldap" {
        let ldap_cfg = state.ldap_config.read().await.clone();
        change_own_ldap_password(
            &ldap_cfg,
            user.ldap_dn.as_deref(),
            &user.username,
            &payload.current_password,
            &payload.new_password,
        )
        .await?;
        let now = Utc::now().to_rfc3339();
        sqlx::query("UPDATE ca_users SET updated_at = ? WHERE id = ?")
            .bind(&now)
            .bind(&user.id)
            .execute(&state.pool)
            .await
            .map_err(db_err)?;
    } else {
        let current_hash: Option<String> =
            sqlx::query_scalar("SELECT password_hash FROM ca_users WHERE id = ?")
                .bind(&user.id)
                .fetch_optional(&state.pool)
                .await
                .map_err(db_err)?
                .flatten();
        let Some(ref h) = current_hash else {
            return Err(ApiError(AuthError::Unauthorized("当前密码校验失败".into())));
        };
        if !verify_password(&payload.current_password, h) {
            return Err(ApiError(AuthError::Unauthorized("当前旧密码不正确".into())));
        }

        let new_hash = hash_password(&payload.new_password)?;
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "UPDATE ca_users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?",
        )
        .bind(&new_hash)
        .bind(&now)
        .bind(&user.id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    }

    // Revoke other browser sessions for this user
    if let Some(ref sid) = current_sid {
        let _ = sqlx::query("DELETE FROM ca_sso_sessions WHERE user_id = ? AND id != ?")
            .bind(&user.id)
            .bind(sid)
            .execute(&state.pool)
            .await;
    }

    write_audit_log(
        &state.pool,
        "account.password_changed",
        Some(&user.id),
        &user.username,
        None,
        &ip,
        "success",
        json!({}),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

pub async fn list_my_sessions_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<SsoSessionView>>, ApiError> {
    let (user, current_sid) = require_authenticated_user(&state, &headers).await?;
    let now_ts = Utc::now().timestamp();
    let rows = sqlx::query(
        r#"
        SELECT id, user_id, amr, ip_addr, user_agent, auth_time, expires_at, last_active_at, created_at
        FROM ca_sso_sessions
        WHERE user_id = ? AND expires_at > ?
        ORDER BY last_active_at DESC
        "#,
    )
    .bind(&user.id)
    .bind(now_ts)
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;

    let list = rows
        .into_iter()
        .map(|r| {
            let id: String = r.get("id");
            let is_current = current_sid.as_deref() == Some(id.as_str());
            SsoSessionView {
                id,
                user_id: r.get("user_id"),
                username: user.username.clone(),
                amr: r.get("amr"),
                ip_addr: r.get("ip_addr"),
                user_agent: r.get("user_agent"),
                auth_time: r.get("auth_time"),
                expires_at: r.get("expires_at"),
                last_active_at: r.get("last_active_at"),
                is_current,
                created_at: r.get("created_at"),
            }
        })
        .collect();
    Ok(Json(list))
}

pub async fn revoke_my_session_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (user, _) = require_authenticated_user(&state, &headers).await?;
    sqlx::query("DELETE FROM ca_sso_sessions WHERE id = ? AND user_id = ?")
        .bind(&session_id)
        .bind(&user.id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Serialize)]
pub struct UserConsentView {
    pub client_id: String,
    pub client_name: String,
    pub granted_scopes: String,
    pub updated_at: String,
}

pub async fn list_my_consents_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserConsentView>>, ApiError> {
    let (user, _) = require_authenticated_user(&state, &headers).await?;
    let rows = sqlx::query(
        r#"
        SELECT c.client_id, COALESCE(cl.client_name, c.client_id) AS client_name,
               c.granted_scopes, c.updated_at
        FROM ca_user_consents c
        LEFT JOIN ca_oauth_clients cl ON cl.client_id = c.client_id
        WHERE c.user_id = ?
        ORDER BY c.updated_at DESC
        "#,
    )
    .bind(&user.id)
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;

    let list = rows
        .into_iter()
        .map(|r| UserConsentView {
            client_id: r.get("client_id"),
            client_name: r.get("client_name"),
            granted_scopes: r.get("granted_scopes"),
            updated_at: r.get("updated_at"),
        })
        .collect();
    Ok(Json(list))
}

pub async fn revoke_my_consent_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (user, _) = require_authenticated_user(&state, &headers).await?;
    let now_ts = Utc::now().timestamp();
    sqlx::query("DELETE FROM ca_user_consents WHERE user_id = ? AND client_id = ?")
        .bind(&user.id)
        .bind(&client_id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;

    let families: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT family_id FROM ca_refresh_tokens WHERE user_id = ? AND client_id = ? AND revoked_at IS NULL",
    )
    .bind(&user.id)
    .bind(&client_id)
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;
    for fam in families {
        revoke_refresh_family(&state.pool, &fam, now_ts, "user_consent_revoked").await?;
    }
    Ok(Json(json!({ "ok": true })))
}

// ============================================================================
// Admin Management APIs (/api/v1/admin/*)
// ============================================================================

#[derive(Debug, Serialize)]
pub struct AdminOverviewResponse {
    pub issuer_url: String,
    pub version: &'static str,
    pub total_users: i64,
    pub ldap_users: i64,
    pub total_orgs: i64,
    pub active_clients: i64,
    pub dcr_clients: i64,
    pub active_sso_sessions: i64,
    pub active_refresh_families: i64,
    pub tokens_issued_24h: i64,
    pub security_alerts_total: i64,
    pub active_key_kid: String,
    pub active_key_alg: String,
    pub retired_keys_count: i64,
    pub ldap_enabled: bool,
    pub dcr_enabled: bool,
    pub dcr_mode: String,
}

pub async fn admin_overview_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminOverviewResponse>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let now_ts = Utc::now().timestamp();
    let since_24h = (Utc::now() - chrono::Duration::hours(24)).to_rfc3339();

    let total_users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ca_users")
        .fetch_one(&state.pool)
        .await
        .map_err(db_err)?;
    let ldap_users: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_users WHERE auth_source = 'ldap'")
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?;
    let total_orgs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ca_organizations")
        .fetch_one(&state.pool)
        .await
        .map_err(db_err)?;
    let active_clients: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_oauth_clients WHERE status = 'active'")
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?;
    let dcr_clients: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_oauth_clients WHERE created_via = 'dcr'")
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?;
    let active_sso_sessions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_sso_sessions WHERE expires_at > ?")
            .bind(now_ts)
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?;
    let active_refresh_families: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT family_id) FROM ca_refresh_tokens WHERE rotated_at IS NULL AND revoked_at IS NULL AND expires_at > ?",
    )
    .bind(now_ts)
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;
    let tokens_issued_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ca_audit_logs WHERE event_type IN ('oauth.token_issued', 'oauth.token_refreshed', 'oauth.client_credentials_issued') AND created_at >= ?",
    )
    .bind(&since_24h)
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;
    let security_alerts_total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ca_audit_logs WHERE outcome IN ('failure', 'denied')",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;

    let active_key = sqlx::query(
        "SELECT kid, alg FROM ca_signing_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&state.pool)
    .await
    .map_err(db_err)?;
    let retired_keys_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_signing_keys WHERE status = 'retired'")
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?;

    let ldap_enabled = state.ldap_config.read().await.enabled;
    let dcr: DcrPolicyConfig = get_json_setting(&state.pool, SETTING_DCR_POLICY).await;

    Ok(Json(AdminOverviewResponse {
        issuer_url: state.issuer_url,
        version: env!("CARGO_PKG_VERSION"),
        total_users,
        ldap_users,
        total_orgs,
        active_clients,
        dcr_clients,
        active_sso_sessions,
        active_refresh_families,
        tokens_issued_24h,
        security_alerts_total,
        active_key_kid: active_key
            .as_ref()
            .map(|r| r.get("kid"))
            .unwrap_or_else(|| "none".into()),
        active_key_alg: active_key
            .as_ref()
            .map(|r| r.get("alg"))
            .unwrap_or_else(|| "RS256".into()),
        retired_keys_count,
        ldap_enabled,
        dcr_enabled: dcr.enabled,
        dcr_mode: dcr.mode,
    }))
}

// --- Users CRUD ---

#[derive(Debug, Default, Deserialize)]
pub struct UserListQuery {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub q: Option<String>,
    pub org_id: Option<String>,
    pub auth_source: Option<String>,
}

pub async fn admin_list_users_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<UserListQuery>,
) -> Result<Json<PaginatedUsers>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let page_size = query.page_size.unwrap_or(15).clamp(5, 100);
    let kw = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{s}%"));
    let org_filter = query
        .org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let src_filter = query
        .auth_source
        .as_deref()
        .map(str::trim)
        .filter(|s| matches!(*s, "local" | "ldap"));

    let total: i64 = sqlx::query_scalar(
        r#"
        WITH RECURSIVE org_tree(id) AS (
            SELECT ? WHERE ? IS NOT NULL
            UNION ALL
            SELECT o.id FROM ca_organizations o JOIN org_tree t ON o.parent_id = t.id
        )
        SELECT COUNT(*) FROM ca_users
        WHERE (? IS NULL OR auth_source = ?)
          AND (? IS NULL OR org_id IN (SELECT id FROM org_tree))
          AND (
            ? IS NULL
            OR username LIKE ?
            OR display_name LIKE ?
            OR COALESCE(email, '') LIKE ?
            OR COALESCE(ldap_dn, '') LIKE ?
          )
        "#,
    )
    .bind(org_filter)
    .bind(org_filter)
    .bind(src_filter)
    .bind(src_filter)
    .bind(org_filter)
    .bind(kw.as_deref())
    .bind(kw.as_deref())
    .bind(kw.as_deref())
    .bind(kw.as_deref())
    .bind(kw.as_deref())
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;

    let total_pages = ((total + page_size - 1) / page_size).max(1);
    let page = query.page.unwrap_or(1).max(1).min(total_pages);
    let offset = (page - 1) * page_size;

    let ids: Vec<String> = sqlx::query_scalar(
        r#"
        WITH RECURSIVE org_tree(id) AS (
            SELECT ? WHERE ? IS NOT NULL
            UNION ALL
            SELECT o.id FROM ca_organizations o JOIN org_tree t ON o.parent_id = t.id
        )
        SELECT id FROM ca_users
        WHERE (? IS NULL OR auth_source = ?)
          AND (? IS NULL OR org_id IN (SELECT id FROM org_tree))
          AND (
            ? IS NULL
            OR username LIKE ?
            OR display_name LIKE ?
            OR COALESCE(email, '') LIKE ?
            OR COALESCE(ldap_dn, '') LIKE ?
          )
        ORDER BY CASE WHEN auth_source = 'local' THEN 0 ELSE 1 END, username COLLATE NOCASE ASC, created_at DESC
        LIMIT ? OFFSET ?
        "#,
    )
    .bind(org_filter)
    .bind(org_filter)
    .bind(src_filter)
    .bind(src_filter)
    .bind(org_filter)
    .bind(kw.as_deref())
    .bind(kw.as_deref())
    .bind(kw.as_deref())
    .bind(kw.as_deref())
    .bind(kw.as_deref())
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;

    let mut items = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(u) = load_user_with_claims(&state.pool, &id).await? {
            items.push(u);
        }
    }
    Ok(Json(PaginatedUsers {
        total,
        page,
        page_size,
        items,
    }))
}

#[derive(Debug, Deserialize)]
pub struct CreateUserPayload {
    pub username: String,
    pub password: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub display_name: Option<String>,
    pub phone: Option<String>,
    pub org_id: Option<String>,
    pub roles: Option<Vec<String>>,
    /// `"local"` (default) or `"ldap"` (creates entry in upstream OpenLDAP + syncs into SQLite)
    #[serde(default)]
    pub auth_source: Option<String>,
}

pub async fn admin_create_user_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CreateUserPayload>,
) -> Result<(StatusCode, Json<UserView>), ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    let username = payload.username.trim();
    if username.chars().count() < 2 {
        return Err(ApiError(AuthError::InvalidRequest(
            "用户名长度至少 2 个字符".into(),
        )));
    }
    if payload.password.len() < 8 {
        return Err(ApiError(AuthError::InvalidRequest(
            "密码长度至少 8 个字符".into(),
        )));
    }
    let source = payload
        .auth_source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local");
    if !matches!(source, "local" | "ldap") {
        return Err(ApiError(AuthError::InvalidRequest(
            "auth_source 仅支持 local 或 ldap".into(),
        )));
    }

    let email_clean = payload
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let phone_raw = payload.phone.unwrap_or_default();
    let phone_clean = phone_raw.trim();

    // Pre-check uniqueness in SQLite before touching external LDAP directory
    let dup_user: Option<String> =
        sqlx::query_scalar("SELECT id FROM ca_users WHERE username = ? LIMIT 1")
            .bind(username)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?;
    if dup_user.is_some() {
        return Err(ApiError(AuthError::Conflict(format!(
            "用户名 '{username}' 在身份库中已存在"
        ))));
    }
    if let Some(mail) = email_clean {
        let dup_mail: Option<String> =
            sqlx::query_scalar("SELECT id FROM ca_users WHERE email = ? COLLATE NOCASE LIMIT 1")
                .bind(mail)
                .fetch_optional(&state.pool)
                .await
                .map_err(db_err)?;
        if dup_mail.is_some() {
            return Err(ApiError(AuthError::Conflict(format!(
                "电子邮箱 '{mail}' 已被其他账号占用"
            ))));
        }
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let org_clean = payload
        .org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (effective_username, pwd_hash, ldap_dn, default_roles) = if source == "ldap" {
        let ldap_cfg = state.ldap_config.read().await.clone();
        // Look up mapped LDAP sub-OU DN for the selected organization (if any)
        let target_ou_dn: Option<String> = if let Some(oid) = org_clean {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT ldap_ou_dn FROM ca_organizations WHERE id = ?",
            )
            .bind(oid)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?
            .flatten()
            .filter(|s: &String| !s.trim().is_empty())
        } else {
            None
        };
        let created_ldap = create_ldap_directory_user(
            &ldap_cfg,
            username,
            &payload.password,
            payload.display_name.as_deref(),
            email_clean,
            Some(phone_clean),
            target_ou_dn.as_deref(),
        )
        .await?;
        let def_role = if ldap_cfg.default_role.trim().is_empty() {
            "viewer".to_string()
        } else {
            ldap_cfg.default_role.clone()
        };
        (
            created_ldap.username,
            None,
            Some(created_ldap.dn),
            vec![def_role],
        )
    } else {
        (
            username.to_string(),
            Some(hash_password(&payload.password)?),
            None,
            vec!["viewer".to_string()],
        )
    };

    let disp = payload
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&effective_username);

    sqlx::query(
        r#"
        INSERT INTO ca_users (
            id, username, email, email_verified, display_name, phone,
            password_hash, auth_source, ldap_dn, org_id, status, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
        "#,
    )
    .bind(&id)
    .bind(&effective_username)
    .bind(email_clean)
    .bind(if payload.email_verified.unwrap_or(email_clean.is_some()) {
        1
    } else {
        0
    })
    .bind(disp)
    .bind(phone_clean)
    .bind(pwd_hash.as_deref())
    .bind(source)
    .bind(ldap_dn.as_deref())
    .bind(org_clean)
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    let roles = payload
        .roles
        .filter(|r| !r.is_empty())
        .unwrap_or(default_roles);
    for r in &roles {
        sqlx::query(
            "INSERT OR IGNORE INTO ca_user_roles (user_id, role_name, created_at) VALUES (?, ?, ?)",
        )
        .bind(&id)
        .bind(r.trim())
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    }

    let event_type = if source == "ldap" {
        "admin.ldap_user_created"
    } else {
        "admin.user_created"
    };
    write_audit_log(
        &state.pool,
        event_type,
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({
            "target_user_id": id,
            "username": effective_username,
            "auth_source": source,
            "ldap_dn": ldap_dn,
            "roles": roles
        }),
    )
    .await;

    let created = load_user_with_claims(&state.pool, &id)
        .await?
        .ok_or_else(|| AuthError::Internal("Created user missing".into()))?;
    Ok((StatusCode::CREATED, Json(created)))
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserPayload {
    pub display_name: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub phone: Option<String>,
    pub org_id: Option<String>,
    pub status: String,
    pub roles: Vec<String>,
    #[serde(default = "default_true")]
    pub sync_to_ldap: bool,
}

pub async fn admin_update_user_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(payload): Json<UpdateUserPayload>,
) -> Result<Json<UserView>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    if !matches!(payload.status.as_str(), "active" | "disabled") {
        return Err(ApiError(AuthError::InvalidRequest(
            "status 仅支持 active 或 disabled".into(),
        )));
    }
    if admin.id.as_deref() == Some(user_id.as_str()) {
        if payload.status != "active" {
            return Err(ApiError(AuthError::Conflict(
                "不能停用当前登录的管理员自身".into(),
            )));
        }
        if !payload.roles.iter().any(|r| r == "admin") {
            return Err(ApiError(AuthError::Conflict(
                "不能移除当前登录管理员自身的 admin 角色".into(),
            )));
        }
    }

    let existing_row =
        sqlx::query("SELECT username, auth_source, ldap_dn FROM ca_users WHERE id = ? LIMIT 1")
            .bind(&user_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?
            .ok_or_else(|| AuthError::NotFound("用户不存在".into()))?;
    let current_username: String = existing_row.get("username");
    let current_source: String = existing_row.get("auth_source");
    let current_ldap_dn: Option<String> = existing_row.get("ldap_dn");

    let now = Utc::now().to_rfc3339();
    let email_clean = payload
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let org_clean = payload
        .org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let phone_raw = payload.phone.unwrap_or_default();
    let phone_clean = phone_raw.trim();

    if let Some(mail) = email_clean {
        let taken: Option<String> = sqlx::query_scalar(
            "SELECT id FROM ca_users WHERE email = ? COLLATE NOCASE AND id != ? LIMIT 1",
        )
        .bind(mail)
        .bind(&user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?;
        if taken.is_some() {
            return Err(ApiError(AuthError::Conflict(format!(
                "电子邮箱 '{mail}' 已被其他账号占用"
            ))));
        }
    }

    let mut next_ldap_dn = current_ldap_dn.clone();
    if current_source == "ldap" && payload.sync_to_ldap {
        let ldap_cfg = state.ldap_config.read().await.clone();
        let desired_ou: String = if let Some(oid) = org_clean {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT ldap_ou_dn FROM ca_organizations WHERE id = ?",
            )
            .bind(oid)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?
            .flatten()
            .unwrap_or_default()
        } else {
            String::new()
        };
        let resolved_dn = update_ldap_directory_user(
            &ldap_cfg,
            current_ldap_dn.as_deref(),
            &current_username,
            payload.display_name.trim(),
            email_clean,
            Some(phone_clean),
            Some(desired_ou.as_str()),
        )
        .await?;
        next_ldap_dn = Some(resolved_dn);
    }

    sqlx::query(
        r#"
        UPDATE ca_users
        SET display_name = ?, email = ?, email_verified = ?, phone = ?, org_id = ?, ldap_dn = ?, status = ?, updated_at = ?
        WHERE id = ?
        "#,
    )
    .bind(payload.display_name.trim())
    .bind(email_clean)
    .bind(if payload.email_verified { 1 } else { 0 })
    .bind(phone_clean)
    .bind(org_clean)
    .bind(next_ldap_dn.as_deref())
    .bind(&payload.status)
    .bind(&now)
    .bind(&user_id)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    sqlx::query("DELETE FROM ca_user_roles WHERE user_id = ?")
        .bind(&user_id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    for r in &payload.roles {
        sqlx::query(
            "INSERT OR IGNORE INTO ca_user_roles (user_id, role_name, created_at) VALUES (?, ?, ?)",
        )
        .bind(&user_id)
        .bind(r.trim())
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    }

    if payload.status == "disabled" {
        let _ = sqlx::query("DELETE FROM ca_sso_sessions WHERE user_id = ?")
            .bind(&user_id)
            .execute(&state.pool)
            .await;
    }

    write_audit_log(
        &state.pool,
        "admin.user_updated",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({
            "target_user_id": user_id,
            "auth_source": current_source,
            "ldap_synced": current_source == "ldap" && payload.sync_to_ldap,
            "status": payload.status,
            "roles": payload.roles
        }),
    )
    .await;

    let updated = load_user_with_claims(&state.pool, &user_id)
        .await?
        .ok_or_else(|| AuthError::NotFound("User not found".into()))?;
    Ok(Json(updated))
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordPayload {
    pub new_password: String,
}

pub async fn admin_reset_user_password_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(payload): Json<ResetPasswordPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    if payload.new_password.len() < 8 {
        return Err(ApiError(AuthError::InvalidRequest(
            "重置密码长度至少 8 位字符".into(),
        )));
    }

    let existing_row =
        sqlx::query("SELECT username, auth_source, ldap_dn FROM ca_users WHERE id = ? LIMIT 1")
            .bind(&user_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?
            .ok_or_else(|| AuthError::NotFound("用户不存在".into()))?;
    let username: String = existing_row.get("username");
    let source: String = existing_row.get("auth_source");
    let ldap_dn: Option<String> = existing_row.get("ldap_dn");

    let now = Utc::now().to_rfc3339();
    if source == "ldap" {
        let ldap_cfg = state.ldap_config.read().await.clone();
        let resolved_dn = set_ldap_directory_password(
            &ldap_cfg,
            ldap_dn.as_deref(),
            &username,
            &payload.new_password,
        )
        .await?;
        sqlx::query("UPDATE ca_users SET ldap_dn = ?, updated_at = ? WHERE id = ?")
            .bind(&resolved_dn)
            .bind(&now)
            .bind(&user_id)
            .execute(&state.pool)
            .await
            .map_err(db_err)?;
    } else {
        let pwd_hash = hash_password(&payload.new_password)?;
        sqlx::query("UPDATE ca_users SET password_hash = ?, updated_at = ? WHERE id = ?")
            .bind(&pwd_hash)
            .bind(&now)
            .bind(&user_id)
            .execute(&state.pool)
            .await
            .map_err(db_err)?;
    }

    write_audit_log(
        &state.pool,
        "admin.user_password_reset",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({ "target_user_id": user_id, "auth_source": source }),
    )
    .await;

    Ok(Json(json!({ "ok": true, "auth_source": source })))
}

#[derive(Debug, Default, Deserialize)]
pub struct DeleteUserQuery {
    #[serde(default)]
    pub delete_remote_ldap: bool,
}

pub async fn admin_delete_user_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Query(query): Query<DeleteUserQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    if admin.id.as_deref() == Some(user_id.as_str()) {
        return Err(ApiError(AuthError::Conflict(
            "不能删除当前登录管理员自身".into(),
        )));
    }
    let existing =
        sqlx::query("SELECT username, auth_source, ldap_dn FROM ca_users WHERE id = ? LIMIT 1")
            .bind(&user_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?;

    let mut deleted_remote = false;
    if let Some(ref r) = existing {
        let source: String = r.get("auth_source");
        if source == "ldap" && query.delete_remote_ldap {
            let username: String = r.get("username");
            let ldap_dn: Option<String> = r.get("ldap_dn");
            let ldap_cfg = state.ldap_config.read().await.clone();
            delete_ldap_directory_user(&ldap_cfg, ldap_dn.as_deref(), &username).await?;
            deleted_remote = true;
        }
    }

    sqlx::query("DELETE FROM ca_users WHERE id = ?")
        .bind(&user_id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    write_audit_log(
        &state.pool,
        "admin.user_deleted",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({ "target_user_id": user_id, "deleted_remote_ldap": deleted_remote }),
    )
    .await;
    Ok(Json(
        json!({ "ok": true, "deleted_remote_ldap": deleted_remote }),
    ))
}

// --- Hierarchical Organizations & LDAP Sub-OU Bidirectional Mapping ---

pub async fn admin_list_orgs_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<OrganizationView>>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let rows = sqlx::query(
        r#"
        SELECT o.id, o.slug, o.name, o.description, o.parent_id, o.ldap_ou_dn, o.created_at,
               (SELECT COUNT(*) FROM ca_users u WHERE u.org_id = o.id) AS member_count
        FROM ca_organizations o
        ORDER BY CASE WHEN o.id = 'org-cangling' THEN 0 ELSE 1 END, o.created_at ASC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;

    Ok(Json(
        rows.into_iter()
            .map(|r| OrganizationView {
                id: r.get("id"),
                slug: r.get("slug"),
                name: r.get("name"),
                description: r.get("description"),
                parent_id: r.get("parent_id"),
                ldap_ou_dn: r.get("ldap_ou_dn"),
                member_count: r.get("member_count"),
                created_at: r.get("created_at"),
            })
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
pub struct OrgPayload {
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub parent_id: Option<String>,
    pub ldap_ou_dn: Option<String>,
    #[serde(default = "default_true")]
    pub sync_ldap_ou: bool,
}

pub async fn admin_create_org_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<OrgPayload>,
) -> Result<(StatusCode, Json<OrganizationView>), ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    let slug: String = payload
        .slug
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if slug.len() < 2 {
        return Err(ApiError(AuthError::InvalidRequest(
            "组织标识 slug 至少需要 2 个英文/数字/短横线字符".into(),
        )));
    }
    let name_trimmed = payload.name.trim();
    if name_trimmed.is_empty() {
        return Err(ApiError(AuthError::InvalidRequest(
            "组织名称不能为空".into(),
        )));
    }

    let parent_clean = payload
        .parent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut parent_slug: Option<String> = None;
    let mut parent_ldap_ou: Option<String> = None;
    if let Some(pid) = parent_clean {
        let prow =
            sqlx::query("SELECT slug, ldap_ou_dn FROM ca_organizations WHERE id = ? LIMIT 1")
                .bind(pid)
                .fetch_optional(&state.pool)
                .await
                .map_err(db_err)?
                .ok_or_else(|| AuthError::InvalidRequest(format!("上级父组织 '{pid}' 不存在")))?;
        parent_slug = Some(prow.get("slug"));
        parent_ldap_ou = prow
            .get::<Option<String>, _>("ldap_ou_dn")
            .filter(|s| !s.trim().is_empty());
    }

    let id = format!("org-{slug}");
    let dup_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM ca_organizations WHERE id = ? OR slug = ? LIMIT 1")
            .bind(&id)
            .bind(&slug)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?;
    if dup_exists.is_some() {
        return Err(ApiError(AuthError::Conflict(format!(
            "组织标识 '{slug}' 已存在"
        ))));
    }

    let explicit_ou = payload
        .ldap_ou_dn
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let ldap_cfg = state.ldap_config.read().await.clone();
    let effective_ldap_ou_dn = if let Some(custom_dn) = explicit_ou {
        if payload.sync_ldap_ou
            && !ldap_cfg.url.trim().is_empty()
            && !ldap_cfg.manager_dn.trim().is_empty()
        {
            ensure_ldap_organizational_unit(&ldap_cfg, &custom_dn, Some(name_trimmed)).await?;
        }
        Some(custom_dn)
    } else if payload.sync_ldap_ou
        && !ldap_cfg.url.trim().is_empty()
        && !ldap_cfg.base_dn.trim().is_empty()
    {
        let parent_container = if let Some(p_ou) = parent_ldap_ou {
            p_ou
        } else {
            match probe_ldap_users_root_dn(&ldap_cfg).await {
                Ok(root) => root,
                Err(_) => format!("ou=users,{}", ldap_cfg.base_dn.trim()),
            }
        };
        let local_segment = if let Some(ref pslug) = parent_slug {
            slug.strip_prefix(&format!("{pslug}-"))
                .filter(|s| !s.is_empty())
                .unwrap_or(&slug)
        } else {
            &slug
        };
        let computed = format!(
            "ou={},{}",
            escape_ldap_dn_value(local_segment),
            parent_container
        );
        if !ldap_cfg.manager_dn.trim().is_empty() {
            ensure_ldap_organizational_unit(&ldap_cfg, &computed, Some(name_trimmed)).await?;
        }
        Some(computed)
    } else {
        None
    };

    let now = Utc::now().to_rfc3339();
    let desc = payload.description.unwrap_or_default();
    sqlx::query(
        r#"
        INSERT INTO ca_organizations (id, slug, name, description, parent_id, ldap_ou_dn, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(&id)
    .bind(&slug)
    .bind(name_trimmed)
    .bind(desc.trim())
    .bind(parent_clean)
    .bind(effective_ldap_ou_dn.as_deref())
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "admin.org_created",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({
            "org_id": id,
            "parent_id": parent_clean,
            "ldap_ou_dn": effective_ldap_ou_dn
        }),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(OrganizationView {
            id,
            slug,
            name: name_trimmed.to_string(),
            description: desc.trim().to_string(),
            parent_id: parent_clean.map(str::to_string),
            ldap_ou_dn: effective_ldap_ou_dn,
            member_count: 0,
            created_at: now,
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct UpdateOrgPayload {
    pub name: String,
    pub description: Option<String>,
    pub parent_id: Option<String>,
    pub ldap_ou_dn: Option<String>,
    #[serde(default = "default_true")]
    pub sync_ldap_ou: bool,
}

pub async fn admin_update_org_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<String>,
    Json(payload): Json<UpdateOrgPayload>,
) -> Result<Json<OrganizationView>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    let existing =
        sqlx::query("SELECT slug, created_at FROM ca_organizations WHERE id = ? LIMIT 1")
            .bind(&org_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?
            .ok_or_else(|| AuthError::NotFound("组织不存在".into()))?;
    let slug: String = existing.get("slug");
    let created_at: String = existing.get("created_at");

    let name_trimmed = payload.name.trim();
    if name_trimmed.is_empty() {
        return Err(ApiError(AuthError::InvalidRequest(
            "组织名称不能为空".into(),
        )));
    }

    let parent_clean = payload
        .parent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if org_id == "org-cangling" && parent_clean.is_some() {
        return Err(ApiError(AuthError::Conflict(
            "默认根组织 org-cangling 不能设为其他组织的子组织".into(),
        )));
    }
    if let Some(pid) = parent_clean {
        if pid == org_id {
            return Err(ApiError(AuthError::Conflict(
                "不能将组织自身设为父组织".into(),
            )));
        }
        // Prevent circular parent chains
        let creates_cycle: Option<i64> = sqlx::query_scalar(
            r#"
            WITH RECURSIVE descendants(id) AS (
                SELECT id FROM ca_organizations WHERE parent_id = ?
                UNION ALL
                SELECT o.id FROM ca_organizations o JOIN descendants d ON o.parent_id = d.id
            )
            SELECT 1 FROM descendants WHERE id = ? LIMIT 1
            "#,
        )
        .bind(&org_id)
        .bind(pid)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?;
        if creates_cycle.is_some() {
            return Err(ApiError(AuthError::Conflict(
                "不能将下级子组织设为当前组织的父组织（循环层级）".into(),
            )));
        }
    }

    let ou_clean = payload
        .ldap_ou_dn
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if payload.sync_ldap_ou
        && let Some(ref dn) = ou_clean
    {
        let ldap_cfg = state.ldap_config.read().await.clone();
        if !ldap_cfg.url.trim().is_empty() && !ldap_cfg.manager_dn.trim().is_empty() {
            ensure_ldap_organizational_unit(&ldap_cfg, dn, Some(name_trimmed)).await?;
        }
    }

    let now = Utc::now().to_rfc3339();
    let desc = payload.description.unwrap_or_default();
    sqlx::query(
        r#"
        UPDATE ca_organizations
        SET name = ?, description = ?, parent_id = ?, ldap_ou_dn = ?, updated_at = ?
        WHERE id = ?
        "#,
    )
    .bind(name_trimmed)
    .bind(desc.trim())
    .bind(parent_clean)
    .bind(ou_clean.as_deref())
    .bind(&now)
    .bind(&org_id)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    let member_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ca_users WHERE org_id = ?")
        .bind(&org_id)
        .fetch_one(&state.pool)
        .await
        .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "admin.org_updated",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({
            "org_id": org_id,
            "parent_id": parent_clean,
            "ldap_ou_dn": ou_clean
        }),
    )
    .await;

    Ok(Json(OrganizationView {
        id: org_id,
        slug,
        name: name_trimmed.to_string(),
        description: desc.trim().to_string(),
        parent_id: parent_clean.map(str::to_string),
        ldap_ou_dn: ou_clean,
        member_count,
        created_at,
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct DeleteOrgQuery {
    #[serde(default)]
    pub delete_remote_ldap_ou: bool,
}

pub async fn admin_delete_org_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_id): Path<String>,
    Query(query): Query<DeleteOrgQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    if org_id == "org-cangling" {
        return Err(ApiError(AuthError::Conflict(
            "默认根组织 org-cangling 不可删除".into(),
        )));
    }
    let child_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_organizations WHERE parent_id = ?")
            .bind(&org_id)
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?;
    if child_count > 0 {
        return Err(ApiError(AuthError::Conflict(format!(
            "该组织下仍包含 {child_count} 个子组织，请先删除或调整下级子组织"
        ))));
    }

    let ldap_ou_dn: Option<String> = sqlx::query_scalar::<_, Option<String>>(
        "SELECT ldap_ou_dn FROM ca_organizations WHERE id = ?",
    )
    .bind(&org_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_err)?
    .flatten()
    .filter(|s: &String| !s.trim().is_empty());

    let mut deleted_remote_ou = false;
    if query.delete_remote_ldap_ou
        && let Some(ref ou_dn) = ldap_ou_dn
    {
        let ldap_cfg = state.ldap_config.read().await.clone();
        delete_ldap_organizational_unit(&ldap_cfg, ou_dn).await?;
        deleted_remote_ou = true;
    }

    sqlx::query("DELETE FROM ca_organizations WHERE id = ?")
        .bind(&org_id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "admin.org_deleted",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({ "org_id": org_id, "deleted_remote_ldap_ou": deleted_remote_ou }),
    )
    .await;

    Ok(Json(
        json!({ "ok": true, "deleted_remote_ldap_ou": deleted_remote_ou }),
    ))
}

// --- Roles & Scopes ---

pub async fn admin_list_roles_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<RoleView>>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let rows = sqlx::query(
        r#"
        SELECT r.name, r.description, r.is_builtin, r.created_at,
               (SELECT COUNT(*) FROM ca_user_roles ur WHERE ur.role_name = r.name) AS user_count
        FROM ca_roles r
        ORDER BY r.is_builtin DESC, r.name ASC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;

    Ok(Json(
        rows.into_iter()
            .map(|r| RoleView {
                name: r.get("name"),
                description: r.get("description"),
                is_builtin: r.get::<i64, _>("is_builtin") != 0,
                user_count: r.get("user_count"),
                created_at: r.get("created_at"),
            })
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateRolePayload {
    pub name: String,
    pub description: Option<String>,
}

pub async fn admin_create_role_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CreateRolePayload>,
) -> Result<(StatusCode, Json<RoleView>), ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let name = payload.name.trim().to_ascii_lowercase();
    if name.len() < 2 {
        return Err(ApiError(AuthError::InvalidRequest(
            "角色名称至少 2 个字符".into(),
        )));
    }
    let now = Utc::now().to_rfc3339();
    let desc = payload.description.unwrap_or_default();
    sqlx::query(
        "INSERT INTO ca_roles (name, description, is_builtin, created_at) VALUES (?, ?, 0, ?)",
    )
    .bind(&name)
    .bind(desc.trim())
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    Ok((
        StatusCode::CREATED,
        Json(RoleView {
            name,
            description: desc,
            is_builtin: false,
            user_count: 0,
            created_at: now,
        }),
    ))
}

pub async fn admin_delete_role_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let is_builtin: Option<i64> =
        sqlx::query_scalar("SELECT is_builtin FROM ca_roles WHERE name = ?")
            .bind(&name)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?;
    if is_builtin == Some(1) {
        return Err(ApiError(AuthError::Conflict("系统内置角色不可删除".into())));
    }
    sqlx::query("DELETE FROM ca_roles WHERE name = ?")
        .bind(&name)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn admin_list_scopes_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ScopeView>>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT name, description, is_default, is_builtin, created_at FROM ca_scopes ORDER BY is_builtin DESC, name ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;

    Ok(Json(
        rows.into_iter()
            .map(|r| ScopeView {
                name: r.get("name"),
                description: r.get("description"),
                is_default: r.get::<i64, _>("is_default") != 0,
                is_builtin: r.get::<i64, _>("is_builtin") != 0,
                created_at: r.get("created_at"),
            })
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateScopePayload {
    pub name: String,
    pub description: Option<String>,
    pub is_default: Option<bool>,
}

pub async fn admin_create_scope_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CreateScopePayload>,
) -> Result<(StatusCode, Json<ScopeView>), ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let name = payload.name.trim();
    if name.len() < 2 || name.contains(char::is_whitespace) {
        return Err(ApiError(AuthError::InvalidRequest(
            "Scope 名称不能包含空白字符且至少 2 个字符".into(),
        )));
    }
    let now = Utc::now().to_rfc3339();
    let desc = payload.description.unwrap_or_default();
    let is_def = payload.is_default.unwrap_or(false);
    sqlx::query(
        "INSERT INTO ca_scopes (name, description, is_default, is_builtin, created_at) VALUES (?, ?, ?, 0, ?)",
    )
    .bind(name)
    .bind(desc.trim())
    .bind(if is_def { 1 } else { 0 })
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    Ok((
        StatusCode::CREATED,
        Json(ScopeView {
            name: name.to_string(),
            description: desc,
            is_default: is_def,
            is_builtin: false,
            created_at: now,
        }),
    ))
}

pub async fn admin_delete_scope_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let is_builtin: Option<i64> =
        sqlx::query_scalar("SELECT is_builtin FROM ca_scopes WHERE name = ?")
            .bind(&name)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?;
    if is_builtin == Some(1) {
        return Err(ApiError(AuthError::Conflict(
            "标准内置 Scope 不可删除".into(),
        )));
    }
    sqlx::query("DELETE FROM ca_scopes WHERE name = ?")
        .bind(&name)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

// --- OAuth 2.1 Clients CRUD ---

fn row_to_client_view(r: &sqlx::sqlite::SqliteRow) -> OAuthClientView {
    OAuthClientView {
        client_id: r.get("client_id"),
        client_name: r.get("client_name"),
        description: r.get("description"),
        client_uri: r.get("client_uri"),
        logo_uri: r.get("logo_uri"),
        client_type: r.get("client_type"),
        token_endpoint_auth_method: r.get("token_endpoint_auth_method"),
        has_client_secret: r
            .get::<Option<String>, _>("client_secret_hash")
            .filter(|s| !s.is_empty())
            .is_some(),
        redirect_uris: serde_json::from_str(r.get::<&str, _>("redirect_uris_json"))
            .unwrap_or_default(),
        post_logout_redirect_uris: serde_json::from_str(
            r.get::<&str, _>("post_logout_redirect_uris_json"),
        )
        .unwrap_or_default(),
        grant_types: serde_json::from_str(r.get::<&str, _>("grant_types_json")).unwrap_or_default(),
        response_types: serde_json::from_str(r.get::<&str, _>("response_types_json"))
            .unwrap_or_default(),
        allowed_scopes: r.get("allowed_scopes"),
        require_pkce: r.get::<i64, _>("require_pkce") != 0,
        skip_consent: r.get::<i64, _>("skip_consent") != 0,
        access_token_ttl_secs: r.get("access_token_ttl_secs"),
        refresh_token_ttl_secs: r.get("refresh_token_ttl_secs"),
        created_via: r.get("created_via"),
        status: r.get("status"),
        created_at: r.get("created_at"),
    }
}

pub async fn admin_list_clients_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<OAuthClientView>>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let rows = sqlx::query("SELECT * FROM ca_oauth_clients ORDER BY created_at DESC")
        .fetch_all(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(rows.iter().map(row_to_client_view).collect()))
}

#[derive(Debug, Deserialize)]
pub struct UpsertClientPayload {
    pub client_id: Option<String>,
    pub client_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub client_uri: String,
    pub client_type: String,
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub allowed_scopes: String,
    pub skip_consent: bool,
    pub access_token_ttl_secs: Option<i64>,
    pub refresh_token_ttl_secs: Option<i64>,
    pub status: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreatedClientResponse {
    pub client: OAuthClientView,
    pub client_secret: Option<String>,
}

pub async fn admin_create_client_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<UpsertClientPayload>,
) -> Result<(StatusCode, Json<CreatedClientResponse>), ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);

    if !matches!(payload.client_type.as_str(), "public" | "confidential") {
        return Err(ApiError(AuthError::InvalidRequest(
            "client_type 仅支持 public 或 confidential".into(),
        )));
    }
    let auth_method = if payload.client_type == "public" {
        "none".to_string()
    } else {
        payload
            .token_endpoint_auth_method
            .unwrap_or_else(|| "client_secret_basic".into())
    };

    let mut clean_redirects = Vec::new();
    for u in &payload.redirect_uris {
        if !u.trim().is_empty() {
            clean_redirects.push(validate_oauth21_redirect_uri(u)?);
        }
    }
    let mut clean_post_logout = Vec::new();
    for u in &payload.post_logout_redirect_uris {
        if !u.trim().is_empty() {
            clean_post_logout.push(validate_oauth21_redirect_uri(u)?);
        }
    }
    if payload
        .grant_types
        .iter()
        .any(|g| g == "authorization_code")
        && clean_redirects.is_empty()
    {
        return Err(ApiError(AuthError::InvalidRedirectUri(
            "启用 authorization_code 模式时必须至少配置一个合法的 Redirect URI".into(),
        )));
    }

    let client_id = payload
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("ca_app_{}", &Uuid::new_v4().simple().to_string()[..14]));

    let (plain_secret, secret_hash) = if payload.client_type == "confidential" {
        let sec = generate_opaque_token("ca_sec_", 32);
        let h = sha256_hex(&sec);
        (Some(sec), Some(h))
    } else {
        (None, None)
    };

    let now = Utc::now().to_rfc3339();
    let response_types = if payload
        .grant_types
        .iter()
        .any(|g| g == "authorization_code")
    {
        vec!["code"]
    } else {
        vec![]
    };

    sqlx::query(
        r#"
        INSERT INTO ca_oauth_clients (
            client_id, client_secret_hash, client_name, description, client_uri, logo_uri,
            client_type, token_endpoint_auth_method, redirect_uris_json, post_logout_redirect_uris_json,
            grant_types_json, response_types_json, allowed_scopes, require_pkce, skip_consent,
            access_token_ttl_secs, refresh_token_ttl_secs, created_via, status, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 'admin', 'active', ?, ?)
        "#,
    )
    .bind(&client_id)
    .bind(secret_hash.as_deref())
    .bind(payload.client_name.trim())
    .bind(payload.description.trim())
    .bind(payload.client_uri.trim())
    .bind(&payload.client_type)
    .bind(&auth_method)
    .bind(serde_json::to_string(&clean_redirects).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&clean_post_logout).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&payload.grant_types).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&response_types).unwrap_or_else(|_| "[]".into()))
    .bind(payload.allowed_scopes.split_whitespace().collect::<Vec<_>>().join(" "))
    .bind(if payload.skip_consent { 1 } else { 0 })
    .bind(payload.access_token_ttl_secs.unwrap_or(3600).clamp(60, 86400 * 30))
    .bind(payload.refresh_token_ttl_secs.unwrap_or(2592000).clamp(300, 86400 * 365))
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "admin.client_created",
        admin.id.as_deref(),
        &admin.name,
        Some(&client_id),
        &ip,
        "success",
        json!({ "client_name": payload.client_name, "client_type": payload.client_type }),
    )
    .await;

    let row = sqlx::query("SELECT * FROM ca_oauth_clients WHERE client_id = ?")
        .bind(&client_id)
        .fetch_one(&state.pool)
        .await
        .map_err(db_err)?;

    Ok((
        StatusCode::CREATED,
        Json(CreatedClientResponse {
            client: row_to_client_view(&row),
            client_secret: plain_secret,
        }),
    ))
}

pub async fn admin_update_client_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(payload): Json<UpsertClientPayload>,
) -> Result<Json<OAuthClientView>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);

    let mut clean_redirects = Vec::new();
    for u in &payload.redirect_uris {
        if !u.trim().is_empty() {
            clean_redirects.push(validate_oauth21_redirect_uri(u)?);
        }
    }
    let mut clean_post_logout = Vec::new();
    for u in &payload.post_logout_redirect_uris {
        if !u.trim().is_empty() {
            clean_post_logout.push(validate_oauth21_redirect_uri(u)?);
        }
    }

    let now = Utc::now().to_rfc3339();
    let status = payload.status.unwrap_or_else(|| "active".into());
    let auth_method = if payload.client_type == "public" {
        "none".to_string()
    } else {
        payload
            .token_endpoint_auth_method
            .unwrap_or_else(|| "client_secret_basic".into())
    };

    sqlx::query(
        r#"
        UPDATE ca_oauth_clients
        SET client_name = ?, description = ?, client_uri = ?,
            token_endpoint_auth_method = ?, redirect_uris_json = ?, post_logout_redirect_uris_json = ?,
            grant_types_json = ?, allowed_scopes = ?, skip_consent = ?,
            access_token_ttl_secs = ?, refresh_token_ttl_secs = ?, status = ?, updated_at = ?
        WHERE client_id = ?
        "#,
    )
    .bind(payload.client_name.trim())
    .bind(payload.description.trim())
    .bind(payload.client_uri.trim())
    .bind(&auth_method)
    .bind(serde_json::to_string(&clean_redirects).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&clean_post_logout).unwrap_or_else(|_| "[]".into()))
    .bind(serde_json::to_string(&payload.grant_types).unwrap_or_else(|_| "[]".into()))
    .bind(payload.allowed_scopes.split_whitespace().collect::<Vec<_>>().join(" "))
    .bind(if payload.skip_consent { 1 } else { 0 })
    .bind(payload.access_token_ttl_secs.unwrap_or(3600).clamp(60, 86400 * 30))
    .bind(payload.refresh_token_ttl_secs.unwrap_or(2592000).clamp(300, 86400 * 365))
    .bind(&status)
    .bind(&now)
    .bind(&client_id)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "admin.client_updated",
        admin.id.as_deref(),
        &admin.name,
        Some(&client_id),
        &ip,
        "success",
        json!({ "status": status }),
    )
    .await;

    let row = sqlx::query("SELECT * FROM ca_oauth_clients WHERE client_id = ?")
        .bind(&client_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| AuthError::NotFound("Client not found".into()))?;
    Ok(Json(row_to_client_view(&row)))
}

pub async fn admin_rotate_client_secret_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);

    let ctype: Option<String> =
        sqlx::query_scalar("SELECT client_type FROM ca_oauth_clients WHERE client_id = ?")
            .bind(&client_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?;
    if ctype.as_deref() != Some("confidential") {
        return Err(ApiError(AuthError::Conflict(
            "仅机密客户端 (confidential) 支持签发或轮换 Client Secret".into(),
        )));
    }

    let plain_secret = generate_opaque_token("ca_sec_", 32);
    let secret_hash = sha256_hex(&plain_secret);
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE ca_oauth_clients SET client_secret_hash = ?, updated_at = ? WHERE client_id = ?",
    )
    .bind(&secret_hash)
    .bind(&now)
    .bind(&client_id)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "admin.client_secret_rotated",
        admin.id.as_deref(),
        &admin.name,
        Some(&client_id),
        &ip,
        "success",
        json!({}),
    )
    .await;

    Ok(Json(json!({
        "client_id": client_id,
        "client_secret": plain_secret
    })))
}

pub async fn admin_delete_client_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    if client_id == "cangling-pkce-sandbox" {
        return Err(ApiError(AuthError::Conflict(
            "内置协议联调沙箱客户端不可删除（可在编辑中停用）".into(),
        )));
    }
    sqlx::query("DELETE FROM ca_oauth_clients WHERE client_id = ?")
        .bind(&client_id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    write_audit_log(
        &state.pool,
        "admin.client_deleted",
        admin.id.as_deref(),
        &admin.name,
        Some(&client_id),
        &ip,
        "success",
        json!({}),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

// --- RFC 7591 DCR Policy & Initial Access Tokens ---

#[derive(Debug, Serialize)]
pub struct AdminDcrOverview {
    pub policy: DcrPolicyConfig,
    pub tokens: Vec<DcrTokenView>,
}

pub async fn admin_get_dcr_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminDcrOverview>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let policy: DcrPolicyConfig = get_json_setting(&state.pool, SETTING_DCR_POLICY).await;
    let rows = sqlx::query("SELECT * FROM ca_dcr_tokens ORDER BY created_at DESC")
        .fetch_all(&state.pool)
        .await
        .map_err(db_err)?;

    let tokens = rows
        .into_iter()
        .map(|r| DcrTokenView {
            id: r.get("id"),
            name: r.get("name"),
            max_uses: r.get("max_uses"),
            used_count: r.get("used_count"),
            expires_at: r.get("expires_at"),
            revoked_at: r.get("revoked_at"),
            created_at: r.get("created_at"),
        })
        .collect();
    Ok(Json(AdminDcrOverview { policy, tokens }))
}

pub async fn admin_update_dcr_policy_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(policy): Json<DcrPolicyConfig>,
) -> Result<Json<DcrPolicyConfig>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    if !matches!(policy.mode.as_str(), "token_required" | "open") {
        return Err(ApiError(AuthError::InvalidRequest(
            "DCR mode 仅支持 token_required 或 open".into(),
        )));
    }
    save_json_setting(&state.pool, SETTING_DCR_POLICY, &policy).await?;
    write_audit_log(
        &state.pool,
        "admin.dcr_policy_updated",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({ "enabled": policy.enabled, "mode": policy.mode }),
    )
    .await;
    Ok(Json(policy))
}

#[derive(Debug, Deserialize)]
pub struct CreateDcrTokenPayload {
    pub name: String,
    pub max_uses: Option<i64>,
    pub ttl_hours: Option<i64>,
}

pub async fn admin_create_dcr_token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CreateDcrTokenPayload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    let raw_token = generate_opaque_token("ca_dcr_", 32);
    let token_hash = sha256_hex(&raw_token);
    let id = Uuid::new_v4().to_string();
    let now_ts = Utc::now().timestamp();
    let now_iso = Utc::now().to_rfc3339();
    let expires_at = payload
        .ttl_hours
        .filter(|&h| h > 0)
        .map(|h| now_ts + h * 3600);

    sqlx::query(
        r#"
        INSERT INTO ca_dcr_tokens (id, name, token_hash, max_uses, used_count, expires_at, created_by, created_at)
        VALUES (?, ?, ?, ?, 0, ?, ?, ?)
        "#,
    )
    .bind(&id)
    .bind(payload.name.trim())
    .bind(&token_hash)
    .bind(payload.max_uses)
    .bind(expires_at)
    .bind(&admin.name)
    .bind(&now_iso)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "admin.dcr_token_created",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({ "id": id, "name": payload.name }),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "name": payload.name.trim(),
            "initial_access_token": raw_token,
            "max_uses": payload.max_uses,
            "expires_at": expires_at,
            "created_at": now_iso
        })),
    ))
}

pub async fn admin_revoke_dcr_token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let now_ts = Utc::now().timestamp();
    sqlx::query("UPDATE ca_dcr_tokens SET revoked_at = ? WHERE id = ?")
        .bind(now_ts)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

// --- JWKS Signing Keys & Zero-Downtime Key Rotation ---

pub async fn admin_list_keys_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<SigningKeyView>>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT kid, alg, status, public_jwk_json, created_at, retired_at FROM ca_signing_keys ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'retired' THEN 1 ELSE 2 END, created_at DESC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let jwk_str: String = r.get("public_jwk_json");
        if let Ok(public_jwk) = serde_json::from_str::<Jwk>(&jwk_str) {
            out.push(SigningKeyView {
                kid: r.get("kid"),
                alg: r.get("alg"),
                status: r.get("status"),
                public_jwk,
                created_at: r.get("created_at"),
                retired_at: r.get("retired_at"),
            });
        }
    }
    Ok(Json(out))
}

#[derive(Debug, Default, Deserialize)]
pub struct RotateKeyPayload {
    pub alg: Option<String>,
}

pub async fn admin_rotate_key_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RotateKeyPayload>,
) -> Result<Json<SigningKeyView>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    let alg = SigningAlgorithm::parse(payload.alg.as_deref().unwrap_or("RS256"))?;
    let kp = generate_keypair(alg)?;
    let jwk_json = serde_json::to_string(&kp.public_jwk)
        .map_err(|e| AuthError::Internal(format!("Serialize JWK failed: {e}")))?;
    let now = Utc::now().to_rfc3339();

    let mut tx = state.pool.begin().await.map_err(db_err)?;
    sqlx::query(
        "UPDATE ca_signing_keys SET status = 'retired', retired_at = ? WHERE status = 'active'",
    )
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;

    sqlx::query(
        r#"
        INSERT INTO ca_signing_keys (kid, alg, status, private_pem, public_jwk_json, created_at)
        VALUES (?, ?, 'active', ?, ?, ?)
        "#,
    )
    .bind(&kp.kid)
    .bind(kp.alg.as_str())
    .bind(&kp.private_pem)
    .bind(&jwk_json)
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "admin.signing_key_rotated",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({ "new_kid": kp.kid, "alg": kp.alg.as_str() }),
    )
    .await;

    Ok(Json(SigningKeyView {
        kid: kp.kid,
        alg: kp.alg.as_str().to_string(),
        status: "active".into(),
        public_jwk: kp.public_jwk,
        created_at: now,
        retired_at: None,
    }))
}

pub async fn admin_revoke_key_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(kid): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM ca_signing_keys WHERE kid = ?")
            .bind(&kid)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_err)?;
    let Some(st) = status else {
        return Err(ApiError(AuthError::NotFound(
            "Signing key not found".into(),
        )));
    };
    if st == "active" {
        return Err(ApiError(AuthError::Conflict(
            "不能直接吊销当前活跃签名密钥，请先执行密钥轮换使其退居 retired 状态".into(),
        )));
    }
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE ca_signing_keys SET status = 'revoked', retired_at = COALESCE(retired_at, ?) WHERE kid = ?",
    )
    .bind(&now)
    .bind(&kid)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    write_audit_log(
        &state.pool,
        "admin.signing_key_revoked",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({ "kid": kid }),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

// --- LDAP / AD Federation Configuration ---

pub async fn admin_get_ldap_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LdapAuthPublicView>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let cfg = state.ldap_config.read().await;
    Ok(Json(LdapAuthPublicView::from(&*cfg)))
}

#[derive(Debug, Deserialize)]
pub struct UpdateLdapPayload {
    pub enabled: bool,
    pub url: String,
    pub base_dn: String,
    pub search_pattern: String,
    pub manager_dn: String,
    pub manager_password: Option<String>,
    #[serde(default)]
    pub clear_manager_password: bool,
    pub default_role: String,
    #[serde(default)]
    pub admin_group_dn: String,
    #[serde(default)]
    pub default_org_id: String,
    #[serde(default)]
    pub user_ou_dn: String,
    #[serde(default)]
    pub user_rdn_attr: String,
    #[serde(default)]
    pub skip_tls_verify: bool,
}

pub async fn admin_update_ldap_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<UpdateLdapPayload>,
) -> Result<Json<LdapAuthPublicView>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);

    let prev = state.ldap_config.read().await.clone();
    let manager_password = if payload.clear_manager_password {
        String::new()
    } else if let Some(pw) = payload.manager_password.filter(|s| !s.is_empty()) {
        pw
    } else {
        prev.manager_password
    };

    let next = LdapAuthConfig {
        enabled: payload.enabled,
        url: payload.url.trim().to_string(),
        base_dn: payload.base_dn.trim().to_string(),
        search_pattern: payload.search_pattern.trim().to_string(),
        manager_dn: payload.manager_dn.trim().to_string(),
        manager_password,
        default_role: if payload.default_role.trim().is_empty() {
            "viewer".into()
        } else {
            payload.default_role.trim().to_string()
        },
        admin_group_dn: payload.admin_group_dn.trim().to_string(),
        default_org_id: if payload.default_org_id.trim().is_empty() {
            "org-cangling".into()
        } else {
            payload.default_org_id.trim().to_string()
        },
        user_ou_dn: payload.user_ou_dn.trim().to_string(),
        user_rdn_attr: payload.user_rdn_attr.trim().to_string(),
        skip_tls_verify: payload.skip_tls_verify,
    };
    next.validate()?;

    save_json_setting(&state.pool, SETTING_LDAP_CONFIG, &next).await?;
    *state.ldap_config.write().await = next.clone();

    write_audit_log(
        &state.pool,
        "admin.ldap_updated",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({ "enabled": next.enabled, "url": next.url }),
    )
    .await;

    Ok(Json(LdapAuthPublicView::from(&next)))
}

#[derive(Debug, Deserialize)]
pub struct TestLdapPayload {
    pub url: Option<String>,
    pub base_dn: Option<String>,
    pub search_pattern: Option<String>,
    pub manager_dn: Option<String>,
    pub manager_password: Option<String>,
    pub skip_tls_verify: Option<bool>,
    pub test_username: Option<String>,
}

pub async fn admin_test_ldap_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<TestLdapPayload>,
) -> Result<Json<LdapTestResult>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let stored = state.ldap_config.read().await.clone();
    let probe_cfg = LdapAuthConfig {
        enabled: true,
        url: payload.url.unwrap_or(stored.url),
        base_dn: payload.base_dn.unwrap_or(stored.base_dn),
        search_pattern: payload.search_pattern.unwrap_or(stored.search_pattern),
        manager_dn: payload.manager_dn.unwrap_or(stored.manager_dn),
        manager_password: payload
            .manager_password
            .filter(|s| !s.is_empty())
            .unwrap_or(stored.manager_password),
        default_role: stored.default_role,
        admin_group_dn: stored.admin_group_dn,
        default_org_id: stored.default_org_id,
        user_ou_dn: stored.user_ou_dn,
        user_rdn_attr: stored.user_rdn_attr,
        skip_tls_verify: payload.skip_tls_verify.unwrap_or(stored.skip_tls_verify),
    };
    let res = test_ldap_connection(&probe_cfg, payload.test_username.as_deref()).await?;
    Ok(Json(res))
}

#[derive(Debug, Default, Deserialize)]
pub struct SyncLdapPayload {
    pub url: Option<String>,
    pub base_dn: Option<String>,
    pub search_pattern: Option<String>,
    pub manager_dn: Option<String>,
    pub manager_password: Option<String>,
    pub default_role: Option<String>,
    pub admin_group_dn: Option<String>,
    pub default_org_id: Option<String>,
    pub skip_tls_verify: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct LdapSyncResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub orgs_created_count: usize,
    pub orgs_updated_count: usize,
    pub total_found: usize,
    pub created_count: usize,
    pub updated_count: usize,
    pub skipped_count: usize,
    pub skipped_details: Vec<String>,
    pub message: String,
}

fn sanitize_org_slug_candidate(raw: &str) -> String {
    let mut s: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    if s.len() < 2 {
        let hash_suffix = &sha256_hex(raw)[..6];
        s = if s.is_empty() {
            format!("ou-{hash_suffix}")
        } else {
            format!("{s}-{hash_suffix}")
        };
    }
    s
}

async fn sync_ldap_ous_into_orgs(
    pool: &sqlx::SqlitePool,
    cfg: &LdapAuthConfig,
    snap: &LdapDirectorySnapshot,
) -> Result<(usize, usize), AuthError> {
    let now = Utc::now().to_rfc3339();
    let root_lower = snap.users_root_dn.to_ascii_lowercase();
    let under_root_suffix = format!(",{root_lower}");

    // Collect all container DNs (and their ancestors) that actually hold person entries
    let mut person_containers: std::collections::HashSet<String> = std::collections::HashSet::new();
    for u in &snap.users {
        let mut cur = u.dn.as_str();
        while let Some((_, parent)) = split_ldap_dn_parent(cur) {
            person_containers.insert(parent.to_ascii_lowercase());
            cur = parent;
        }
    }

    let default_root_org: Option<String> =
        sqlx::query_scalar("SELECT id FROM ca_organizations WHERE id = ?")
            .bind(&cfg.default_org_id)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;

    let mut created = 0_usize;
    let mut updated = 0_usize;

    for ou in &snap.ous {
        let dn_lower = ou.dn.to_ascii_lowercase();
        if dn_lower == root_lower {
            continue;
        }
        let is_under_users_root = dn_lower.ends_with(&under_root_suffix);
        let holds_persons = person_containers.contains(&dn_lower);
        if !is_under_users_root && !holds_persons {
            continue;
        }

        // Determine parent organization in ca_organizations
        let parent_org_row = if ou.parent_dn.eq_ignore_ascii_case(&snap.users_root_dn) {
            if let Some(ref def_id) = default_root_org {
                sqlx::query("SELECT id, slug FROM ca_organizations WHERE id = ? LIMIT 1")
                    .bind(def_id)
                    .fetch_optional(pool)
                    .await
                    .map_err(db_err)?
            } else {
                None
            }
        } else {
            sqlx::query(
                "SELECT id, slug FROM ca_organizations WHERE LOWER(ldap_ou_dn) = LOWER(?) LIMIT 1",
            )
            .bind(&ou.parent_dn)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?
        };

        let parent_org_id: Option<String> = parent_org_row
            .as_ref()
            .map(|r| r.get("id"))
            .or_else(|| default_root_org.clone());
        let parent_org_slug: Option<String> = parent_org_row.as_ref().map(|r| r.get("slug"));

        let existing_id: Option<String> = sqlx::query_scalar(
            "SELECT id FROM ca_organizations WHERE LOWER(ldap_ou_dn) = LOWER(?) LIMIT 1",
        )
        .bind(&ou.dn)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?;

        let display_title = ou
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&ou.ou);

        if let Some(oid) = existing_id {
            sqlx::query(
                "UPDATE ca_organizations SET parent_id = COALESCE(parent_id, ?), updated_at = ? WHERE id = ?",
            )
            .bind(parent_org_id.as_deref())
            .bind(&now)
            .bind(&oid)
            .execute(pool)
            .await
            .map_err(db_err)?;
            updated += 1;
        } else {
            let base_slug = sanitize_org_slug_candidate(&ou.ou);
            let mut candidate_slug = base_slug.clone();
            if let Some(ref pslug) = parent_org_slug
                && pslug != "cangling"
            {
                candidate_slug = format!("{pslug}-{base_slug}");
            }
            // Ensure slug uniqueness
            let mut suffix = 1_usize;
            loop {
                let try_id = format!("org-{candidate_slug}");
                let taken: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM ca_organizations WHERE id = ? OR slug = ? LIMIT 1",
                )
                .bind(&try_id)
                .bind(&candidate_slug)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
                if taken.is_none() {
                    sqlx::query(
                        r#"
                        INSERT INTO ca_organizations (id, slug, name, description, parent_id, ldap_ou_dn, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        "#,
                    )
                    .bind(&try_id)
                    .bind(&candidate_slug)
                    .bind(display_title)
                    .bind(format!("从 LDAP 子目录 {} 同步", ou.dn))
                    .bind(parent_org_id.as_deref())
                    .bind(&ou.dn)
                    .bind(&now)
                    .bind(&now)
                    .execute(pool)
                    .await
                    .map_err(db_err)?;
                    break;
                }
                suffix += 1;
                candidate_slug = format!("{base_slug}-{suffix}");
            }
            created += 1;
        }
    }

    Ok((created, updated))
}

/// `POST /api/v1/admin/ldap/sync`
pub async fn admin_sync_ldap_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    maybe_body: Option<Json<SyncLdapPayload>>,
) -> Result<Json<LdapSyncResult>, ApiError> {
    let admin = require_admin(&state, &headers).await?;
    let ip = extract_client_ip(&headers);
    let stored = state.ldap_config.read().await.clone();
    let payload = maybe_body.map(|Json(p)| p).unwrap_or_default();

    let effective_cfg = LdapAuthConfig {
        enabled: true,
        url: payload
            .url
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(stored.url),
        base_dn: payload
            .base_dn
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(stored.base_dn),
        search_pattern: payload
            .search_pattern
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(stored.search_pattern),
        manager_dn: payload.manager_dn.unwrap_or(stored.manager_dn),
        manager_password: payload
            .manager_password
            .filter(|s| !s.is_empty())
            .unwrap_or(stored.manager_password),
        default_role: payload
            .default_role
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(stored.default_role),
        admin_group_dn: payload.admin_group_dn.unwrap_or(stored.admin_group_dn),
        default_org_id: payload
            .default_org_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(stored.default_org_id),
        user_ou_dn: stored.user_ou_dn,
        user_rdn_attr: stored.user_rdn_attr,
        skip_tls_verify: payload.skip_tls_verify.unwrap_or(stored.skip_tls_verify),
    };

    let started = std::time::Instant::now();
    let snapshot = fetch_ldap_directory_snapshot(&effective_cfg).await?;
    let (orgs_created_count, orgs_updated_count) =
        sync_ldap_ous_into_orgs(&state.pool, &effective_cfg, &snapshot).await?;

    let mut skipped_details = snapshot.skipped;
    let total_found = snapshot.users.len() + skipped_details.len();
    let mut created_count = 0_usize;
    let mut updated_count = 0_usize;

    for u in &snapshot.users {
        match sync_ldap_user_into_db(&state.pool, &effective_cfg, u).await {
            Ok(LdapUpsertOutcome::Created(_)) => created_count += 1,
            Ok(LdapUpsertOutcome::Updated(_)) => updated_count += 1,
            Ok(LdapUpsertOutcome::SkippedLocalConflict) => {
                skipped_details.push(format!(
                    "{} (与现有本地账号同名，已保留本地账号)",
                    u.username
                ));
            }
            Err(e) => {
                skipped_details.push(format!("{} ({e})", u.username));
            }
        }
    }

    let skipped_count = skipped_details.len();
    let latency_ms = started.elapsed().as_millis() as u64;
    let org_note = if orgs_created_count > 0 || orgs_updated_count > 0 {
        format!(
            "，同步子组织 {} 个（新增 {}）",
            orgs_created_count + orgs_updated_count,
            orgs_created_count
        )
    } else {
        String::new()
    };
    let skip_note = if skipped_count > 0 {
        format!("，跳过 {skipped_count} 个冲突/异常条目")
    } else {
        String::new()
    };
    let message = format!(
        "LDAP 目录同步完成 ({latency_ms} ms)：共检索到 {total_found} 个账号，新增 {created_count} 个，更新 {updated_count} 个{org_note}{skip_note}"
    );

    write_audit_log(
        &state.pool,
        "admin.ldap_synced",
        admin.id.as_deref(),
        &admin.name,
        None,
        &ip,
        "success",
        json!({
            "orgs_created_count": orgs_created_count,
            "orgs_updated_count": orgs_updated_count,
            "total_found": total_found,
            "created_count": created_count,
            "updated_count": updated_count,
            "skipped_count": skipped_count,
            "latency_ms": latency_ms
        }),
    )
    .await;

    Ok(Json(LdapSyncResult {
        ok: true,
        latency_ms,
        orgs_created_count,
        orgs_updated_count,
        total_found,
        created_count,
        updated_count,
        skipped_count,
        skipped_details,
        message,
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct LdapUsersPageQuery {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub q: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PaginatedUsers {
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
    pub items: Vec<UserView>,
}

/// `GET /api/v1/admin/ldap/users?page=1&page_size=15&q=...`
pub async fn admin_list_ldap_users_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LdapUsersPageQuery>,
) -> Result<Json<PaginatedUsers>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let page_size = query.page_size.unwrap_or(15).clamp(5, 100);
    let kw = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{s}%"));

    let total: i64 = if let Some(ref pattern) = kw {
        sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM ca_users
            WHERE auth_source = 'ldap'
              AND (username LIKE ? OR display_name LIKE ? OR COALESCE(email, '') LIKE ? OR COALESCE(ldap_dn, '') LIKE ?)
            "#,
        )
        .bind(pattern)
        .bind(pattern)
        .bind(pattern)
        .bind(pattern)
        .fetch_one(&state.pool)
        .await
        .map_err(db_err)?
    } else {
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_users WHERE auth_source = 'ldap'")
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?
    };

    let total_pages = ((total + page_size - 1) / page_size).max(1);
    let page = query.page.unwrap_or(1).max(1).min(total_pages);
    let offset = (page - 1) * page_size;

    let ids: Vec<String> = if let Some(ref pattern) = kw {
        sqlx::query_scalar(
            r#"
            SELECT id FROM ca_users
            WHERE auth_source = 'ldap'
              AND (username LIKE ? OR display_name LIKE ? OR COALESCE(email, '') LIKE ? OR COALESCE(ldap_dn, '') LIKE ?)
            ORDER BY username COLLATE NOCASE ASC, created_at DESC
            LIMIT ? OFFSET ?
            "#,
        )
        .bind(pattern)
        .bind(pattern)
        .bind(pattern)
        .bind(pattern)
        .bind(page_size)
        .bind(offset)
        .fetch_all(&state.pool)
        .await
        .map_err(db_err)?
    } else {
        sqlx::query_scalar(
            r#"
            SELECT id FROM ca_users
            WHERE auth_source = 'ldap'
            ORDER BY username COLLATE NOCASE ASC, created_at DESC
            LIMIT ? OFFSET ?
            "#,
        )
        .bind(page_size)
        .bind(offset)
        .fetch_all(&state.pool)
        .await
        .map_err(db_err)?
    };

    let mut items = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(u) = load_user_with_claims(&state.pool, &id).await? {
            items.push(u);
        }
    }

    Ok(Json(PaginatedUsers {
        total,
        page,
        page_size,
        items,
    }))
}

// --- Active SSO Sessions & Audit Logs ---

pub async fn admin_list_sessions_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<SsoSessionView>>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let current_sid = resolve_sso_session(&state, &headers)
        .await?
        .map(|s| s.session_id);
    let now_ts = Utc::now().timestamp();
    let rows = sqlx::query(
        r#"
        SELECT s.id, s.user_id, COALESCE(u.username, s.user_id) AS username,
               s.amr, s.ip_addr, s.user_agent, s.auth_time, s.expires_at, s.last_active_at, s.created_at
        FROM ca_sso_sessions s
        LEFT JOIN ca_users u ON u.id = s.user_id
        WHERE s.expires_at > ?
        ORDER BY s.last_active_at DESC
        LIMIT 200
        "#,
    )
    .bind(now_ts)
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;

    Ok(Json(
        rows.into_iter()
            .map(|r| {
                let id: String = r.get("id");
                let is_current = current_sid.as_deref() == Some(id.as_str());
                SsoSessionView {
                    id,
                    user_id: r.get("user_id"),
                    username: r.get("username"),
                    amr: r.get("amr"),
                    ip_addr: r.get("ip_addr"),
                    user_agent: r.get("user_agent"),
                    auth_time: r.get("auth_time"),
                    expires_at: r.get("expires_at"),
                    last_active_at: r.get("last_active_at"),
                    is_current,
                    created_at: r.get("created_at"),
                }
            })
            .collect(),
    ))
}

pub async fn admin_revoke_session_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    sqlx::query("DELETE FROM ca_sso_sessions WHERE id = ?")
        .bind(&session_id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Default, Deserialize)]
pub struct AuditQuery {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub outcome: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PaginatedAuditLogs {
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
    pub items: Vec<AuditLogView>,
}

pub async fn admin_list_audit_logs_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<PaginatedAuditLogs>, ApiError> {
    let _admin = require_admin(&state, &headers).await?;
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(20).clamp(5, 100);
    let offset = (page - 1) * page_size;
    let outcome_filter = q
        .outcome
        .as_deref()
        .map(str::trim)
        .filter(|s| matches!(*s, "success" | "failure" | "denied"));

    let (total, rows) = if let Some(outcome) = outcome_filter {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ca_audit_logs WHERE outcome = ?")
            .bind(outcome)
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?;
        let rows = sqlx::query(
            "SELECT * FROM ca_audit_logs WHERE outcome = ? ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(outcome)
        .bind(page_size)
        .bind(offset)
        .fetch_all(&state.pool)
        .await
        .map_err(db_err)?;
        (total, rows)
    } else {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ca_audit_logs")
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?;
        let rows = sqlx::query("SELECT * FROM ca_audit_logs ORDER BY id DESC LIMIT ? OFFSET ?")
            .bind(page_size)
            .bind(offset)
            .fetch_all(&state.pool)
            .await
            .map_err(db_err)?;
        (total, rows)
    };

    let items = rows
        .into_iter()
        .map(|r| {
            let detail_raw: String = r.get("detail_json");
            AuditLogView {
                id: r.get("id"),
                event_type: r.get("event_type"),
                actor_id: r.get("actor_id"),
                actor_name: r.get("actor_name"),
                client_id: r.get("client_id"),
                ip_addr: r.get("ip_addr"),
                outcome: r.get("outcome"),
                detail: serde_json::from_str(&detail_raw).unwrap_or_else(|_| json!({})),
                created_at: r.get("created_at"),
            }
        })
        .collect();

    Ok(Json(PaginatedAuditLogs {
        total,
        page,
        page_size,
        items,
    }))
}
