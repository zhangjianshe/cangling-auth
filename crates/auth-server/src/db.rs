use std::{path::Path, str::FromStr, time::Duration};

use argon2::{
    Argon2,
    password_hash::{
        PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString, rand_core::OsRng,
    },
};
use auth_core::{AuthError, DcrPolicyConfig, SigningAlgorithm, generate_keypair, sha256_hex};
use chrono::Utc;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use tracing::info;
use uuid::Uuid;

const MIGRATION_0001_NAME: &str = "0001_init_cangling_auth.sql";
const MIGRATION_0001_SQL: &str = include_str!("../../../migrations/0001_init_cangling_auth.sql");
const MIGRATION_0002_NAME: &str = "0002_hierarchical_orgs_ldap_ou.sql";
const MIGRATION_0002_SQL: &str =
    include_str!("../../../migrations/0002_hierarchical_orgs_ldap_ou.sql");

pub const SETTING_DCR_POLICY: &str = "dcr_policy_config";
pub const SETTING_LDAP_CONFIG: &str = "ldap_auth_config";

#[derive(Debug, Clone)]
pub struct BootstrapConfig {
    pub db_path: String,
    pub issuer_url: String,
    pub admin_username: String,
    pub admin_password: String,
    pub admin_email: String,
    pub default_signing_alg: SigningAlgorithm,
}

pub async fn init_sqlite_pool(cfg: &BootstrapConfig) -> Result<SqlitePool, AuthError> {
    if cfg.db_path != ":memory:" && !cfg.db_path.starts_with("sqlite::memory:") {
        let path = Path::new(&cfg.db_path);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                AuthError::Internal(format!(
                    "Failed to create SQLite parent directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }

    let is_memory = cfg.db_path == ":memory:" || cfg.db_path.starts_with("sqlite::memory:");
    let dsn = if is_memory {
        "sqlite::memory:".to_string()
    } else if cfg.db_path.starts_with("sqlite:") {
        cfg.db_path.clone()
    } else {
        format!("sqlite://{}", cfg.db_path)
    };

    let mut opts = SqliteConnectOptions::from_str(&dsn)
        .map_err(|e| AuthError::Internal(format!("Invalid SQLite DSN '{dsn}': {e}")))?
        .create_if_missing(true)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(10));

    if !is_memory {
        opts = opts
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal);
    }

    let max_conns = if is_memory { 1 } else { 16 };
    let pool = SqlitePoolOptions::new()
        .max_connections(max_conns)
        .min_connections(1)
        .connect_with(opts)
        .await
        .map_err(|e| AuthError::Internal(format!("SQLite connection failed: {e}")))?;

    run_migrations(&pool).await?;
    seed_defaults(&pool, cfg).await?;
    purge_expired_records(&pool).await?;

    Ok(pool)
}

async fn run_migrations(pool: &SqlitePool) -> Result<(), AuthError> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS ca_schema_migrations (
            version     TEXT PRIMARY KEY NOT NULL,
            checksum    TEXT NOT NULL,
            applied_at  TEXT NOT NULL
        );
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AuthError::Internal(format!("Create ca_schema_migrations failed: {e}")))?;

    let migrations = [
        (MIGRATION_0001_NAME, MIGRATION_0001_SQL),
        (MIGRATION_0002_NAME, MIGRATION_0002_SQL),
    ];

    for (mig_name, mig_sql) in migrations {
        let checksum = sha256_hex(mig_sql);
        let existing: Option<String> =
            sqlx::query_scalar("SELECT checksum FROM ca_schema_migrations WHERE version = ?")
                .bind(mig_name)
                .fetch_optional(pool)
                .await
                .map_err(|e| {
                    AuthError::Internal(format!("Query ca_schema_migrations failed: {e}"))
                })?;

        if existing.is_none() {
            sqlx::raw_sql(mig_sql).execute(pool).await.map_err(|e| {
                AuthError::Internal(format!("Apply migration {mig_name} failed: {e}"))
            })?;

            let now = Utc::now().to_rfc3339();
            sqlx::query(
                "INSERT INTO ca_schema_migrations (version, checksum, applied_at) VALUES (?, ?, ?)",
            )
            .bind(mig_name)
            .bind(checksum)
            .bind(now)
            .execute(pool)
            .await
            .map_err(|e| AuthError::Internal(format!("Record migration failed: {e}")))?;
            info!("Applied SQLite migration {}", mig_name);
        }
    }

    Ok(())
}

async fn seed_defaults(pool: &SqlitePool, cfg: &BootstrapConfig) -> Result<(), AuthError> {
    let now = Utc::now().to_rfc3339();

    // 1. Default Cangling organization
    let default_org_id = "org-cangling";
    sqlx::query(
        r#"
        INSERT OR IGNORE INTO ca_organizations (id, slug, name, description, created_at, updated_at)
        VALUES (?, 'cangling', '苍灵空间数据中心', '苍灵全局统一认证默认组织', ?, ?)
        "#,
    )
    .bind(default_org_id)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await
    .map_err(db_err)?;

    // 2. Built-in RBAC roles
    let builtin_roles = [
        ("admin", "系统超级管理员（拥有身份中心与下游服务管理权限）"),
        ("operator", "数据运维与流水线审核员"),
        ("developer", "应用与模型接入开发者"),
        ("viewer", "只读浏览与检索用户"),
    ];
    for (name, desc) in builtin_roles {
        sqlx::query(
            "INSERT OR IGNORE INTO ca_roles (name, description, is_builtin, created_at) VALUES (?, ?, 1, ?)",
        )
        .bind(name)
        .bind(desc)
        .bind(&now)
        .execute(pool)
        .await
        .map_err(db_err)?;
    }

    // 3. Built-in OIDC & Cangling scopes
    let builtin_scopes = [
        ("openid", "验证您的用户唯一标识 (OIDC sub)", 1),
        ("profile", "读取您的显示名称、用户名与头像等基本资料", 1),
        ("email", "读取您的电子邮箱及验证状态", 1),
        ("roles", "读取您在苍灵平台所属的角色列表", 1),
        ("org", "读取您所属的组织与租户信息", 1),
        (
            "offline_access",
            "签发轮换式 Refresh Token 以保持离线长会话",
            0,
        ),
        ("catalog:read", "检索苍灵空间编目元数据与瓦片预览", 0),
        ("catalog:write", "推送空间影像入库与编辑模型数据集", 0),
        ("data:worker", "作为预处理计算终端拉取与上报流水线任务", 0),
    ];
    for (name, desc, is_default) in builtin_scopes {
        sqlx::query(
            r#"
            INSERT OR IGNORE INTO ca_scopes (name, description, is_default, is_builtin, created_at)
            VALUES (?, ?, ?, 1, ?)
            "#,
        )
        .bind(name)
        .bind(desc)
        .bind(is_default)
        .bind(&now)
        .execute(pool)
        .await
        .map_err(db_err)?;
    }

    // 4. Active signing key (if none active exists)
    let active_key_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ca_signing_keys WHERE status = 'active'")
            .fetch_one(pool)
            .await
            .map_err(db_err)?;
    if active_key_count == 0 {
        let kp = generate_keypair(cfg.default_signing_alg)?;
        let jwk_json = serde_json::to_string(&kp.public_jwk)
            .map_err(|e| AuthError::Internal(format!("Serialize JWK failed: {e}")))?;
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
        .execute(pool)
        .await
        .map_err(db_err)?;
        info!(kid = %kp.kid, alg = %kp.alg.as_str(), "Generated initial active OIDC signing key");
    }

    // 5. Bootstrap Admin user (if not present)
    let existing_admin: Option<String> =
        sqlx::query_scalar("SELECT id FROM ca_users WHERE username = ?")
            .bind(&cfg.admin_username)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;

    let admin_id = if let Some(id) = existing_admin {
        id
    } else {
        let id = Uuid::new_v4().to_string();
        let pwd_hash = hash_password(&cfg.admin_password)?;
        sqlx::query(
            r#"
            INSERT INTO ca_users (
                id, username, email, email_verified, display_name, password_hash,
                auth_source, org_id, status, created_at, updated_at
            )
            VALUES (?, ?, ?, 1, '系统管理员', ?, 'local', ?, 'active', ?, ?)
            "#,
        )
        .bind(&id)
        .bind(&cfg.admin_username)
        .bind(&cfg.admin_email)
        .bind(&pwd_hash)
        .bind(default_org_id)
        .bind(&now)
        .bind(&now)
        .execute(pool)
        .await
        .map_err(db_err)?;
        info!(username = %cfg.admin_username, "Seeded initial administrator account");
        id
    };

    sqlx::query(
        "INSERT OR IGNORE INTO ca_user_roles (user_id, role_name, created_at) VALUES (?, 'admin', ?)",
    )
    .bind(&admin_id)
    .bind(&now)
    .execute(pool)
    .await
    .map_err(db_err)?;

    // 6. Built-in OIDC PKCE Sandbox Public Client (so operators can test live PKCE S256 in 1 click)
    let issuer_trimmed = cfg.issuer_url.trim_end_matches('/');
    let sandbox_redirect = format!("{issuer_trimmed}/");
    let redirect_uris_json = serde_json::to_string(&vec![
        sandbox_redirect.clone(),
        format!("{issuer_trimmed}/sandbox/callback"),
        "http://127.0.0.1:7605/oauth/callback".to_string(),
        "http://localhost:7605/oauth/callback".to_string(),
    ])
    .unwrap_or_else(|_| "[]".into());
    let post_logout_json =
        serde_json::to_string(&vec![sandbox_redirect]).unwrap_or_else(|_| "[]".into());

    sqlx::query(
        r#"
        INSERT OR IGNORE INTO ca_oauth_clients (
            client_id, client_secret_hash, client_name, description, client_uri,
            client_type, token_endpoint_auth_method, redirect_uris_json, post_logout_redirect_uris_json,
            grant_types_json, response_types_json, allowed_scopes, require_pkce, skip_consent,
            access_token_ttl_secs, refresh_token_ttl_secs, created_via, status, created_at, updated_at
        )
        VALUES (
            'cangling-pkce-sandbox', NULL, '苍灵 OIDC / PKCE 协议联调沙箱',
            '内嵌于控制台的交互式 OAuth 2.1 授权码 + PKCE (S256) 测试客户端', ?,
            'public', 'none', ?, ?,
            '["authorization_code","refresh_token"]', '["code"]',
            'openid profile email roles org offline_access catalog:read',
            1, 0, 3600, 2592000, 'system', 'active', ?, ?
        )
        "#,
    )
    .bind(issuer_trimmed)
    .bind(&redirect_uris_json)
    .bind(&post_logout_json)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await
    .map_err(db_err)?;

    // 7. Default DCR policy setting
    let existing_dcr: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM ca_system_settings WHERE setting_key = ?")
            .bind(SETTING_DCR_POLICY)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;
    if existing_dcr.is_none() {
        let default_dcr =
            serde_json::to_string(&DcrPolicyConfig::default()).unwrap_or_else(|_| "{}".into());
        sqlx::query(
            "INSERT INTO ca_system_settings (setting_key, setting_value, updated_at) VALUES (?, ?, ?)",
        )
        .bind(SETTING_DCR_POLICY)
        .bind(default_dcr)
        .bind(&now)
        .execute(pool)
        .await
        .map_err(db_err)?;
    }

    Ok(())
}

pub async fn purge_expired_records(pool: &SqlitePool) -> Result<(), AuthError> {
    let now_ts = Utc::now().timestamp();
    let _ = sqlx::query("DELETE FROM ca_sso_sessions WHERE expires_at < ?")
        .bind(now_ts)
        .execute(pool)
        .await;
    // Keep consumed auth codes for 15 minutes after expiry for replay-attack attribution, then purge
    let _ = sqlx::query("DELETE FROM ca_auth_codes WHERE expires_at < ?")
        .bind(now_ts - 900)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM ca_revoked_tokens WHERE expires_at < ?")
        .bind(now_ts - 60)
        .execute(pool)
        .await;
    Ok(())
}

pub fn hash_password(plain: &str) -> Result<String, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Crypto(format!("Argon2id hash failed: {e}")))
}

pub fn verify_password(plain: &str, password_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(password_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok()
}

#[allow(clippy::too_many_arguments)]
pub async fn write_audit_log(
    pool: &SqlitePool,
    event_type: &str,
    actor_id: Option<&str>,
    actor_name: &str,
    client_id: Option<&str>,
    ip_addr: &str,
    outcome: &str,
    detail: serde_json::Value,
) {
    let now = Utc::now().to_rfc3339();
    let detail_json = serde_json::to_string(&detail).unwrap_or_else(|_| "{}".into());
    let _ = sqlx::query(
        r#"
        INSERT INTO ca_audit_logs (
            event_type, actor_id, actor_name, client_id, ip_addr, outcome, detail_json, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(event_type)
    .bind(actor_id)
    .bind(actor_name)
    .bind(client_id)
    .bind(ip_addr)
    .bind(outcome)
    .bind(detail_json)
    .bind(now)
    .execute(pool)
    .await;
}

pub async fn get_json_setting<T: serde::de::DeserializeOwned + Default>(
    pool: &SqlitePool,
    key: &str,
) -> T {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM ca_system_settings WHERE setting_key = ?")
            .bind(key)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    raw.and_then(|s| serde_json::from_str::<T>(&s).ok())
        .unwrap_or_default()
}

pub async fn save_json_setting<T: serde::Serialize>(
    pool: &SqlitePool,
    key: &str,
    val: &T,
) -> Result<(), AuthError> {
    let json_str = serde_json::to_string(val)
        .map_err(|e| AuthError::Internal(format!("Serialize setting '{key}' failed: {e}")))?;
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        r#"
        INSERT INTO ca_system_settings (setting_key, setting_value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(setting_key) DO UPDATE SET
            setting_value = excluded.setting_value,
            updated_at = excluded.updated_at
        "#,
    )
    .bind(key)
    .bind(json_str)
    .bind(now)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(())
}

pub fn db_err(e: sqlx::Error) -> AuthError {
    let msg = e.to_string();
    if msg.contains("UNIQUE constraint failed") {
        AuthError::Conflict(format!("Unique constraint conflict: {msg}"))
    } else {
        AuthError::Internal(format!("SQLite error: {msg}"))
    }
}

/// Helper to load full user profile + roles + org claims for token issuance & API responses.
pub async fn load_user_with_claims(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Option<auth_core::UserView>, AuthError> {
    let row = sqlx::query(
        r#"
        SELECT
            u.id, u.username, u.email, u.email_verified, u.display_name,
            u.avatar_url, u.phone, u.auth_source, u.ldap_dn, u.org_id,
            u.status, u.last_login_at, u.created_at,
            o.slug AS org_slug, o.name AS org_name
        FROM ca_users u
        LEFT JOIN ca_organizations o ON o.id = u.org_id
        WHERE u.id = ?
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;

    let Some(r) = row else {
        return Ok(None);
    };

    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT role_name FROM ca_user_roles WHERE user_id = ? ORDER BY role_name ASC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;

    Ok(Some(auth_core::UserView {
        id: r.get("id"),
        username: r.get("username"),
        email: r.get("email"),
        email_verified: r.get::<i64, _>("email_verified") != 0,
        display_name: r.get("display_name"),
        avatar_url: r.get("avatar_url"),
        phone: r.get("phone"),
        auth_source: r.get("auth_source"),
        ldap_dn: r.get("ldap_dn"),
        org_id: r.get("org_id"),
        org_slug: r.get("org_slug"),
        org_name: r.get("org_name"),
        roles,
        status: r.get("status"),
        last_login_at: r.get("last_login_at"),
        created_at: r.get("created_at"),
    }))
}
