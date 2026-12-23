-- 0001_init_cangling_auth.sql
-- Cangling Auth (OIDC 1.0 + OAuth 2.1) SQLite Schema

CREATE TABLE IF NOT EXISTS ca_organizations (
    id          TEXT PRIMARY KEY NOT NULL,
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ca_users (
    id                   TEXT PRIMARY KEY NOT NULL,
    username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email                TEXT UNIQUE COLLATE NOCASE,
    email_verified       INTEGER NOT NULL DEFAULT 0,
    display_name         TEXT NOT NULL DEFAULT '',
    avatar_url           TEXT NOT NULL DEFAULT '',
    phone                TEXT NOT NULL DEFAULT '',
    password_hash        TEXT,
    auth_source          TEXT NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local', 'ldap')),
    ldap_dn              TEXT,
    org_id               TEXT REFERENCES ca_organizations(id) ON DELETE SET NULL,
    status               TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    must_change_password INTEGER NOT NULL DEFAULT 0,
    last_login_at        TEXT,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ca_users_org_id ON ca_users(org_id);
CREATE INDEX IF NOT EXISTS idx_ca_users_auth_source ON ca_users(auth_source);

CREATE TABLE IF NOT EXISTS ca_roles (
    name        TEXT PRIMARY KEY NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_builtin  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ca_user_roles (
    user_id    TEXT NOT NULL REFERENCES ca_users(id) ON DELETE CASCADE,
    role_name  TEXT NOT NULL REFERENCES ca_roles(name) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, role_name)
);

CREATE INDEX IF NOT EXISTS idx_ca_user_roles_role ON ca_user_roles(role_name);

CREATE TABLE IF NOT EXISTS ca_scopes (
    name        TEXT PRIMARY KEY NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_default  INTEGER NOT NULL DEFAULT 0,
    is_builtin  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ca_signing_keys (
    kid             TEXT PRIMARY KEY NOT NULL,
    alg             TEXT NOT NULL CHECK (alg IN ('RS256', 'ES256')),
    status          TEXT NOT NULL CHECK (status IN ('active', 'retired', 'revoked')),
    private_pem     TEXT NOT NULL,
    public_jwk_json TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    retired_at      TEXT
);

CREATE INDEX IF NOT EXISTS idx_ca_signing_keys_status ON ca_signing_keys(status);

CREATE TABLE IF NOT EXISTS ca_oauth_clients (
    client_id                      TEXT PRIMARY KEY NOT NULL,
    client_secret_hash             TEXT,
    client_name                    TEXT NOT NULL,
    description                    TEXT NOT NULL DEFAULT '',
    client_uri                     TEXT NOT NULL DEFAULT '',
    logo_uri                       TEXT NOT NULL DEFAULT '',
    client_type                    TEXT NOT NULL CHECK (client_type IN ('public', 'confidential')),
    token_endpoint_auth_method     TEXT NOT NULL CHECK (token_endpoint_auth_method IN ('none', 'client_secret_basic', 'client_secret_post')),
    redirect_uris_json             TEXT NOT NULL DEFAULT '[]',
    post_logout_redirect_uris_json TEXT NOT NULL DEFAULT '[]',
    grant_types_json               TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]',
    response_types_json            TEXT NOT NULL DEFAULT '["code"]',
    allowed_scopes                 TEXT NOT NULL DEFAULT 'openid profile email roles org offline_access',
    require_pkce                   INTEGER NOT NULL DEFAULT 1,
    skip_consent                   INTEGER NOT NULL DEFAULT 0,
    access_token_ttl_secs          INTEGER NOT NULL DEFAULT 3600,
    refresh_token_ttl_secs         INTEGER NOT NULL DEFAULT 2592000,
    created_via                    TEXT NOT NULL DEFAULT 'admin' CHECK (created_via IN ('system', 'admin', 'dcr')),
    status                         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at                     TEXT NOT NULL,
    updated_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ca_user_consents (
    user_id        TEXT NOT NULL REFERENCES ca_users(id) ON DELETE CASCADE,
    client_id      TEXT NOT NULL REFERENCES ca_oauth_clients(client_id) ON DELETE CASCADE,
    granted_scopes TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (user_id, client_id)
);

CREATE TABLE IF NOT EXISTS ca_sso_sessions (
    id             TEXT PRIMARY KEY NOT NULL,
    token_hash     TEXT NOT NULL UNIQUE,
    user_id        TEXT NOT NULL REFERENCES ca_users(id) ON DELETE CASCADE,
    amr            TEXT NOT NULL DEFAULT 'pwd',
    ip_addr        TEXT NOT NULL DEFAULT '',
    user_agent     TEXT NOT NULL DEFAULT '',
    auth_time      INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    last_active_at INTEGER NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ca_sso_sessions_user_id ON ca_sso_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_ca_sso_sessions_expires_at ON ca_sso_sessions(expires_at);

CREATE TABLE IF NOT EXISTS ca_auth_codes (
    code_hash             TEXT PRIMARY KEY NOT NULL,
    client_id             TEXT NOT NULL REFERENCES ca_oauth_clients(client_id) ON DELETE CASCADE,
    user_id               TEXT NOT NULL REFERENCES ca_users(id) ON DELETE CASCADE,
    session_id            TEXT,
    redirect_uri          TEXT NOT NULL,
    scope                 TEXT NOT NULL,
    code_challenge        TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    nonce                 TEXT,
    auth_time             INTEGER NOT NULL,
    expires_at            INTEGER NOT NULL,
    consumed_at           INTEGER,
    issued_family_id      TEXT,
    issued_access_jti     TEXT,
    created_at            TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ca_auth_codes_expires_at ON ca_auth_codes(expires_at);

CREATE TABLE IF NOT EXISTS ca_refresh_tokens (
    id          TEXT PRIMARY KEY NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    family_id   TEXT NOT NULL,
    parent_id   TEXT,
    client_id   TEXT NOT NULL REFERENCES ca_oauth_clients(client_id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES ca_users(id) ON DELETE CASCADE,
    session_id  TEXT,
    scope       TEXT NOT NULL,
    access_jti  TEXT NOT NULL,
    auth_time   INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    rotated_at  INTEGER,
    revoked_at  INTEGER,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ca_refresh_tokens_family_id ON ca_refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_ca_refresh_tokens_user_id ON ca_refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_ca_refresh_tokens_client_id ON ca_refresh_tokens(client_id);

CREATE TABLE IF NOT EXISTS ca_revoked_tokens (
    jti        TEXT PRIMARY KEY NOT NULL,
    client_id  TEXT NOT NULL DEFAULT '',
    user_id    TEXT,
    reason     TEXT NOT NULL DEFAULT 'revoked',
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ca_revoked_tokens_expires_at ON ca_revoked_tokens(expires_at);

CREATE TABLE IF NOT EXISTS ca_dcr_tokens (
    id          TEXT PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    max_uses    INTEGER,
    used_count  INTEGER NOT NULL DEFAULT 0,
    expires_at  INTEGER,
    revoked_at  INTEGER,
    created_by  TEXT,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ca_system_settings (
    setting_key   TEXT PRIMARY KEY NOT NULL,
    setting_value TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ca_audit_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type  TEXT NOT NULL,
    actor_id    TEXT,
    actor_name  TEXT NOT NULL DEFAULT '',
    client_id   TEXT,
    ip_addr     TEXT NOT NULL DEFAULT '',
    outcome     TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ca_audit_logs_created_at ON ca_audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ca_audit_logs_event_type ON ca_audit_logs(event_type);
