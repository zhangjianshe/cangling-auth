pub mod api;
pub mod db;
pub mod ldap;
pub mod oidc;
pub mod state;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use auth_core::SigningAlgorithm;
use axum::{
    Router,
    body::Body,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use clap::{Parser, Subcommand};
use rust_embed::Embed;
use tokio::{net::TcpListener, sync::RwLock};
use tower_http::{cors::CorsLayer, limit::RequestBodyLimitLayer, trace::TraceLayer};
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::{
    db::{
        BootstrapConfig, SETTING_LDAP_CONFIG, get_json_setting, init_sqlite_pool,
        purge_expired_records, save_json_setting,
    },
    ldap::LdapAuthConfig,
    state::AppState,
};

#[derive(Embed)]
#[folder = "web/"]
struct WebAssets;

#[derive(Debug, Parser)]
#[command(
    name = "cangling-auth",
    version,
    about = "Cangling Unified OIDC 1.0 & OAuth 2.1 Identity Server (SQLite WAL)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// HTTP listen address
    #[arg(long, env = "AUTH_LISTEN_ADDR", default_value = "0.0.0.0:7608")]
    listen_addr: String,

    /// SQLite database file path (or `:memory:` for ephemeral tests)
    #[arg(long, env = "AUTH_DB_PATH", default_value = "./data/cangling-auth.db")]
    db_path: String,

    /// Public OIDC Issuer URL (e.g. `https://auth.cangling.cn` or `http://127.0.0.1:7608`)
    #[arg(long, env = "AUTH_ISSUER_URL")]
    issuer_url: Option<String>,

    /// Initial bootstrap admin username
    #[arg(long, env = "AUTH_ADMIN_USERNAME", default_value = "admin")]
    admin_username: String,

    /// Initial bootstrap admin password (used only when seeding initial admin account)
    #[arg(long, env = "AUTH_ADMIN_PASSWORD", default_value = "CanglingAuth2026!")]
    admin_password: String,

    /// Initial bootstrap admin email
    #[arg(long, env = "AUTH_ADMIN_EMAIL", default_value = "admin@cangling.cn")]
    admin_email: String,

    /// Optional static automation token for headless admin API operations
    #[arg(long, env = "AUTH_ADMIN_TOKEN")]
    admin_token: Option<String>,

    /// Default initial signing key algorithm (`RS256` or `ES256`)
    #[arg(long, env = "AUTH_DEFAULT_SIGNING_ALG", default_value = "RS256")]
    default_signing_alg: String,

    /// Browser SSO session TTL in seconds (default 7 days)
    #[arg(long, env = "AUTH_SSO_TTL_SECS", default_value_t = 604800)]
    sso_ttl_secs: i64,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run a local HTTP `/health` probe for container HEALTHCHECK
    Healthcheck {
        #[arg(
            long,
            env = "AUTH_HEALTHCHECK_URL",
            default_value = "http://127.0.0.1:7608/health"
        )]
        url: String,
    },
}

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::permissive();

    let core_routes = Router::new()
        // Health
        .route("/health", get(api::health_handler))
        // OIDC Discovery 1.0 & RFC 8414 OAuth Server Metadata & JWKS
        .route(
            "/.well-known/openid-configuration",
            get(oidc::discovery_handler),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oidc::discovery_handler),
        )
        .route("/oauth2/jwks", get(oidc::jwks_handler))
        .route("/jwks.json", get(oidc::jwks_handler))
        // OAuth 2.1 Core & Extensions
        .route("/oauth2/authorize", get(oidc::authorize_handler))
        .route("/oauth2/token", post(oidc::token_handler))
        .route(
            "/oauth2/userinfo",
            get(oidc::userinfo_get_handler).post(oidc::userinfo_post_handler),
        )
        .route("/oauth2/introspect", post(oidc::introspect_handler))
        .route("/oauth2/revoke", post(oidc::revoke_handler))
        .route(
            "/oauth2/logout",
            get(oidc::rp_logout_get_handler).post(oidc::rp_logout_post_handler),
        )
        .route("/oauth2/register", post(oidc::dcr_register_handler))
        // Hosted SSO & Consent APIs
        .route(
            "/api/v1/auth/public-config",
            get(api::public_config_handler),
        )
        .route("/api/v1/auth/login", post(api::login_handler))
        .route("/api/v1/auth/logout", post(api::sso_logout_handler))
        .route("/api/v1/auth/me", get(api::me_handler))
        .route(
            "/api/v1/auth/consent-context",
            get(oidc::consent_context_handler),
        )
        .route(
            "/api/v1/auth/consent-decision",
            post(oidc::consent_decision_handler),
        )
        // Self-service Account Center APIs
        .route(
            "/api/v1/account/profile",
            put(api::update_my_profile_handler),
        )
        .route(
            "/api/v1/account/password",
            post(api::change_my_password_handler),
        )
        .route(
            "/api/v1/account/sessions",
            get(api::list_my_sessions_handler),
        )
        .route(
            "/api/v1/account/sessions/{id}",
            delete(api::revoke_my_session_handler),
        )
        .route(
            "/api/v1/account/consents",
            get(api::list_my_consents_handler),
        )
        .route(
            "/api/v1/account/consents/{client_id}",
            delete(api::revoke_my_consent_handler),
        )
        // Admin Management Console APIs
        .route("/api/v1/admin/overview", get(api::admin_overview_handler))
        .route(
            "/api/v1/admin/users",
            get(api::admin_list_users_handler).post(api::admin_create_user_handler),
        )
        .route(
            "/api/v1/admin/users/{id}",
            put(api::admin_update_user_handler).delete(api::admin_delete_user_handler),
        )
        .route(
            "/api/v1/admin/users/{id}/reset-password",
            post(api::admin_reset_user_password_handler),
        )
        .route(
            "/api/v1/admin/organizations",
            get(api::admin_list_orgs_handler).post(api::admin_create_org_handler),
        )
        .route(
            "/api/v1/admin/organizations/{id}",
            put(api::admin_update_org_handler).delete(api::admin_delete_org_handler),
        )
        .route(
            "/api/v1/admin/roles",
            get(api::admin_list_roles_handler).post(api::admin_create_role_handler),
        )
        .route(
            "/api/v1/admin/roles/{name}",
            delete(api::admin_delete_role_handler),
        )
        .route(
            "/api/v1/admin/scopes",
            get(api::admin_list_scopes_handler).post(api::admin_create_scope_handler),
        )
        .route(
            "/api/v1/admin/scopes/{name}",
            delete(api::admin_delete_scope_handler),
        )
        .route(
            "/api/v1/admin/clients",
            get(api::admin_list_clients_handler).post(api::admin_create_client_handler),
        )
        .route(
            "/api/v1/admin/clients/{client_id}",
            put(api::admin_update_client_handler).delete(api::admin_delete_client_handler),
        )
        .route(
            "/api/v1/admin/clients/{client_id}/rotate-secret",
            post(api::admin_rotate_client_secret_handler),
        )
        .route("/api/v1/admin/dcr", get(api::admin_get_dcr_handler))
        .route(
            "/api/v1/admin/dcr/policy",
            put(api::admin_update_dcr_policy_handler),
        )
        .route(
            "/api/v1/admin/dcr/tokens",
            post(api::admin_create_dcr_token_handler),
        )
        .route(
            "/api/v1/admin/dcr/tokens/{id}",
            delete(api::admin_revoke_dcr_token_handler),
        )
        .route("/api/v1/admin/keys", get(api::admin_list_keys_handler))
        .route(
            "/api/v1/admin/keys/rotate",
            post(api::admin_rotate_key_handler),
        )
        .route(
            "/api/v1/admin/keys/{kid}/revoke",
            post(api::admin_revoke_key_handler),
        )
        .route(
            "/api/v1/admin/ldap",
            get(api::admin_get_ldap_handler).put(api::admin_update_ldap_handler),
        )
        .route(
            "/api/v1/admin/ldap/test",
            post(api::admin_test_ldap_handler),
        )
        .route(
            "/api/v1/admin/ldap/sync",
            post(api::admin_sync_ldap_handler),
        )
        .route(
            "/api/v1/admin/ldap/users",
            get(api::admin_list_ldap_users_handler),
        )
        .route(
            "/api/v1/admin/sessions",
            get(api::admin_list_sessions_handler),
        )
        .route(
            "/api/v1/admin/sessions/{id}",
            delete(api::admin_revoke_session_handler),
        )
        .route(
            "/api/v1/admin/audit-logs",
            get(api::admin_list_audit_logs_handler),
        )
        // Static Embedded Web Console fallback
        .fallback(serve_embedded_web);

    // Serve identically at both `/` (standalone `https://auth.cangling.cn`)
    // and `/auth/...` (reverse-proxied under `https://catalog.cangling.cn/auth/`).
    Router::new()
        .route(
            "/auth",
            get(|| async { axum::response::Redirect::permanent("/auth/") }),
        )
        .nest("/auth", core_routes.clone())
        .merge(core_routes)
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn serve_embedded_web(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(asset) = WebAssets::get(path) {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, mime.as_ref())
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Body::from(asset.data.into_owned()))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    // SPA fallback for non-API routes
    if !raw_path.starts_with("api/")
        && !raw_path.starts_with("oauth2/")
        && !raw_path.starts_with(".well-known/")
        && let Some(index) = WebAssets::get("index.html")
    {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Body::from(index.data.into_owned()))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    (StatusCode::NOT_FOUND, "Not Found").into_response()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    if let Some(Commands::Healthcheck { url }) = cli.command {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()?;
        let resp = client.get(&url).send().await?;
        if resp.status().is_success() {
            return Ok(());
        }
        anyhow::bail!("Healthcheck failed with HTTP {}", resp.status());
    }

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            EnvFilter::new("cangling_auth=info,auth_server=info,tower_http=info")
        }))
        .init();

    let listen_addr: SocketAddr = cli.listen_addr.parse()?;
    let issuer_url = cli
        .issuer_url
        .unwrap_or_else(|| {
            let host = if listen_addr.ip().is_unspecified() {
                "127.0.0.1".to_string()
            } else {
                listen_addr.ip().to_string()
            };
            format!("http://{host}:{}", listen_addr.port())
        })
        .trim_end_matches('/')
        .to_string();

    let default_signing_alg = SigningAlgorithm::parse(&cli.default_signing_alg)?;
    let bootstrap = BootstrapConfig {
        db_path: cli.db_path.clone(),
        issuer_url: issuer_url.clone(),
        admin_username: cli.admin_username,
        admin_password: cli.admin_password,
        admin_email: cli.admin_email,
        default_signing_alg,
    };

    let pool = init_sqlite_pool(&bootstrap).await?;

    // Load persisted LDAP config or initialize from AUTH_LDAP_* env vars if present
    let mut ldap_cfg: LdapAuthConfig = get_json_setting(&pool, SETTING_LDAP_CONFIG).await;
    if ldap_cfg.url.is_empty()
        && let Some(env_ldap) = LdapAuthConfig::from_env_if_present()
    {
        let _ = save_json_setting(&pool, SETTING_LDAP_CONFIG, &env_ldap).await;
        ldap_cfg = env_ldap;
    }

    let cookie_secure = issuer_url.starts_with("https://");
    let state = AppState {
        pool: pool.clone(),
        issuer_url: issuer_url.clone(),
        admin_bootstrap_token: cli.admin_token,
        ldap_config: Arc::new(RwLock::new(ldap_cfg)),
        cookie_secure,
        sso_ttl_secs: cli.sso_ttl_secs,
        auth_code_ttl_secs: 120,
    };

    // Background expired-token & session garbage collector (runs every 10 minutes)
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(600));
        loop {
            interval.tick().await;
            let _ = purge_expired_records(&pool).await;
        }
    });

    let app = build_router(state);
    let listener = TcpListener::bind(listen_addr).await?;
    info!(
        listen = %listen_addr,
        issuer = %issuer_url,
        db = %cli.db_path,
        "cangling-auth OIDC 1.0 & OAuth 2.1 server started"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("Received shutdown signal, stopping cangling-auth...");
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_core::DynamicClientRegistrationRequest;
    use auth_sdk::CanglingAuthClient;
    use serde_json::Value;

    async fn spawn_test_server() -> (String, String, tempfile::TempDir) {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp
            .path()
            .join("test-auth.db")
            .to_string_lossy()
            .to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let issuer = format!("http://127.0.0.1:{}", addr.port());
        let admin_token = "test-bootstrap-admin-token".to_string();

        let pool = init_sqlite_pool(&BootstrapConfig {
            db_path,
            issuer_url: issuer.clone(),
            admin_username: "admin".into(),
            admin_password: "AdminPassword2026!".into(),
            admin_email: "admin@cangling.cn".into(),
            // Use ES256 for fast keygen in unit tests, and rotate to RS256 during key rotation test
            default_signing_alg: SigningAlgorithm::ES256,
        })
        .await
        .expect("init sqlite");

        let state = AppState {
            pool,
            issuer_url: issuer.clone(),
            admin_bootstrap_token: Some(admin_token.clone()),
            ldap_config: Arc::new(RwLock::new(LdapAuthConfig::default())),
            cookie_secure: false,
            sso_ttl_secs: 3600,
            auth_code_ttl_secs: 120,
        };

        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        (issuer, admin_token, tmp)
    }

    #[tokio::test]
    async fn full_oauth21_oidc_pkce_rotation_replay_dcr_and_m2m_e2e() {
        let (issuer, admin_token, _tmp) = spawn_test_server().await;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client");

        // 1. Issue a DCR Initial Access Token via Admin API (max_uses = 1)
        let dcr_tok_resp: Value = http
            .post(format!("{issuer}/api/v1/admin/dcr/tokens"))
            .bearer_auth(&admin_token)
            .json(&serde_json::json!({
                "name": "ci-dcr-token",
                "max_uses": 1,
                "ttl_hours": 1
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let iat = dcr_tok_resp["initial_access_token"].as_str().unwrap();

        // 2. Discover OIDC Server via auth-sdk & dynamically register a Confidential Client (RFC 7591)
        let sdk = CanglingAuthClient::discover(&issuer)
            .await
            .expect("discover");
        assert_eq!(
            sdk.discovery().code_challenge_methods_supported,
            vec!["S256"]
        );

        // Enable client_credentials in DCR policy for test
        http.put(format!("{issuer}/api/v1/admin/dcr/policy"))
            .bearer_auth(&admin_token)
            .json(&serde_json::json!({
                "enabled": true,
                "mode": "token_required",
                "default_allowed_scopes": "openid profile email roles org offline_access catalog:read",
                "allow_confidential_clients": true,
                "allow_client_credentials": true
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let redirect_uri = "http://127.0.0.1:19999/cb".to_string();
        let dcr_client = sdk
            .register_dynamic_client(
                Some(iat),
                &DynamicClientRegistrationRequest {
                    client_name: Some("Catalog Test RP".into()),
                    redirect_uris: vec![redirect_uri.clone()],
                    post_logout_redirect_uris: vec!["http://127.0.0.1:19999/logged-out".into()],
                    token_endpoint_auth_method: Some("client_secret_basic".into()),
                    grant_types: Some(vec![
                        "authorization_code".into(),
                        "refresh_token".into(),
                        "client_credentials".into(),
                    ]),
                    response_types: Some(vec!["code".into()]),
                    client_uri: None,
                    logo_uri: None,
                    scope: Some(
                        "openid profile email roles org offline_access catalog:read".into(),
                    ),
                },
            )
            .await
            .expect("RFC 7591 DCR registration");
        let client_secret = dcr_client
            .client_secret
            .clone()
            .expect("confidential secret");

        // Second DCR attempt with exhausted max_uses=1 token must fail!
        assert!(
            sdk.register_dynamic_client(
                Some(iat),
                &DynamicClientRegistrationRequest {
                    client_name: Some("Over Quota".into()),
                    redirect_uris: vec![redirect_uri.clone()],
                    ..Default::default()
                }
            )
            .await
            .is_err()
        );

        // 3. OAuth 2.1 negative checks: missing PKCE & implicit flow must redirect error
        let no_pkce_resp = http
            .get(format!(
                "{issuer}/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}",
                dcr_client.client_id,
                url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>()
            ))
            .send()
            .await
            .unwrap();
        assert!(no_pkce_resp.status().is_redirection());
        let loc = no_pkce_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(loc.contains("error=invalid_request"), "got location: {loc}");

        // 4. Perform SSO login -> Consent -> OAuth 2.1 Authorization Code + PKCE S256
        let login_resp = http
            .post(format!("{issuer}/api/v1/auth/login"))
            .json(&serde_json::json!({
                "username": "admin",
                "password": "AdminPassword2026!"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let raw_set_cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let auth_init = sdk
            .build_authorization_url(
                &dcr_client.client_id,
                &redirect_uri,
                "openid profile email roles org offline_access catalog:read",
            )
            .expect("build auth url");

        // Approve consent via `/api/v1/auth/consent-decision`
        let decision: Value = http
            .post(format!("{issuer}/api/v1/auth/consent-decision"))
            .header(header::COOKIE, &raw_set_cookie)
            .json(&serde_json::json!({
                "approved": true,
                "remember": true,
                "authorize": {
                    "response_type": "code",
                    "client_id": dcr_client.client_id,
                    "redirect_uri": redirect_uri,
                    "scope": "openid profile email roles org offline_access catalog:read",
                    "state": auth_init.state,
                    "nonce": auth_init.nonce,
                    "code_challenge": auth_init.code_challenge,
                    "code_challenge_method": "S256"
                }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let cb_url = url::Url::parse(decision["redirect_to"].as_str().unwrap()).unwrap();
        let pairs: std::collections::HashMap<_, _> = cb_url.query_pairs().into_owned().collect();
        let code = pairs.get("code").expect("authorization code");
        assert_eq!(
            pairs.get("state").map(String::as_str),
            Some(auth_init.state.as_str())
        );
        assert_eq!(pairs.get("iss").map(String::as_str), Some(issuer.as_str()));

        // 5. Exchange code with PKCE verifier & verify ID Token (`nonce` + `at_hash`) + Access Token + UserInfo
        let (tok1, id_claims) = sdk
            .exchange_code(
                &dcr_client.client_id,
                Some(&client_secret),
                code,
                &redirect_uri,
                &auth_init.code_verifier,
                Some(&auth_init.nonce),
            )
            .await
            .expect("PKCE code exchange");
        let id_claims = id_claims.expect("OIDC id_token claims");
        assert_eq!(id_claims.preferred_username.as_deref(), Some("admin"));
        assert_eq!(id_claims.org_slug.as_deref(), Some("cangling"));
        assert!(id_claims.roles.unwrap().contains(&"admin".to_string()));

        let at_claims = sdk
            .verify_access_token(&tok1.access_token, Some(&dcr_client.client_id))
            .await
            .expect("offline JWKS access token verification");
        assert_eq!(at_claims.preferred_username.as_deref(), Some("admin"));

        let userinfo = sdk
            .fetch_userinfo(&tok1.access_token)
            .await
            .expect("OIDC userinfo");
        assert_eq!(userinfo.email.as_deref(), Some("admin@cangling.cn"));

        // 6. Zero-downtime Signing Key Rotation (ES256 -> RS256):
        // Old ES256 token must remain valid via retired key, while refreshed token is signed with new RS256 key!
        http.post(format!("{issuer}/api/v1/admin/keys/rotate"))
            .bearer_auth(&admin_token)
            .json(&serde_json::json!({ "alg": "RS256" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // Old ES256 token still verifies against retired key in JWKS
        sdk.verify_access_token(&tok1.access_token, Some(&dcr_client.client_id))
            .await
            .expect("retired ES256 key still verifies active tokens");

        // 7. Refresh Token Rotation + Replay Detection
        let rt1 = tok1.refresh_token.expect("refresh_token 1");
        let tok2 = sdk
            .refresh_token(&dcr_client.client_id, Some(&client_secret), &rt1, None)
            .await
            .expect("refresh rotation 1 -> 2");
        let new_header = auth_core::decode_jwt_header(&tok2.access_token).unwrap();
        assert_eq!(new_header.alg, "RS256");
        sdk.verify_access_token(&tok2.access_token, Some(&dcr_client.client_id))
            .await
            .expect("SDK auto-refreshed JWKS for new RS256 kid");

        // Replay old rotated `rt1` -> must fail AND revoke the entire family (`rt2` + `tok2.access_token`)!
        assert!(
            sdk.refresh_token(&dcr_client.client_id, Some(&client_secret), &rt1, None)
                .await
                .is_err(),
            "replaying rotated rt1 must fail"
        );
        let rt2 = tok2.refresh_token.expect("refresh_token 2");
        assert!(
            sdk.refresh_token(&dcr_client.client_id, Some(&client_secret), &rt2, None)
                .await
                .is_err(),
            "rt2 must be revoked after rt1 replay detected"
        );
        let intro = sdk
            .introspect(&dcr_client.client_id, &client_secret, &tok2.access_token)
            .await
            .expect("introspect after family revocation");
        assert!(
            !intro.active,
            "tok2 access_token jti must be marked inactive after family replay"
        );

        // 8. M2M Client Credentials + Introspection + RFC 7009 Revocation
        let m2m = sdk
            .client_credentials(&dcr_client.client_id, &client_secret, Some("catalog:read"))
            .await
            .expect("client_credentials token");
        let intro_m2m = sdk
            .introspect(&dcr_client.client_id, &client_secret, &m2m.access_token)
            .await
            .unwrap();
        assert!(intro_m2m.active);
        assert_eq!(intro_m2m.scope.as_deref(), Some("catalog:read"));

        sdk.revoke(
            &dcr_client.client_id,
            Some(&client_secret),
            &m2m.access_token,
        )
        .await
        .expect("RFC 7009 revoke");
        let intro_after = sdk
            .introspect(&dcr_client.client_id, &client_secret, &m2m.access_token)
            .await
            .unwrap();
        assert!(!intro_after.active);
    }
}
