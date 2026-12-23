# 01 — Cangling Auth 架构设计与 SQLite 存储规范

`cangling-auth` 是苍灵（Cangling）生态的统一身份认证与授权中心，基于 **Rust (`axum` + `sqlx` + 内嵌 SQLite WAL)** 构建单二进制身份底座，完整遵循 **OAuth 2.1** 与 **OpenID Connect Core 1.0 / Discovery 1.0 / RP-Initiated Logout 1.0 / RFC 7591 (DCR) / RFC 7662 (Introspection) / RFC 7009 (Revocation)** 规范，同时支持本地账号体系与上游 **LDAP / Active Directory** 联合认证。

---

## 1. Workspace 模块划分

```mermaid
flowchart LR
  subgraph WS["cangling-auth Workspace"]
    CORE["crates/auth-core\n协议模型 · PKCE S256 · RS256/ES256 JWS & JWKS"]
    SDK["crates/auth-sdk\n微服务 OIDC 验签 · JWKS 缓存 · DCR / M2M 客户端"]
    SRV["crates/auth-server (bin: cangling-auth)\nSQLite WAL · OIDC/OAuth2.1 端点 · LDAP 联合 · 内嵌 Web 控制台"]
  end
  CORE --> SDK
  CORE --> SRV
```

- **`auth-core`**：零 I/O 核心库。封装 OAuth 2.1 / OIDC 标准请求与响应模型、RFC 6749 错误码、RFC 7636 PKCE `S256` 常量时间校验、OIDC `at_hash` 计算，以及纯 Rust 实现的 **RSA-2048 (`RS256`) 与 ECDSA P-256 (`ES256`)** JWS 签发、验签与 RFC 7517 JWK 导出。
- **`auth-sdk`**：供苍灵微服务（`cangling-catalog`、`cangling-broker`、`cangling-data`、`cangling-client` 等）直接引入的轻量级客户端 SDK，支持自动拉取 Discovery 与 JWKS 公钥缓存离线验签、未知 `kid` 自动热刷新、M2M `client_credentials` 令牌获取、RFC 7662 自省与 RFC 7591 动态客户端注册。
- **`auth-server`**：单一可执行二进制 `cangling-auth`，内嵌 SQLite 迁移脚本与完整 Web 界面（托管 SSO 登录页、OAuth 2.1 授权同意页、交互式 PKCE 调试沙箱、个人中心、管理员控制台）。

---

## 2. OAuth 2.1 与 OIDC 安全铁律

1. **淘汰不安全授权模式（OAuth 2.1 §4）**：
   - 严禁 Implicit 模式（拒绝 `response_type=token` / `id_token`）与 Resource Owner Password Credentials（拒绝 `grant_type=password`）。
   - 授权端点仅接受 `response_type=code`。
2. **强制 PKCE `S256`（OAuth 2.1 §4.1.1 / RFC 7636）**：
   - 所有授权码请求必须携带 `code_challenge` 且 `code_challenge_method=S256`（拒绝 `plain` 或缺失 PKCE）。
   - `code_verifier` 长度严格限制在 `43..=128` 字节且字符集符合 `[A-Za-z0-9-._~]`，使用常量时间比对 `BASE64URL(SHA256(verifier))`。
3. **精确 `redirect_uri` 匹配（OAuth 2.1 §4.1.3）**：
   - 严禁通配符或前缀模糊匹配；回调地址必须与客户端注册列表逐字节完全一致，且仅允许 `https://`、本地回环（`http://localhost` / `http://127.0.0.1` / `http://[::1]`）或原生桌面自定义 URI Scheme。
4. **授权码单次消费与重放连带吊销（OAuth 2.1 §4.1.2）**：
   - 授权码有效期默认 `120s`，仅允许兑换一次；若检测到已消费的授权码被二次重放，立即吊销该授权码此前签发出的全部 Refresh Token 家族与 Access Token (`jti`)。
5. **Refresh Token 轮换与家族重放检测（Refresh Token Rotation）**：
   - 每次 `grant_type=refresh_token` 均签发新 Refresh Token 并将旧令牌标记为 `rotated_at`；若已轮换的旧 Refresh Token 再次被提交，判定为令牌泄露，立即整族吊销（`family_id` 下所有令牌全部失效）并写入安全审计日志。
6. **无感签名密钥轮换（JWKS Zero-Downtime Rotation）**：
   - 数据库维护 `ACTIVE`（当前签发 + 验签）、`RETIRED`（停止新签发、保留在 `/oauth2/jwks` 供存量令牌验签直至过期）与 `REVOKED`（立即从 JWKS 移除）三态密钥生命周期。

---

## 3. SQLite 表结构规范（统一 `ca_` 前缀）

所有表统一使用 `ca_` 前缀，索引统一使用 `idx_ca_` 前缀，运行于 `PRAGMA journal_mode = WAL` 与 `PRAGMA foreign_keys = ON`：

| 表名 | 核心职责 |
| :--- | :--- |
| `ca_organizations` | 组织/租户定义（`id`, `slug`, `name`, `description`） |
| `ca_users` | 本地与 LDAP 同步用户（`id` 作为 OIDC `sub`、`username`, `email`, `password_hash`, `auth_source`, `ldap_dn`, `org_id`, `status`） |
| `ca_roles` / `ca_user_roles` | 角色定义（`admin`, `operator`, `developer`, `viewer` 等）与用户多角色绑定 |
| `ca_scopes` | OIDC 标准 Scope 与苍灵业务 Scope（`openid`, `profile`, `email`, `roles`, `org`, `offline_access`, `catalog:*` 等） |
| `ca_signing_keys` | `RS256` / `ES256` 密钥对（`kid`, `alg`, `status`, `private_pem`, `public_jwk_json`） |
| `ca_oauth_clients` | OAuth 2.1 客户端（`client_id`, `client_secret_hash`, `client_type` public/confidential, `redirect_uris_json`, `post_logout_redirect_uris_json`, `grant_types_json`, `allowed_scopes`, `require_pkce`, `skip_consent`） |
| `ca_user_consents` | 用户对第三方客户端的已授权 Scope 记录 |
| `ca_sso_sessions` | 浏览器端 SSO 会话（HttpOnly Cookie 令牌哈希、`auth_time`、IP、UA、过期时间） |
| `ca_auth_codes` | 短期单次授权码（绑定 `code_challenge`, `nonce`, `redirect_uri`, `auth_time`, `consumed_at`, `issued_family_id`, `issued_access_jti`） |
| `ca_refresh_tokens` | Refresh Token 轮换链（`token_hash`, `family_id`, `parent_id`, `access_jti`, `rotated_at`, `revoked_at`） |
| `ca_revoked_tokens` | 主动吊销或重放触发吊销的 JWT `jti` 黑名单（供 `/oauth2/introspect` 与 `/oauth2/userinfo` 实时拦截） |
| `ca_dcr_tokens` | RFC 7591 动态客户端注册初始访问令牌（Initial Access Token 哈希、剩余配额、过期时间） |
| `ca_system_settings` | 系统运行时热配置（LDAP 联合配置、DCR 开放策略、Token TTL 参数） |
| `ca_audit_logs` | 安全审计流水（登录、授权、令牌签发、重放拦截、DCR 注册、密钥轮换、LDAP 同步） |
