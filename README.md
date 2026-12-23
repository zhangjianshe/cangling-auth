# cangling-auth

**苍灵统一身份认证与授权中心（Cangling Unified OIDC 1.0 & OAuth 2.1 Server）** —— 基于 **Rust + Axum + SQLite (WAL)** 构建的单二进制身份服务，内嵌托管单点登录页、OAuth 2.1 授权同意页、交互式 PKCE 沙箱、个人中心与管理员 Web 控制台。

---

## 核心特性

- **严格遵循 OAuth 2.1 与 OpenID Connect Core 1.0**：
  - 仅允许 `response_type=code`，默认强制 **PKCE (`S256`)**，淘汰不安全的 `Implicit` 与 `ROPC (password)` 模式。
  - 严格精确匹配 `redirect_uri`（支持 `https://`、本地回环 `localhost` / `127.0.0.1` / `[::1]` 及桌面/移动端自定义 URI Scheme）。
  - **单次授权码重放连带熔断**：已消费的授权码若被二次重放，立即连带吊销其先前签发的全部 Access Token (`jti`) 与 Refresh Token 家族。
  - **Refresh Token 轮换与家族重放检测**：每次刷新自动轮换令牌；若检测到旧刷新令牌重放，立即整族吊销并记录安全审计事件。
- **完整扩展协议端点**：
  - OIDC Discovery 1.0 (`/.well-known/openid-configuration`) & RFC 8414 (`/.well-known/oauth-authorization-server`)
  - RFC 7517 JWKS (`/oauth2/jwks`)：支持 **RS256 (RSA-2048)** 与 **ES256 (ECDSA P-256)** 及三态无感密钥轮换（`active` → `retired` → `revoked`）
  - OAuth 2.1 授权与令牌端点 (`/oauth2/authorize`, `/oauth2/token`)：支持 `authorization_code`、`refresh_token`、`client_credentials`
  - OIDC UserInfo (`/oauth2/userinfo`)
  - RFC 7662 Token 自省 (`/oauth2/introspect`) & RFC 7009 Token 吊销 (`/oauth2/revoke`)
  - RFC 7591 动态客户端注册 (`/oauth2/register`)：支持 `Initial Access Token` 配额准入或内网开放自注册
  - OIDC RP-Initiated Logout 1.0 (`/oauth2/logout`)
- **双模身份源**：
  - 本地 SQLite 用户、组织/租户 (`org`)、RBAC 角色 (`roles`)，密码采用 **Argon2id** 哈希。
  - 纯 Rust 异步 **LDAPv3 / LDAPS** 联合认证，支持自动 JIT 建号同步与 `memberOf` 管理员组映射。
- **开箱即用 Rust SDK (`crates/auth-sdk`)**：
  - 供 `cangling-catalog`、`cangling-broker`、`cangling-data`、`cangling-client` 等服务直接复用的 OIDC 自动发现、JWKS 缓存离线验签、PKCE 构建与 M2M 客户端库。

---

## 快速启动

```bash
cargo run --release -p auth-server -- \
  --listen-addr 0.0.0.0:7608 \
  --db-path ./data/cangling-auth.db \
  --issuer-url http://127.0.0.1:7608 \
  --admin-username admin \
  --admin-password "CanglingAuth2026!"
```

启动后访问 `http://127.0.0.1:7608/` 即可进入管理控制台或使用内嵌的 **PKCE 协议沙箱** 一键验证完整 OAuth 2.1 流程。

---

## 环境变量参考

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `AUTH_LISTEN_ADDR` | `0.0.0.0:7608` | HTTP 监听地址 |
| `AUTH_DB_PATH` | `./data/cangling-auth.db` | SQLite 数据库文件路径（自动开启 WAL 模式） |
| `AUTH_ISSUER_URL` | `http://127.0.0.1:7608` | 对外公开的 OIDC `issuer` 基准 URL |
| `AUTH_ADMIN_USERNAME` | `admin` | 首次启动初始化的管理员账号 |
| `AUTH_ADMIN_PASSWORD` | `CanglingAuth2026!` | 首次启动初始化的管理员密码 |
| `AUTH_ADMIN_TOKEN` | _(可选)_ | 自动化运维静态 Bearer 管理令牌 |
| `AUTH_DEFAULT_SIGNING_ALG` | `RS256` | 初始签名密钥算法（`RS256` 或 `ES256`） |
| `AUTH_LDAP_URL` | _(可选)_ | 预置 LDAP/LDAPS 地址（亦可在 Web 控制台热配置） |
