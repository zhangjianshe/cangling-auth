# AGENTS.md — Cangling Auth 工程与安全规范

1. **协议合规红线**：
   - 严格遵循 **OAuth 2.1** 与 **OpenID Connect Core 1.0**：授权码流程默认强制 `PKCE (S256)`，禁止 `Implicit` 与 `ROPC (password)` 模式，`redirect_uri` 必须精确匹配。
   - 授权码单次消费与 Refresh Token 家族轮换重放检测不得绕过或弱化。
2. **数据库命名与演进规范**：
   - 持久化层采用 SQLite（开启 `WAL`、`foreign_keys = ON`），所有表必须以 **`ca_` 开头**，显式索引以 **`idx_ca_` 开头**，迁移记录表统一命名为 **`ca_schema_migrations`**。
3. **密码学与密钥安全**：
   - 本地用户密码与 Confidential Client Secret 必须采用 **Argon2id** 或 **SHA-256 随机高熵令牌哈希** 存储，严禁明文落盘用户密码或会话/刷新令牌。
   - 禁止硬编码生产密钥、LDAP 管理密码或管理员口令，统一通过环境变量注入。
