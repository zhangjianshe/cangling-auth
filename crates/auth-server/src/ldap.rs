use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use auth_core::AuthError;
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;

const LDAP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LDAP_FRAME_BYTES: usize = 1024 * 1024;
pub const DEFAULT_SEARCH_PATTERN: &str = "(&(objectClass=inetOrgPerson)(|(uid={0})(mail={0})))";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    /// e.g. `ldaps://ldap.cangling.cn:636` or `ldap://ldap.cangling.cn:389`
    #[serde(default)]
    pub url: String,
    /// e.g. `dc=cangling,dc=cn`
    #[serde(default)]
    pub base_dn: String,
    /// e.g. `(&(objectClass=inetOrgPerson)(|(uid={0})(mail={0})))`
    #[serde(default = "default_search_pattern")]
    pub search_pattern: String,
    /// Optional manager bind DN
    #[serde(default)]
    pub manager_dn: String,
    /// Optional manager password (never returned in GET responses)
    #[serde(default)]
    pub manager_password: String,
    /// Default role granted on JIT user provisioning (`viewer`, `developer`, `operator`, or `admin`)
    #[serde(default = "default_ldap_role")]
    pub default_role: String,
    /// Optional LDAP group DN (`memberOf` match) that automatically grants the `admin` role
    #[serde(default)]
    pub admin_group_dn: String,
    /// Default organization ID assigned to JIT-provisioned LDAP accounts
    #[serde(default = "default_org_id")]
    pub default_org_id: String,
    /// Optional parent OU DN for newly created LDAP accounts (e.g. `ou=users,dc=cangling,dc=cn`)
    #[serde(default)]
    pub user_ou_dn: String,
    /// Optional RDN attribute for newly created LDAP accounts (`cn` or `uid`; auto-detected if empty)
    #[serde(default)]
    pub user_rdn_attr: String,
    /// Skip TLS server certificate chain verification for self-signed intranet Step-CA LDAPS
    #[serde(default)]
    pub skip_tls_verify: bool,
}

fn default_search_pattern() -> String {
    DEFAULT_SEARCH_PATTERN.to_string()
}

fn default_ldap_role() -> String {
    "viewer".to_string()
}

fn default_org_id() -> String {
    "org-cangling".to_string()
}

impl Default for LdapAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            base_dn: String::new(),
            search_pattern: default_search_pattern(),
            manager_dn: String::new(),
            manager_password: String::new(),
            default_role: default_ldap_role(),
            admin_group_dn: String::new(),
            default_org_id: default_org_id(),
            user_ou_dn: String::new(),
            user_rdn_attr: String::new(),
            skip_tls_verify: false,
        }
    }
}

impl LdapAuthConfig {
    pub fn from_env_if_present() -> Option<Self> {
        let url = std::env::var("AUTH_LDAP_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let base_dn = std::env::var("AUTH_LDAP_BASE_DN")
            .unwrap_or_default()
            .trim()
            .to_string();
        let search_pattern = std::env::var("AUTH_LDAP_SEARCH_PATTERN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_search_pattern);
        let manager_dn = std::env::var("AUTH_LDAP_MANAGER_DN")
            .unwrap_or_default()
            .trim()
            .to_string();
        let manager_password = std::env::var("AUTH_LDAP_MANAGER_PASSWORD").unwrap_or_default();
        let default_role = std::env::var("AUTH_LDAP_DEFAULT_ROLE")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_ldap_role);
        let admin_group_dn = std::env::var("AUTH_LDAP_ADMIN_GROUP_DN")
            .unwrap_or_default()
            .trim()
            .to_string();
        let org_id = std::env::var("AUTH_LDAP_DEFAULT_ORG_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_org_id);
        let user_ou_dn = std::env::var("AUTH_LDAP_USER_OU_DN")
            .unwrap_or_default()
            .trim()
            .to_string();
        let user_rdn_attr = std::env::var("AUTH_LDAP_USER_RDN_ATTR")
            .unwrap_or_default()
            .trim()
            .to_string();
        let enabled = std::env::var("AUTH_LDAP_ENABLED")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
            .unwrap_or(true);
        let skip_tls_verify = std::env::var("AUTH_LDAP_SKIP_TLS_VERIFY")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        Some(Self {
            enabled,
            url,
            base_dn,
            search_pattern,
            manager_dn,
            manager_password,
            default_role,
            admin_group_dn,
            default_org_id: org_id,
            user_ou_dn,
            user_rdn_attr,
            skip_tls_verify,
        })
    }

    pub fn validate(&self) -> Result<(), AuthError> {
        if !self.enabled && self.url.trim().is_empty() {
            return Ok(());
        }
        let parsed = parse_ldap_endpoint(&self.url)?;
        if parsed.host.is_empty() {
            return Err(AuthError::InvalidRequest("LDAP 服务主机名不能为空".into()));
        }
        if self.enabled && self.base_dn.trim().is_empty() {
            return Err(AuthError::InvalidRequest(
                "启用 LDAP 时必须填写基础 DN (Base DN)，例如 dc=cangling,dc=cn".into(),
            ));
        }
        let pat = if self.search_pattern.trim().is_empty() {
            DEFAULT_SEARCH_PATTERN
        } else {
            self.search_pattern.trim()
        };
        if !pat.contains("{0}") {
            return Err(AuthError::InvalidRequest(
                "过滤用户规则必须包含 {0} 占位符（如 (&(objectClass=inetOrgPerson)(|(uid={0})(mail={0})))）"
                    .into(),
            ));
        }
        if !self.user_rdn_attr.trim().is_empty()
            && !matches!(
                self.user_rdn_attr.trim().to_ascii_lowercase().as_str(),
                "cn" | "uid"
            )
        {
            return Err(AuthError::InvalidRequest(
                "新建 LDAP 账号 RDN 属性仅支持 cn 或 uid（留空自动探测）".into(),
            ));
        }
        let probe_filter = pat.replace("{0}", "probe_user");
        compile_ldap_filter(&probe_filter)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LdapAuthPublicView {
    pub enabled: bool,
    pub url: String,
    pub base_dn: String,
    pub search_pattern: String,
    pub manager_dn: String,
    pub has_manager_password: bool,
    pub default_role: String,
    pub admin_group_dn: String,
    pub default_org_id: String,
    pub user_ou_dn: String,
    pub user_rdn_attr: String,
    pub skip_tls_verify: bool,
}

impl From<&LdapAuthConfig> for LdapAuthPublicView {
    fn from(cfg: &LdapAuthConfig) -> Self {
        Self {
            enabled: cfg.enabled,
            url: cfg.url.clone(),
            base_dn: cfg.base_dn.clone(),
            search_pattern: if cfg.search_pattern.trim().is_empty() {
                default_search_pattern()
            } else {
                cfg.search_pattern.clone()
            },
            manager_dn: cfg.manager_dn.clone(),
            has_manager_password: !cfg.manager_password.is_empty(),
            default_role: cfg.default_role.clone(),
            admin_group_dn: cfg.admin_group_dn.clone(),
            default_org_id: cfg.default_org_id.clone(),
            user_ou_dn: cfg.user_ou_dn.clone(),
            user_rdn_attr: cfg.user_rdn_attr.clone(),
            skip_tls_verify: cfg.skip_tls_verify,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LdapTestResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub endpoint: String,
    pub tls: bool,
    pub naming_contexts: Vec<String>,
    pub ldap_versions: Vec<String>,
    pub vendor_name: Option<String>,
    pub manager_bind_ok: Option<bool>,
    pub matched_user_dn: Option<String>,
    pub matched_uid: Option<String>,
    pub matched_display_name: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct LdapAuthenticatedUser {
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub dn: String,
    pub member_of: Vec<String>,
    pub is_admin_group: bool,
}

#[derive(Debug, Clone)]
pub struct LdapOrganizationalUnit {
    pub dn: String,
    pub ou: String,
    pub description: Option<String>,
    pub parent_dn: String,
}

#[derive(Debug, Clone)]
pub struct LdapDirectorySnapshot {
    pub users_root_dn: String,
    pub ous: Vec<LdapOrganizationalUnit>,
    pub users: Vec<LdapAuthenticatedUser>,
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone)]
struct LdapEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
}

fn parse_ldap_endpoint(raw_url: &str) -> Result<LdapEndpoint, AuthError> {
    let trimmed = raw_url.trim();
    let (use_tls, rest, default_port) = if let Some(r) = trimmed.strip_prefix("ldaps://") {
        (true, r, 636_u16)
    } else if let Some(r) = trimmed.strip_prefix("ldap://") {
        (false, r, 389_u16)
    } else {
        return Err(AuthError::InvalidRequest(
            "LDAP URL 须以 ldap:// 或 ldaps:// 开头（如 ldaps://ldap.cangling.cn:636）".into(),
        ));
    };
    let authority = rest.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return Err(AuthError::InvalidRequest("LDAP URL 缺少主机地址".into()));
    }
    let (host, port) = if let Some(bracket_end) = authority.find(']') {
        let ipv6_host = authority
            .get(1..bracket_end)
            .unwrap_or("")
            .trim()
            .to_string();
        let after = authority.get(bracket_end + 1..).unwrap_or("");
        let p = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| AuthError::InvalidRequest("LDAP 端口号不合法".into()))?
        } else {
            default_port
        };
        (ipv6_host, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| AuthError::InvalidRequest("LDAP 端口号不合法".into()))?;
        (h.trim().to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err(AuthError::InvalidRequest("LDAP 主机名或端口不合法".into()));
    }
    Ok(LdapEndpoint {
        use_tls,
        host,
        port,
    })
}

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

struct LdapClient {
    stream: Box<dyn AsyncReadWrite>,
    next_msg_id: i32,
}

impl LdapClient {
    async fn connect(ep: &LdapEndpoint, skip_tls_verify: bool) -> Result<Self, AuthError> {
        let addr = format!("{}:{}", ep.host, ep.port);
        let tcp = timeout(LDAP_IO_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| AuthError::Internal(format!("连接 LDAP 服务器 {addr} 超时 (5s)")))?
            .map_err(|e| AuthError::Internal(format!("无法连接 LDAP 服务器 {addr}: {e}")))?;
        let _ = tcp.set_nodelay(true);

        if !ep.use_tls {
            return Ok(Self {
                stream: Box::new(tcp),
                next_msg_id: 1,
            });
        }

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = if skip_tls_verify {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| AuthError::Internal(format!("初始化 LDAPS TLS 配置失败: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| AuthError::Internal(format!("初始化 LDAPS TLS 配置失败: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };

        let server_name = ServerName::try_from(ep.host.clone())
            .map_err(|_| AuthError::InvalidRequest(format!("无效的 LDAPS 主机名: {}", ep.host)))?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let tls_stream = timeout(LDAP_IO_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| AuthError::Internal(format!("LDAPS TLS 握手超时 ({addr})")))?
            .map_err(|e| {
                AuthError::Internal(format!(
                    "LDAPS TLS 证书握手失败 ({addr}): {e}（若使用自签名证书可勾选跳过证书校验）"
                ))
            })?;

        Ok(Self {
            stream: Box::new(tls_stream),
            next_msg_id: 1,
        })
    }

    fn alloc_msg_id(&mut self) -> i32 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1).max(1);
        id
    }

    async fn send_op(&mut self, msg_id: i32, protocol_op: Vec<u8>) -> Result<(), AuthError> {
        let mut body = encode_ber_int(msg_id);
        body.extend_from_slice(&protocol_op);
        let frame = encode_ber_tlv(0x30, &body);
        timeout(LDAP_IO_TIMEOUT, self.stream.write_all(&frame))
            .await
            .map_err(|_| AuthError::Internal("发送 LDAP 请求超时".into()))?
            .map_err(|e| AuthError::Internal(format!("发送 LDAP 请求失败: {e}")))?;
        timeout(LDAP_IO_TIMEOUT, self.stream.flush())
            .await
            .map_err(|_| AuthError::Internal("刷新 LDAP 请求超时".into()))?
            .map_err(|e| AuthError::Internal(format!("刷新 LDAP 请求失败: {e}")))?;
        Ok(())
    }

    async fn recv_message(&mut self) -> Result<(i32, u8, Vec<u8>), AuthError> {
        let mut tag_buf = [0_u8; 1];
        timeout(LDAP_IO_TIMEOUT, self.stream.read_exact(&mut tag_buf))
            .await
            .map_err(|_| AuthError::Internal("读取 LDAP 响应超时 (5s)".into()))?
            .map_err(|e| AuthError::Internal(format!("读取 LDAP 响应失败: {e}")))?;
        if tag_buf[0] != 0x30 {
            return Err(AuthError::Internal(format!(
                "收到非法的 LDAP ASN.1 帧头: 0x{:02x}",
                tag_buf[0]
            )));
        }

        let len = self.read_ber_length().await?;
        if len > MAX_LDAP_FRAME_BYTES {
            return Err(AuthError::Internal(format!(
                "LDAP 响应帧超过上限 ({len} bytes)"
            )));
        }
        let mut payload = vec![0_u8; len];
        timeout(LDAP_IO_TIMEOUT, self.stream.read_exact(&mut payload))
            .await
            .map_err(|_| AuthError::Internal("读取 LDAP 响应负载超时".into()))?
            .map_err(|e| AuthError::Internal(format!("读取 LDAP 响应负载失败: {e}")))?;

        let (msg_id_tag, msg_id_bytes, rest) = parse_ber_tlv(&payload)?;
        if msg_id_tag != 0x02 {
            return Err(AuthError::Internal("LDAP MessageID 类型错误".into()));
        }
        let msg_id = decode_ber_int(msg_id_bytes)?;
        let (op_tag, op_bytes, _) = parse_ber_tlv(rest)?;
        Ok((msg_id, op_tag, op_bytes.to_vec()))
    }

    async fn read_ber_length(&mut self) -> Result<usize, AuthError> {
        let mut first = [0_u8; 1];
        timeout(LDAP_IO_TIMEOUT, self.stream.read_exact(&mut first))
            .await
            .map_err(|_| AuthError::Internal("读取 LDAP 长度字段超时".into()))?
            .map_err(|e| AuthError::Internal(format!("读取 LDAP 长度字段失败: {e}")))?;
        let b = first[0];
        if (b & 0x80) == 0 {
            return Ok(usize::from(b));
        }
        let num_bytes = usize::from(b & 0x7f);
        if num_bytes == 0 || num_bytes > 4 {
            return Err(AuthError::Internal(format!(
                "不支持的 LDAP BER 长度字节数: {num_bytes}"
            )));
        }
        let mut buf = [0_u8; 4];
        timeout(
            LDAP_IO_TIMEOUT,
            self.stream.read_exact(&mut buf[..num_bytes]),
        )
        .await
        .map_err(|_| AuthError::Internal("读取 LDAP 扩展长度超时".into()))?
        .map_err(|e| AuthError::Internal(format!("读取 LDAP 扩展长度失败: {e}")))?;
        let mut len = 0_usize;
        for &byte in &buf[..num_bytes] {
            len = (len << 8) | usize::from(byte);
        }
        Ok(len)
    }

    async fn simple_bind(&mut self, bind_dn: &str, password: &str) -> Result<i32, AuthError> {
        let msg_id = self.alloc_msg_id();
        let mut req = encode_ber_int(3);
        req.extend_from_slice(&encode_ber_octet_str(bind_dn.as_bytes()));
        req.extend_from_slice(&encode_ber_tlv(0x80, password.as_bytes()));
        let bind_op = encode_ber_tlv(0x60, &req);
        self.send_op(msg_id, bind_op).await?;

        loop {
            let (rid, op_tag, op_bytes) = self.recv_message().await?;
            if rid != msg_id {
                continue;
            }
            if op_tag != 0x61 {
                return Err(AuthError::Internal(format!(
                    "预期 LDAP BindResponse (0x61)，实际收到 0x{op_tag:02x}"
                )));
            }
            let (result_code, _diag) = parse_ldap_result(&op_bytes)?;
            return Ok(result_code);
        }
    }

    async fn search(
        &mut self,
        base_dn: &str,
        scope: i32,
        size_limit: i32,
        filter_ber: &[u8],
        attributes: &[&str],
    ) -> Result<Vec<LdapSearchEntry>, AuthError> {
        self.search_with_limits(base_dn, scope, size_limit, 5, filter_ber, attributes)
            .await
    }

    async fn search_with_limits(
        &mut self,
        base_dn: &str,
        scope: i32,
        size_limit: i32,
        time_limit_secs: i32,
        filter_ber: &[u8],
        attributes: &[&str],
    ) -> Result<Vec<LdapSearchEntry>, AuthError> {
        let msg_id = self.alloc_msg_id();
        let mut req = Vec::new();
        req.extend_from_slice(&encode_ber_octet_str(base_dn.as_bytes()));
        req.extend_from_slice(&encode_ber_enum(scope));
        req.extend_from_slice(&encode_ber_enum(0));
        req.extend_from_slice(&encode_ber_int(size_limit));
        req.extend_from_slice(&encode_ber_int(time_limit_secs));
        req.extend_from_slice(&encode_ber_bool(false));
        req.extend_from_slice(filter_ber);
        let mut attr_seq = Vec::new();
        for attr in attributes {
            attr_seq.extend_from_slice(&encode_ber_octet_str(attr.as_bytes()));
        }
        req.extend_from_slice(&encode_ber_tlv(0x30, &attr_seq));

        let search_op = encode_ber_tlv(0x63, &req);
        self.send_op(msg_id, search_op).await?;

        let mut entries = Vec::new();
        loop {
            let (rid, op_tag, op_bytes) = self.recv_message().await?;
            if rid != msg_id {
                continue;
            }
            match op_tag {
                0x64 => entries.push(parse_search_entry(&op_bytes)?),
                0x73 => {}
                0x65 => {
                    let (code, diag) = parse_ldap_result(&op_bytes)?;
                    if code != 0 && code != 4 {
                        return Err(AuthError::Internal(format!(
                            "LDAP 检索失败 (code={code}): {diag}"
                        )));
                    }
                    break;
                }
                other => {
                    return Err(AuthError::Internal(format!(
                        "未知的 LDAP 检索响应类型: 0x{other:02x}"
                    )));
                }
            }
        }
        Ok(entries)
    }

    async fn entry_exists(&mut self, dn: &str) -> Result<bool, AuthError> {
        let filter_ber = compile_ldap_filter("(objectClass=*)")?;
        let msg_id = self.alloc_msg_id();
        let mut req = Vec::new();
        req.extend_from_slice(&encode_ber_octet_str(dn.as_bytes()));
        req.extend_from_slice(&encode_ber_enum(0)); // baseObject
        req.extend_from_slice(&encode_ber_enum(0));
        req.extend_from_slice(&encode_ber_int(1));
        req.extend_from_slice(&encode_ber_int(5));
        req.extend_from_slice(&encode_ber_bool(true)); // typesOnly
        req.extend_from_slice(&filter_ber);
        req.extend_from_slice(&encode_ber_tlv(0x30, &encode_ber_octet_str(b"1.1")));

        let search_op = encode_ber_tlv(0x63, &req);
        self.send_op(msg_id, search_op).await?;

        let mut found = false;
        loop {
            let (rid, op_tag, op_bytes) = self.recv_message().await?;
            if rid != msg_id {
                continue;
            }
            match op_tag {
                0x64 => found = true,
                0x73 => {}
                0x65 => {
                    let (code, _diag) = parse_ldap_result(&op_bytes)?;
                    return Ok(code == 0 && found);
                }
                _ => return Ok(false),
            }
        }
    }

    /// RFC 4511 Section 4.7 `AddRequest` (`0x68` -> `0x69`)
    async fn add_entry(&mut self, dn: &str, attrs: &[(&str, &[&str])]) -> Result<(), AuthError> {
        let msg_id = self.alloc_msg_id();
        let mut attr_list = Vec::new();
        for (attr_type, values) in attrs {
            let non_empty: Vec<&str> = values.iter().copied().filter(|v| !v.is_empty()).collect();
            if non_empty.is_empty() {
                continue;
            }
            let mut vals_set = Vec::new();
            for v in non_empty {
                vals_set.extend_from_slice(&encode_ber_octet_str(v.as_bytes()));
            }
            let mut partial = encode_ber_octet_str(attr_type.as_bytes());
            partial.extend_from_slice(&encode_ber_tlv(0x31, &vals_set));
            attr_list.extend_from_slice(&encode_ber_tlv(0x30, &partial));
        }

        let mut req = encode_ber_octet_str(dn.as_bytes());
        req.extend_from_slice(&encode_ber_tlv(0x30, &attr_list));
        let add_op = encode_ber_tlv(0x68, &req);
        self.send_op(msg_id, add_op).await?;

        loop {
            let (rid, op_tag, op_bytes) = self.recv_message().await?;
            if rid != msg_id {
                continue;
            }
            if op_tag != 0x69 {
                return Err(AuthError::Internal(format!(
                    "预期 LDAP AddResponse (0x69)，实际收到 0x{op_tag:02x}"
                )));
            }
            let (code, diag) = parse_ldap_result(&op_bytes)?;
            return match code {
                0 => Ok(()),
                68 => Err(AuthError::Conflict(format!(
                    "LDAP 目录中已存在该账号条目 ({dn})"
                ))),
                32 => Err(AuthError::InvalidRequest(format!(
                    "LDAP 父级目录节点不存在，无法创建 {dn} ({diag})"
                ))),
                50 => Err(AuthError::AccessDenied(format!(
                    "LDAP 管理绑定账号无写入权限 (code=50): {diag}"
                ))),
                _ => Err(AuthError::Internal(format!(
                    "LDAP 创建账号条目失败 (code={code}): {diag}"
                ))),
            };
        }
    }

    /// RFC 4511 Section 4.6 `ModifyRequest` (`0x66` -> `0x67`)
    /// `operation`: `0` = add, `1` = delete, `2` = replace
    async fn modify_entry(
        &mut self,
        dn: &str,
        changes: &[(i32, &str, &[&str])],
    ) -> Result<(), AuthError> {
        if changes.is_empty() {
            return Ok(());
        }
        let msg_id = self.alloc_msg_id();
        let mut changes_seq = Vec::new();
        for (op, attr_type, values) in changes {
            let mut vals_set = Vec::new();
            for v in *values {
                if !v.is_empty() {
                    vals_set.extend_from_slice(&encode_ber_octet_str(v.as_bytes()));
                }
            }
            let mut partial = encode_ber_octet_str(attr_type.as_bytes());
            partial.extend_from_slice(&encode_ber_tlv(0x31, &vals_set));
            let mut change_item = encode_ber_enum(*op);
            change_item.extend_from_slice(&encode_ber_tlv(0x30, &partial));
            changes_seq.extend_from_slice(&encode_ber_tlv(0x30, &change_item));
        }

        let mut req = encode_ber_octet_str(dn.as_bytes());
        req.extend_from_slice(&encode_ber_tlv(0x30, &changes_seq));
        let mod_op = encode_ber_tlv(0x66, &req);
        self.send_op(msg_id, mod_op).await?;

        loop {
            let (rid, op_tag, op_bytes) = self.recv_message().await?;
            if rid != msg_id {
                continue;
            }
            if op_tag != 0x67 {
                return Err(AuthError::Internal(format!(
                    "预期 LDAP ModifyResponse (0x67)，实际收到 0x{op_tag:02x}"
                )));
            }
            let (code, diag) = parse_ldap_result(&op_bytes)?;
            return match code {
                0 => Ok(()),
                32 => Err(AuthError::NotFound(format!(
                    "上游 LDAP 目录中未找到条目 {dn}"
                ))),
                50 => Err(AuthError::AccessDenied(format!(
                    "LDAP 管理绑定账号无修改权限 (code=50): {diag}"
                ))),
                _ => Err(AuthError::Internal(format!(
                    "LDAP 修改条目失败 (code={code}): {diag}"
                ))),
            };
        }
    }

    /// RFC 4511 Section 4.8 `DelRequest` (`0x4a` -> `0x6b`)
    async fn delete_entry(&mut self, dn: &str) -> Result<(), AuthError> {
        let msg_id = self.alloc_msg_id();
        let del_op = encode_ber_tlv(0x4a, dn.as_bytes());
        self.send_op(msg_id, del_op).await?;

        loop {
            let (rid, op_tag, op_bytes) = self.recv_message().await?;
            if rid != msg_id {
                continue;
            }
            if op_tag != 0x6b {
                return Err(AuthError::Internal(format!(
                    "预期 LDAP DelResponse (0x6b)，实际收到 0x{op_tag:02x}"
                )));
            }
            let (code, diag) = parse_ldap_result(&op_bytes)?;
            return match code {
                0 | 32 => Ok(()),
                66 => Err(AuthError::Conflict(format!(
                    "上游 LDAP 目录节点非空（仍包含人员或下级子目录），请先迁移或清理下级条目: {dn} ({diag})"
                ))),
                50 => Err(AuthError::AccessDenied(format!(
                    "LDAP 管理绑定账号无删除权限 (code=50): {diag}"
                ))),
                _ => Err(AuthError::Internal(format!(
                    "LDAP 删除条目失败 (code={code}): {diag}"
                ))),
            };
        }
    }

    /// RFC 4511 Section 4.9 `ModifyDNRequest` (`0x6c` -> `0x6d`) to move an entry to a new parent OU (`newSuperior [0]`).
    async fn modify_dn_superior(
        &mut self,
        dn: &str,
        new_superior_dn: &str,
    ) -> Result<String, AuthError> {
        let Some((rdn, cur_parent)) = split_ldap_dn_parent(dn) else {
            return Err(AuthError::InvalidRequest(format!(
                "无效的 LDAP 条目 DN: {dn}"
            )));
        };
        let target_sup = new_superior_dn.trim();
        if cur_parent.eq_ignore_ascii_case(target_sup) {
            return Ok(dn.to_string());
        }

        let msg_id = self.alloc_msg_id();
        let mut req = encode_ber_octet_str(dn.as_bytes());
        req.extend_from_slice(&encode_ber_octet_str(rdn.as_bytes()));
        req.extend_from_slice(&encode_ber_bool(true)); // deleteoldrdn = TRUE
        req.extend_from_slice(&encode_ber_tlv(0x80, target_sup.as_bytes())); // newSuperior [0] LDAPDN
        let moddn_op = encode_ber_tlv(0x6c, &req);
        self.send_op(msg_id, moddn_op).await?;

        loop {
            let (rid, op_tag, op_bytes) = self.recv_message().await?;
            if rid != msg_id {
                continue;
            }
            if op_tag != 0x6d {
                return Err(AuthError::Internal(format!(
                    "预期 LDAP ModifyDNResponse (0x6d)，实际收到 0x{op_tag:02x}"
                )));
            }
            let (code, diag) = parse_ldap_result(&op_bytes)?;
            return match code {
                0 => Ok(format!("{rdn},{target_sup}")),
                68 => Err(AuthError::Conflict(format!(
                    "目标 LDAP 组织目录 ({target_sup}) 下已存在同名条目 {rdn}"
                ))),
                32 => Err(AuthError::InvalidRequest(format!(
                    "目标 LDAP 父级目录不存在: {target_sup} ({diag})"
                ))),
                50 => Err(AuthError::AccessDenied(format!(
                    "LDAP 管理绑定账号无移动条目权限 (code=50): {diag}"
                ))),
                _ => Err(AuthError::Internal(format!(
                    "LDAP 移动条目组织目录失败 (code={code}): {diag}"
                ))),
            };
        }
    }

    async fn unbind(mut self) {
        let msg_id = self.alloc_msg_id();
        let unbind_op = encode_ber_tlv(0x42, &[]);
        let _ = self.send_op(msg_id, unbind_op).await;
    }
}

#[derive(Debug, Clone)]
struct LdapSearchEntry {
    dn: String,
    attrs: HashMap<String, Vec<String>>,
}

impl LdapSearchEntry {
    fn first_attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .get(&key.to_ascii_lowercase())
            .and_then(|vals| vals.first())
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

pub async fn test_ldap_connection(
    cfg: &LdapAuthConfig,
    test_username: Option<&str>,
) -> Result<LdapTestResult, AuthError> {
    let ep = parse_ldap_endpoint(&cfg.url)?;
    let pat = if cfg.search_pattern.trim().is_empty() {
        DEFAULT_SEARCH_PATTERN
    } else {
        cfg.search_pattern.trim()
    };
    if !pat.contains("{0}") {
        return Err(AuthError::InvalidRequest(
            "过滤用户规则必须包含 {0} 占位符".into(),
        ));
    }

    let started = Instant::now();
    let mut client = LdapClient::connect(&ep, cfg.skip_tls_verify).await?;

    let root_filter = compile_ldap_filter("(objectClass=*)")?;
    let root_entries = client
        .search(
            "",
            0,
            1,
            &root_filter,
            &["namingContexts", "supportedLDAPVersion", "vendorName"],
        )
        .await
        .unwrap_or_default();

    let mut naming_contexts = Vec::new();
    let mut ldap_versions = Vec::new();
    let mut vendor_name = None;
    if let Some(root) = root_entries.first() {
        if let Some(ncs) = root.attrs.get("namingcontexts") {
            naming_contexts = ncs.clone();
        }
        if let Some(vers) = root.attrs.get("supportedldapversion") {
            ldap_versions = vers.clone();
        }
        vendor_name = root.first_attr("vendorName").map(str::to_string);
    }

    let manager_bind_ok = if !cfg.manager_dn.trim().is_empty() {
        let code = client
            .simple_bind(cfg.manager_dn.trim(), &cfg.manager_password)
            .await?;
        if code != 0 {
            client.unbind().await;
            return Err(AuthError::Unauthorized(format!(
                "管理 DN ({}) 绑定认证失败 (LDAP code={code})",
                cfg.manager_dn.trim()
            )));
        }
        Some(true)
    } else {
        None
    };

    let mut matched_user_dn = None;
    let mut matched_uid = None;
    let mut matched_display_name = None;

    let effective_base = if !cfg.base_dn.trim().is_empty() {
        cfg.base_dn.trim().to_string()
    } else {
        naming_contexts.first().cloned().unwrap_or_default()
    };

    if let Some(probe_user) = test_username.map(str::trim).filter(|s| !s.is_empty()) {
        if effective_base.is_empty() {
            client.unbind().await;
            return Err(AuthError::InvalidRequest(
                "测试检索用户前请填写基础 DN (Base DN)".into(),
            ));
        }
        let escaped = escape_ldap_filter_value(probe_user);
        let filter_str = pat.replace("{0}", &escaped);
        let filter_ber = compile_ldap_filter(&filter_str)?;
        let hits = client
            .search(
                &effective_base,
                2,
                2,
                &filter_ber,
                &["uid", "sAMAccountName", "cn", "displayName", "mail"],
            )
            .await?;
        if let Some(hit) = hits.first() {
            matched_user_dn = Some(hit.dn.clone());
            matched_uid = hit
                .first_attr("uid")
                .or_else(|| hit.first_attr("sAMAccountName"))
                .map(str::to_string);
            matched_display_name = hit
                .first_attr("displayName")
                .or_else(|| hit.first_attr("cn"))
                .map(str::to_string);
        }
    }

    let latency_ms = started.elapsed().as_millis() as u64;
    client.unbind().await;

    let scheme = if ep.use_tls { "LDAPS" } else { "LDAP" };
    let nc_summary = if naming_contexts.is_empty() {
        "未公开 RootDSE namingContexts".to_string()
    } else {
        format!("目录根: {}", naming_contexts.join(" / "))
    };
    let user_summary =
        if let Some(probe_user) = test_username.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(ref dn) = matched_user_dn {
                format!(" · 命中账号 DN: {dn}")
            } else {
                format!(" · 未在 {effective_base} 下检索到账号 '{probe_user}'")
            }
        } else {
            String::new()
        };

    Ok(LdapTestResult {
        ok: true,
        latency_ms,
        endpoint: format!("{}://{}:{}", scheme.to_ascii_lowercase(), ep.host, ep.port),
        tls: ep.use_tls,
        naming_contexts,
        ldap_versions,
        vendor_name,
        manager_bind_ok,
        matched_user_dn,
        matched_uid,
        matched_display_name,
        message: format!("{scheme} 连接成功 ({latency_ms} ms) · {nc_summary}{user_summary}"),
    })
}

pub async fn authenticate_ldap_user(
    cfg: &LdapAuthConfig,
    login_input: &str,
    password: &str,
) -> Result<Option<LdapAuthenticatedUser>, AuthError> {
    let clean_login = login_input.trim();
    if clean_login.is_empty() || password.is_empty() || !cfg.enabled || cfg.url.trim().is_empty() {
        return Ok(None);
    }
    let ep = parse_ldap_endpoint(&cfg.url)?;
    let base_dn = cfg.base_dn.trim();
    if base_dn.is_empty() {
        return Err(AuthError::InvalidRequest("LDAP Base DN 未配置".into()));
    }
    let pat = if cfg.search_pattern.trim().is_empty() {
        DEFAULT_SEARCH_PATTERN
    } else {
        cfg.search_pattern.trim()
    };

    let mut search_client = LdapClient::connect(&ep, cfg.skip_tls_verify).await?;
    if !cfg.manager_dn.trim().is_empty() {
        let code = search_client
            .simple_bind(cfg.manager_dn.trim(), &cfg.manager_password)
            .await?;
        if code != 0 {
            search_client.unbind().await;
            return Err(AuthError::Internal(format!(
                "LDAP 管理账号 ({}) 绑定失败 (code={code})",
                cfg.manager_dn.trim()
            )));
        }
    }

    let escaped = escape_ldap_filter_value(clean_login);
    let filter_str = pat.replace("{0}", &escaped);
    let filter_ber = compile_ldap_filter(&filter_str)?;
    let hits = search_client
        .search(
            base_dn,
            2,
            2,
            &filter_ber,
            &[
                "uid",
                "sAMAccountName",
                "cn",
                "displayName",
                "sn",
                "mail",
                "telephoneNumber",
                "mobile",
                "memberOf",
            ],
        )
        .await?;
    search_client.unbind().await;

    let Some(entry) = hits.first() else {
        return Ok(None);
    };
    if entry.dn.trim().is_empty() {
        return Ok(None);
    }

    let mut bind_client = LdapClient::connect(&ep, cfg.skip_tls_verify).await?;
    let bind_code = bind_client.simple_bind(&entry.dn, password).await?;
    bind_client.unbind().await;
    if bind_code != 0 {
        return Ok(None);
    }

    let fallback_uid = clean_login
        .split('@')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    entry_to_ldap_user(entry, fallback_uid, &cfg.admin_group_dn).map(Some)
}

const LDAP_USER_ATTRS: &[&str] = &[
    "uid",
    "sAMAccountName",
    "cn",
    "displayName",
    "sn",
    "mail",
    "telephoneNumber",
    "mobile",
    "memberOf",
];

fn extract_rdn_value(dn: &str) -> Option<&str> {
    let (first_comp, _) = split_ldap_dn_parent(dn).unwrap_or((dn.trim(), ""));
    let (_attr, val) = first_comp.split_once('=')?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Split an RFC 4514 DN into `(rdn, parent_dn)`, respecting `\,` escapes.
pub fn split_ldap_dn_parent(dn: &str) -> Option<(&str, &str)> {
    let trimmed = dn.trim();
    let bytes = trimmed.as_bytes();
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b',' {
            let rdn = trimmed[..idx].trim();
            let parent = trimmed[idx + 1..].trim();
            if rdn.is_empty() || parent.is_empty() {
                return None;
            }
            return Some((rdn, parent));
        }
    }
    None
}

pub fn dn_component_depth(dn: &str) -> usize {
    let mut count = 0_usize;
    let mut cur = dn.trim();
    while !cur.is_empty() {
        count += 1;
        if let Some((_, parent)) = split_ldap_dn_parent(cur) {
            cur = parent;
        } else {
            break;
        }
    }
    count
}

fn unescape_ldap_dn_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

async fn resolve_users_root_dn_with_client(
    client: &mut LdapClient,
    cfg: &LdapAuthConfig,
) -> String {
    if !cfg.user_ou_dn.trim().is_empty() {
        return cfg.user_ou_dn.trim().to_string();
    }
    let base_dn = cfg.base_dn.trim();
    let ou_users = format!("ou=users,{base_dn}");
    let ou_people = format!("ou=people,{base_dn}");
    if client.entry_exists(&ou_users).await.unwrap_or(false) {
        ou_users
    } else if client.entry_exists(&ou_people).await.unwrap_or(false) {
        ou_people
    } else {
        base_dn.to_string()
    }
}

/// Probe the effective root users container DN (e.g. `ou=users,dc=cangling,dc=cn`).
pub async fn probe_ldap_users_root_dn(cfg: &LdapAuthConfig) -> Result<String, AuthError> {
    let mut client = connect_bound_ldap(cfg, false).await?;
    let root = resolve_users_root_dn_with_client(&mut client, cfg).await;
    client.unbind().await;
    Ok(root)
}

async fn ensure_ou_chain_with_client(
    client: &mut LdapClient,
    base_dn: &str,
    target_ou_dn: &str,
    leaf_description: Option<&str>,
) -> Result<(), AuthError> {
    let target_trimmed = target_ou_dn.trim();
    let base_trimmed = base_dn.trim();
    if target_trimmed.is_empty() || target_trimmed.eq_ignore_ascii_case(base_trimmed) {
        return Ok(());
    }

    // Collect OU chain from target up to base_dn, then reverse (shallowest -> deepest)
    let mut chain: Vec<String> = Vec::new();
    let mut cursor = target_trimmed;
    while !cursor.is_empty() && !cursor.eq_ignore_ascii_case(base_trimmed) {
        chain.push(cursor.to_string());
        if let Some((_, parent)) = split_ldap_dn_parent(cursor) {
            cursor = parent;
        } else {
            break;
        }
    }
    chain.reverse();

    for (idx, anc_dn) in chain.iter().enumerate() {
        let is_leaf = idx + 1 == chain.len();
        let Some((rdn, _)) = split_ldap_dn_parent(anc_dn) else {
            continue;
        };
        let Some((rdn_attr, rdn_raw_val)) = rdn.split_once('=') else {
            continue;
        };
        if !rdn_attr.trim().eq_ignore_ascii_case("ou") {
            continue;
        }
        let ou_val = unescape_ldap_dn_value(rdn_raw_val.trim());
        if client.entry_exists(anc_dn).await.unwrap_or(false) {
            if is_leaf && let Some(desc) = leaf_description.map(str::trim).filter(|s| !s.is_empty())
            {
                let desc_vals = [desc];
                let changes = [(2, "description", &desc_vals[..])];
                let _ = client.modify_entry(anc_dn, &changes).await;
            }
            continue;
        }

        let obj_classes = ["top", "organizationalUnit"];
        let ou_vals = [ou_val.as_str()];
        let desc_vals;
        let mut attrs: Vec<(&str, &[&str])> = vec![("objectClass", &obj_classes), ("ou", &ou_vals)];
        if is_leaf && let Some(desc) = leaf_description.map(str::trim).filter(|s| !s.is_empty()) {
            desc_vals = [desc];
            attrs.push(("description", &desc_vals));
        }
        match client.add_entry(anc_dn, &attrs).await {
            Ok(()) | Err(AuthError::Conflict(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Ensure an `organizationalUnit` (and any intermediate parent OUs under `base_dn`) exists in OpenLDAP.
pub async fn ensure_ldap_organizational_unit(
    cfg: &LdapAuthConfig,
    ou_dn: &str,
    description: Option<&str>,
) -> Result<String, AuthError> {
    let clean_dn = ou_dn.trim();
    if clean_dn.is_empty() {
        return Err(AuthError::InvalidRequest(
            "LDAP 子组织 OU DN 不能为空".into(),
        ));
    }
    let mut client = connect_bound_ldap(cfg, true).await?;
    let res =
        ensure_ou_chain_with_client(&mut client, cfg.base_dn.trim(), clean_dn, description).await;
    client.unbind().await;
    res?;
    Ok(clean_dn.to_string())
}

/// Delete an empty `organizationalUnit` from OpenLDAP.
pub async fn delete_ldap_organizational_unit(
    cfg: &LdapAuthConfig,
    ou_dn: &str,
) -> Result<(), AuthError> {
    let clean_dn = ou_dn.trim();
    if clean_dn.is_empty() {
        return Ok(());
    }
    let mut client = connect_bound_ldap(cfg, true).await?;
    let res = client.delete_entry(clean_dn).await;
    client.unbind().await;
    res
}

fn entry_to_ldap_user(
    entry: &LdapSearchEntry,
    fallback_uid: Option<&str>,
    admin_group_dn: &str,
) -> Result<LdapAuthenticatedUser, AuthError> {
    let raw_uid = entry
        .first_attr("uid")
        .or_else(|| entry.first_attr("sAMAccountName"))
        .or(fallback_uid)
        .or_else(|| extract_rdn_value(&entry.dn))
        .or_else(|| entry.first_attr("cn"))
        .ok_or_else(|| {
            AuthError::InvalidRequest(format!("LDAP 条目 {} 缺少可用的用户名属性", entry.dn))
        })?;
    let username = sanitize_ldap_username(raw_uid)?;
    let display_name = entry
        .first_attr("displayName")
        .or_else(|| entry.first_attr("cn"))
        .or_else(|| entry.first_attr("sn"))
        .map(|s| s.chars().take(64).collect::<String>());
    let email = entry
        .first_attr("mail")
        .map(|s| s.chars().take(128).collect::<String>());
    let phone = entry
        .first_attr("telephoneNumber")
        .or_else(|| entry.first_attr("mobile"))
        .map(|s| s.chars().take(32).collect::<String>());
    let member_of = entry.attrs.get("memberof").cloned().unwrap_or_default();
    let admin_dn = admin_group_dn.trim();
    let is_admin_group = !admin_dn.is_empty()
        && member_of
            .iter()
            .any(|g| g.trim().eq_ignore_ascii_case(admin_dn));

    Ok(LdapAuthenticatedUser {
        username,
        display_name,
        email,
        phone,
        dn: entry.dn.clone(),
        member_of,
        is_admin_group,
    })
}

async fn connect_bound_ldap(
    cfg: &LdapAuthConfig,
    require_manager: bool,
) -> Result<LdapClient, AuthError> {
    if cfg.url.trim().is_empty() {
        return Err(AuthError::InvalidRequest(
            "尚未配置上游 LDAP 目录服务地址".into(),
        ));
    }
    if cfg.base_dn.trim().is_empty() {
        return Err(AuthError::InvalidRequest(
            "尚未配置上游 LDAP 基础 DN (Base DN)".into(),
        ));
    }
    if require_manager && cfg.manager_dn.trim().is_empty() {
        return Err(AuthError::InvalidRequest(
            "执行 LDAP 目录写入操作需要先配置具有写权限的「管理绑定 DN」与密码".into(),
        ));
    }
    let ep = parse_ldap_endpoint(&cfg.url)?;
    let mut client = LdapClient::connect(&ep, cfg.skip_tls_verify).await?;
    if !cfg.manager_dn.trim().is_empty() {
        let code = client
            .simple_bind(cfg.manager_dn.trim(), &cfg.manager_password)
            .await?;
        if code != 0 {
            client.unbind().await;
            return Err(AuthError::Unauthorized(format!(
                "LDAP 管理账号 ({}) 绑定认证失败 (code={code})",
                cfg.manager_dn.trim()
            )));
        }
    }
    Ok(client)
}

async fn resolve_ldap_user_dn(
    client: &mut LdapClient,
    cfg: &LdapAuthConfig,
    known_dn: Option<&str>,
    username: &str,
) -> Result<String, AuthError> {
    if let Some(dn) = known_dn.map(str::trim).filter(|s| !s.is_empty())
        && client.entry_exists(dn).await.unwrap_or(false)
    {
        return Ok(dn.to_string());
    }
    let pat = if cfg.search_pattern.trim().is_empty() {
        DEFAULT_SEARCH_PATTERN
    } else {
        cfg.search_pattern.trim()
    };
    let escaped = escape_ldap_filter_value(username.trim());
    let filter_str = pat.replace("{0}", &escaped);
    let filter_ber = compile_ldap_filter(&filter_str)?;
    let hits = client
        .search(cfg.base_dn.trim(), 2, 2, &filter_ber, &["uid", "cn"])
        .await?;
    if let Some(first) = hits.first()
        && !first.dn.trim().is_empty()
    {
        return Ok(first.dn.clone());
    }
    Err(AuthError::NotFound(format!(
        "在上游 LDAP 目录 ({}) 中未找到账号 '{}'",
        cfg.base_dn.trim(),
        username.trim()
    )))
}

/// Pull a complete snapshot of organizational units (`organizationalUnit`) and person entries for hierarchical synchronization.
pub async fn fetch_ldap_directory_snapshot(
    cfg: &LdapAuthConfig,
) -> Result<LdapDirectorySnapshot, AuthError> {
    let mut client = connect_bound_ldap(cfg, false).await?;
    let base_dn = cfg.base_dn.trim();
    let users_root_dn = resolve_users_root_dn_with_client(&mut client, cfg).await;

    // 1. Fetch all organizationalUnit entries under base_dn
    let ou_filter = compile_ldap_filter("(objectClass=organizationalUnit)")?;
    let ou_entries = client
        .search_with_limits(base_dn, 2, 2000, 15, &ou_filter, &["ou", "description"])
        .await
        .unwrap_or_default();

    // 2. Fetch all matching person entries under base_dn
    let pat = if cfg.search_pattern.trim().is_empty() {
        DEFAULT_SEARCH_PATTERN
    } else {
        cfg.search_pattern.trim()
    };
    let wildcard_filter = pat.replace("{0}", "*");
    let user_filter = match compile_ldap_filter(&wildcard_filter) {
        Ok(b) => b,
        Err(_) => compile_ldap_filter("(objectClass=inetOrgPerson)")?,
    };

    let entries = client
        .search_with_limits(base_dn, 2, 5000, 20, &user_filter, LDAP_USER_ATTRS)
        .await?;
    client.unbind().await;

    let mut ous = Vec::new();
    for entry in &ou_entries {
        let dn = entry.dn.trim();
        if dn.is_empty() {
            continue;
        }
        let Some((rdn, parent_dn)) = split_ldap_dn_parent(dn) else {
            continue;
        };
        let ou_name = entry
            .first_attr("ou")
            .map(str::to_string)
            .or_else(|| {
                rdn.split_once('=')
                    .map(|(_, v)| unescape_ldap_dn_value(v.trim()))
            })
            .unwrap_or_default();
        if ou_name.is_empty() {
            continue;
        }
        ous.push(LdapOrganizationalUnit {
            dn: dn.to_string(),
            ou: ou_name,
            description: entry.first_attr("description").map(str::to_string),
            parent_dn: parent_dn.to_string(),
        });
    }
    // Sort shallowest -> deepest so parent OUs are always synced before child OUs
    ous.sort_by_key(|o| dn_component_depth(&o.dn));

    let mut users = Vec::with_capacity(entries.len());
    let mut skipped = Vec::new();
    for entry in &entries {
        if entry.dn.trim().is_empty() {
            continue;
        }
        match entry_to_ldap_user(entry, None, &cfg.admin_group_dn) {
            Ok(u) => users.push(u),
            Err(e) => skipped.push(format!("{} ({e})", entry.dn)),
        }
    }

    Ok(LdapDirectorySnapshot {
        users_root_dn,
        ous,
        users,
        skipped,
    })
}

/// Pull all person entries matching the configured LDAP directory filter for bulk synchronization.
pub async fn fetch_all_ldap_users(
    cfg: &LdapAuthConfig,
) -> Result<(Vec<LdapAuthenticatedUser>, Vec<String>), AuthError> {
    let snap = fetch_ldap_directory_snapshot(cfg).await?;
    Ok((snap.users, snap.skipped))
}

/// Create a brand-new `inetOrgPerson` entry in the upstream LDAP directory (optionally inside a specific sub-OU).
pub async fn create_ldap_directory_user(
    cfg: &LdapAuthConfig,
    username: &str,
    password: &str,
    display_name: Option<&str>,
    email: Option<&str>,
    phone: Option<&str>,
    target_ou_dn: Option<&str>,
) -> Result<LdapAuthenticatedUser, AuthError> {
    let clean_username = sanitize_ldap_username(username)?;
    if password.len() < 8 {
        return Err(AuthError::InvalidRequest("密码长度至少 8 个字符".into()));
    }
    let mut client = connect_bound_ldap(cfg, true).await?;
    let base_dn = cfg.base_dn.trim();

    // Verify username does not already exist anywhere under base_dn
    let pat = if cfg.search_pattern.trim().is_empty() {
        DEFAULT_SEARCH_PATTERN
    } else {
        cfg.search_pattern.trim()
    };
    let dup_filter =
        compile_ldap_filter(&pat.replace("{0}", &escape_ldap_filter_value(&clean_username)))?;
    let existing = client.search(base_dn, 2, 1, &dup_filter, &["uid"]).await?;
    if let Some(hit) = existing.first() {
        client.unbind().await;
        return Err(AuthError::Conflict(format!(
            "上游 LDAP 目录中已存在同名账号 '{}' (DN: {})",
            clean_username, hit.dn
        )));
    }

    let users_root_dn = resolve_users_root_dn_with_client(&mut client, cfg).await;
    let parent_dn = if let Some(custom_ou) = target_ou_dn.map(str::trim).filter(|s| !s.is_empty()) {
        if let Err(e) = ensure_ou_chain_with_client(&mut client, base_dn, custom_ou, None).await {
            client.unbind().await;
            return Err(e);
        }
        custom_ou.to_string()
    } else {
        users_root_dn.clone()
    };

    // Resolve RDN attribute (`cn` vs `uid`), auto-detecting existing directory convention
    let rdn_attr = if matches!(
        cfg.user_rdn_attr.trim().to_ascii_lowercase().as_str(),
        "cn" | "uid"
    ) {
        cfg.user_rdn_attr.trim().to_ascii_lowercase()
    } else {
        let sample_filter = compile_ldap_filter("(objectClass=inetOrgPerson)")?;
        let mut sample = client
            .search(&parent_dn, 1, 1, &sample_filter, &["1.1"])
            .await
            .unwrap_or_default();
        if sample.is_empty() && !parent_dn.eq_ignore_ascii_case(&users_root_dn) {
            sample = client
                .search(&users_root_dn, 2, 1, &sample_filter, &["1.1"])
                .await
                .unwrap_or_default();
        }
        if let Some(first) = sample.first() {
            let prefix = first
                .dn
                .split('=')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if prefix == "uid" {
                "uid".to_string()
            } else {
                "cn".to_string()
            }
        } else {
            "cn".to_string()
        }
    };

    let escaped_rdn = escape_ldap_dn_value(&clean_username);
    let dn = format!("{rdn_attr}={escaped_rdn},{parent_dn}");
    let disp = display_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&clean_username);
    let mail_clean = email.map(str::trim).filter(|s| !s.is_empty());
    let phone_clean = phone.map(str::trim).filter(|s| !s.is_empty());

    let obj_classes = ["top", "person", "organizationalPerson", "inetOrgPerson"];
    let uid_vals = [clean_username.as_str()];
    let cn_vals = [clean_username.as_str()];
    let sn_vals = [disp];
    let disp_vals = [disp];
    let pwd_vals = [password];
    let mail_vals;
    let phone_vals;

    let mut attrs: Vec<(&str, &[&str])> = vec![
        ("objectClass", &obj_classes),
        ("uid", &uid_vals),
        ("cn", &cn_vals),
        ("sn", &sn_vals),
        ("displayName", &disp_vals),
        ("userPassword", &pwd_vals),
    ];
    if let Some(m) = mail_clean {
        mail_vals = [m];
        attrs.push(("mail", &mail_vals));
    }
    if let Some(p) = phone_clean {
        phone_vals = [p];
        attrs.push(("telephoneNumber", &phone_vals));
    }

    let add_res = client.add_entry(&dn, &attrs).await;
    client.unbind().await;
    add_res?;

    let disp_owned = disp.to_string();
    Ok(LdapAuthenticatedUser {
        username: clean_username,
        display_name: Some(disp_owned),
        email: mail_clean.map(str::to_string),
        phone: phone_clean.map(str::to_string),
        dn,
        member_of: Vec::new(),
        is_admin_group: false,
    })
}

/// Modify profile attributes (`displayName`, `sn`, `mail`, `telephoneNumber`) and optionally move the entry
/// to a new `organizationalUnit` (`target_ou_dn`) via RFC 4511 `ModifyDNRequest`.
pub async fn update_ldap_directory_user(
    cfg: &LdapAuthConfig,
    known_dn: Option<&str>,
    username: &str,
    display_name: &str,
    email: Option<&str>,
    phone: Option<&str>,
    target_ou_dn: Option<&str>,
) -> Result<String, AuthError> {
    let mut client = connect_bound_ldap(cfg, true).await?;
    let mut target_dn = match resolve_ldap_user_dn(&mut client, cfg, known_dn, username).await {
        Ok(dn) => dn,
        Err(e) => {
            client.unbind().await;
            return Err(e);
        }
    };

    if let Some(desired_parent_raw) = target_ou_dn.map(str::trim) {
        let desired_parent = if desired_parent_raw.is_empty() {
            resolve_users_root_dn_with_client(&mut client, cfg).await
        } else {
            desired_parent_raw.to_string()
        };
        let needs_move = split_ldap_dn_parent(&target_dn)
            .map(|(_, cur_p)| !cur_p.eq_ignore_ascii_case(&desired_parent))
            .unwrap_or(false);
        if needs_move {
            if let Err(e) =
                ensure_ou_chain_with_client(&mut client, cfg.base_dn.trim(), &desired_parent, None)
                    .await
            {
                client.unbind().await;
                return Err(e);
            }
            match client.modify_dn_superior(&target_dn, &desired_parent).await {
                Ok(new_dn) => target_dn = new_dn,
                Err(e) => {
                    client.unbind().await;
                    return Err(e);
                }
            }
        }
    }

    let disp = {
        let trimmed = display_name.trim();
        if trimmed.is_empty() {
            username.trim()
        } else {
            trimmed
        }
    };
    let disp_vals = [disp];
    let sn_vals = [disp];
    let mail_clean = email.map(str::trim).filter(|s| !s.is_empty());
    let phone_clean = phone.map(str::trim).filter(|s| !s.is_empty());
    let mail_vals_some;
    let phone_vals_some;
    let empty_vals: [&str; 0] = [];

    let rdn_prefix = target_dn
        .split('=')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    // `operation = 2` (replace): replaces existing attribute or deletes it when slice is empty
    let mut changes: Vec<(i32, &str, &[&str])> = vec![(2, "displayName", &disp_vals)];
    if rdn_prefix != "sn" {
        changes.push((2, "sn", &sn_vals));
    }
    if let Some(m) = mail_clean {
        mail_vals_some = [m];
        changes.push((2, "mail", &mail_vals_some));
    } else {
        changes.push((2, "mail", &empty_vals));
    }
    if let Some(p) = phone_clean {
        phone_vals_some = [p];
        changes.push((2, "telephoneNumber", &phone_vals_some));
    } else {
        changes.push((2, "telephoneNumber", &empty_vals));
    }

    let mod_res = client.modify_entry(&target_dn, &changes).await;
    client.unbind().await;
    mod_res?;
    Ok(target_dn)
}

/// Reset `userPassword` on an upstream LDAP user entry using manager credentials.
pub async fn set_ldap_directory_password(
    cfg: &LdapAuthConfig,
    known_dn: Option<&str>,
    username: &str,
    new_password: &str,
) -> Result<String, AuthError> {
    if new_password.len() < 8 {
        return Err(AuthError::InvalidRequest("密码长度至少 8 个字符".into()));
    }
    let mut client = connect_bound_ldap(cfg, true).await?;
    let target_dn = match resolve_ldap_user_dn(&mut client, cfg, known_dn, username).await {
        Ok(dn) => dn,
        Err(e) => {
            client.unbind().await;
            return Err(e);
        }
    };
    let pwd_vals = [new_password];
    let changes: [(i32, &str, &[&str]); 1] = [(2, "userPassword", &pwd_vals)];
    let mod_res = client.modify_entry(&target_dn, &changes).await;
    client.unbind().await;
    mod_res?;
    Ok(target_dn)
}

/// Self-service password change for an LDAP-backed user: verifies `current_password` via Simple Bind first,
/// then updates `userPassword` in OpenLDAP.
pub async fn change_own_ldap_password(
    cfg: &LdapAuthConfig,
    known_dn: Option<&str>,
    username: &str,
    current_password: &str,
    new_password: &str,
) -> Result<(), AuthError> {
    if current_password.is_empty() {
        return Err(AuthError::InvalidRequest("请输入当前旧密码".into()));
    }
    if new_password.len() < 8 {
        return Err(AuthError::InvalidRequest(
            "新密码长度至少需要 8 位字符".into(),
        ));
    }
    let ep = parse_ldap_endpoint(&cfg.url)?;

    // Resolve DN first
    let target_dn = {
        let mut resolver = connect_bound_ldap(cfg, false).await?;
        let dn_res = resolve_ldap_user_dn(&mut resolver, cfg, known_dn, username).await;
        resolver.unbind().await;
        dn_res?
    };

    // Verify current password via user DN Simple Bind
    let mut user_client = LdapClient::connect(&ep, cfg.skip_tls_verify).await?;
    let bind_code = user_client
        .simple_bind(&target_dn, current_password)
        .await?;
    if bind_code != 0 {
        user_client.unbind().await;
        return Err(AuthError::Unauthorized("当前旧密码不正确".into()));
    }

    // Attempt self-modify on user's bound connection first; if ACL forbids self-write, fall back to manager_dn
    let pwd_vals = [new_password];
    let changes: [(i32, &str, &[&str]); 1] = [(2, "userPassword", &pwd_vals)];
    let self_mod = user_client.modify_entry(&target_dn, &changes).await;
    user_client.unbind().await;
    if self_mod.is_ok() {
        return Ok(());
    }
    if !cfg.manager_dn.trim().is_empty() {
        set_ldap_directory_password(cfg, Some(&target_dn), username, new_password).await?;
        return Ok(());
    }
    self_mod
}

/// Delete an entry from the upstream LDAP directory using manager credentials.
pub async fn delete_ldap_directory_user(
    cfg: &LdapAuthConfig,
    known_dn: Option<&str>,
    username: &str,
) -> Result<(), AuthError> {
    let mut client = connect_bound_ldap(cfg, true).await?;
    let target_dn = match resolve_ldap_user_dn(&mut client, cfg, known_dn, username).await {
        Ok(dn) => dn,
        Err(AuthError::NotFound(_)) => {
            client.unbind().await;
            return Ok(());
        }
        Err(e) => {
            client.unbind().await;
            return Err(e);
        }
    };
    let del_res = client.delete_entry(&target_dn).await;
    client.unbind().await;
    del_res
}

pub fn sanitize_ldap_username(raw: &str) -> Result<String, AuthError> {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.chars().count() < 2 {
        return Err(AuthError::InvalidRequest(
            "LDAP 账号标识 (uid) 长度不足 2 个字符".into(),
        ));
    }
    Ok(cleaned)
}

/// RFC 4514 Distinguished Name RDN attribute value escaping.
pub fn escape_ldap_dn_value(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len() + 8);
    for (idx, &ch) in chars.iter().enumerate() {
        let is_leading_special = idx == 0 && (ch == ' ' || ch == '#');
        let is_trailing_space = idx + 1 == chars.len() && ch == ' ';
        if is_leading_special
            || is_trailing_space
            || matches!(ch, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=')
        {
            out.push('\\');
            out.push(ch);
        } else if ch == '\0' {
            out.push_str("\\00");
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn escape_ldap_filter_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0' => out.push_str("\\00"),
            other => out.push(other),
        }
    }
    out
}

pub fn compile_ldap_filter(filter: &str) -> Result<Vec<u8>, AuthError> {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return Err(AuthError::InvalidRequest("LDAP 过滤表达式不能为空".into()));
    }
    let (ber, rest) = parse_filter_expr(trimmed)?;
    if !rest.trim().is_empty() {
        return Err(AuthError::InvalidRequest(format!(
            "LDAP 过滤表达式存在多余尾部内容: '{rest}'"
        )));
    }
    Ok(ber)
}

fn parse_filter_expr(s: &str) -> Result<(Vec<u8>, &str), AuthError> {
    let s = s.trim_start();
    let Some(inner_start) = s.strip_prefix('(') else {
        return Err(AuthError::InvalidRequest(format!(
            "LDAP 过滤表达式须以 '(' 开头: '{s}'"
        )));
    };
    let inner_trim = inner_start.trim_start();
    if let Some(after_amp) = inner_trim.strip_prefix('&') {
        let (children, rest) = parse_filter_list(after_amp)?;
        return Ok((encode_ber_tlv(0xa0, &children), rest));
    }
    if let Some(after_bar) = inner_trim.strip_prefix('|') {
        let (children, rest) = parse_filter_list(after_bar)?;
        return Ok((encode_ber_tlv(0xa1, &children), rest));
    }
    if let Some(after_not) = inner_trim.strip_prefix('!') {
        let (child, after_child) = parse_filter_expr(after_not)?;
        let after_child = after_child.trim_start();
        let Some(rest) = after_child.strip_prefix(')') else {
            return Err(AuthError::InvalidRequest(
                "LDAP '!' 过滤表达式缺少闭合 ')'".into(),
            ));
        };
        return Ok((encode_ber_tlv(0xa2, &child), rest));
    }

    let close_idx = inner_start
        .find(')')
        .ok_or_else(|| AuthError::InvalidRequest("LDAP 过滤条件缺少闭合 ')'".into()))?;
    let item_str = &inner_start[..close_idx];
    let rest = &inner_start[close_idx + 1..];
    let (attr, raw_val) = item_str
        .split_once('=')
        .ok_or_else(|| AuthError::InvalidRequest(format!("LDAP 过滤项缺少 '=': '({item_str})'")))?;
    let attr = attr.trim();
    if attr.is_empty() {
        return Err(AuthError::InvalidRequest("LDAP 过滤属性名不能为空".into()));
    }

    if raw_val == "*" {
        return Ok((encode_ber_tlv(0x87, attr.as_bytes()), rest));
    }

    if raw_val.contains('*') {
        let parts: Vec<&str> = raw_val.split('*').collect();
        let mut sub_seq = Vec::new();
        for (idx, part) in parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            let decoded = unescape_ldap_filter_bytes(part)?;
            let choice_tag = if idx == 0 {
                0x80
            } else if idx + 1 == parts.len() {
                0x82
            } else {
                0x81
            };
            sub_seq.extend_from_slice(&encode_ber_tlv(choice_tag, &decoded));
        }
        let mut body = encode_ber_octet_str(attr.as_bytes());
        body.extend_from_slice(&encode_ber_tlv(0x30, &sub_seq));
        return Ok((encode_ber_tlv(0xa4, &body), rest));
    }

    let val_bytes = unescape_ldap_filter_bytes(raw_val)?;
    let mut body = encode_ber_octet_str(attr.as_bytes());
    body.extend_from_slice(&encode_ber_octet_str(&val_bytes));
    Ok((encode_ber_tlv(0xa3, &body), rest))
}

fn parse_filter_list(mut s: &str) -> Result<(Vec<u8>, &str), AuthError> {
    let mut out = Vec::new();
    let mut count = 0_usize;
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix(')') {
            if count == 0 {
                return Err(AuthError::InvalidRequest(
                    "LDAP 复合过滤表达式 (&/|) 内至少需要一个子条件".into(),
                ));
            }
            return Ok((out, rest));
        }
        let (child, next) = parse_filter_expr(s)?;
        out.extend_from_slice(&child);
        count += 1;
        s = next;
    }
}

fn unescape_ldap_filter_bytes(raw: &str) -> Result<Vec<u8>, AuthError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 2 >= bytes.len() {
                return Err(AuthError::InvalidRequest(
                    "LDAP 过滤器转义序列不完整（须为 \\XX 两位十六进制）".into(),
                ));
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| {
                AuthError::InvalidRequest("LDAP 过滤器转义字符不是有效十六进制".into())
            })?;
            let val = u8::from_str_radix(hex_str, 16).map_err(|_| {
                AuthError::InvalidRequest(format!("无效的 LDAP 十六进制转义: \\{hex_str}"))
            })?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn encode_ber_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x84,
            ((len >> 24) & 0xff) as u8,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn encode_ber_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len_bytes = encode_ber_len(value.len());
    let mut out = Vec::with_capacity(1 + len_bytes.len() + value.len());
    out.push(tag);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(value);
    out
}

fn encode_ber_octet_str(bytes: &[u8]) -> Vec<u8> {
    encode_ber_tlv(0x04, bytes)
}

fn encode_ber_bool(v: bool) -> Vec<u8> {
    encode_ber_tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

fn encode_ber_int(v: i32) -> Vec<u8> {
    encode_ber_signed(0x02, v)
}

fn encode_ber_enum(v: i32) -> Vec<u8> {
    encode_ber_signed(0x0a, v)
}

fn encode_ber_signed(tag: u8, v: i32) -> Vec<u8> {
    let be = v.to_be_bytes();
    let mut start = 0;
    while start < 3 {
        if (be[start] == 0x00 && (be[start + 1] & 0x80) == 0)
            || (be[start] == 0xff && (be[start + 1] & 0x80) != 0)
        {
            start += 1;
        } else {
            break;
        }
    }
    encode_ber_tlv(tag, &be[start..])
}

fn parse_ber_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), AuthError> {
    if input.len() < 2 {
        return Err(AuthError::Internal("ASN.1 BER 数据长度不足".into()));
    }
    let tag = input[0];
    let b = input[1];
    let (len, header_len) = if (b & 0x80) == 0 {
        (usize::from(b), 2_usize)
    } else {
        let n = usize::from(b & 0x7f);
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err(AuthError::Internal("ASN.1 BER 长度头越界".into()));
        }
        let mut l = 0_usize;
        for &byte in &input[2..2 + n] {
            l = (l << 8) | usize::from(byte);
        }
        (l, 2 + n)
    };
    if input.len() < header_len + len {
        return Err(AuthError::Internal("ASN.1 BER 内容长度越界".into()));
    }
    Ok((
        tag,
        &input[header_len..header_len + len],
        &input[header_len + len..],
    ))
}

fn decode_ber_int(bytes: &[u8]) -> Result<i32, AuthError> {
    if bytes.is_empty() || bytes.len() > 4 {
        return Err(AuthError::Internal("ASN.1 整数长度非法".into()));
    }
    let mut acc = if (bytes[0] & 0x80) != 0 {
        -1_i32
    } else {
        0_i32
    };
    for &b in bytes {
        acc = (acc << 8) | i32::from(b);
    }
    Ok(acc)
}

fn parse_ldap_result(bytes: &[u8]) -> Result<(i32, String), AuthError> {
    let (code_tag, code_bytes, rest) = parse_ber_tlv(bytes)?;
    if code_tag != 0x0a {
        return Err(AuthError::Internal("LDAPResult 缺少 resultCode".into()));
    }
    let code = decode_ber_int(code_bytes)?;
    let (_matched_tag, _matched_dn, rest) = parse_ber_tlv(rest)?;
    let (_diag_tag, diag_bytes, _) = parse_ber_tlv(rest)?;
    let diag = String::from_utf8_lossy(diag_bytes).trim().to_string();
    Ok((code, diag))
}

fn parse_search_entry(bytes: &[u8]) -> Result<LdapSearchEntry, AuthError> {
    let (dn_tag, dn_bytes, rest) = parse_ber_tlv(bytes)?;
    if dn_tag != 0x04 {
        return Err(AuthError::Internal(
            "SearchResultEntry objectName 类型非法".into(),
        ));
    }
    let dn = String::from_utf8_lossy(dn_bytes).to_string();
    let (attrs_tag, mut attrs_bytes, _) = parse_ber_tlv(rest)?;
    if attrs_tag != 0x30 {
        return Err(AuthError::Internal(
            "SearchResultEntry PartialAttributeList 类型非法".into(),
        ));
    }
    let mut attrs: HashMap<String, Vec<String>> = HashMap::new();
    while !attrs_bytes.is_empty() {
        let (seq_tag, seq_body, next_attrs) = parse_ber_tlv(attrs_bytes)?;
        attrs_bytes = next_attrs;
        if seq_tag != 0x30 {
            continue;
        }
        let (type_tag, type_bytes, vals_rest) = parse_ber_tlv(seq_body)?;
        if type_tag != 0x04 {
            continue;
        }
        let attr_name = String::from_utf8_lossy(type_bytes).to_ascii_lowercase();
        let (set_tag, mut set_bytes, _) = parse_ber_tlv(vals_rest)?;
        if set_tag != 0x31 {
            continue;
        }
        let mut values = Vec::new();
        while !set_bytes.is_empty() {
            let (val_tag, val_bytes, next_vals) = parse_ber_tlv(set_bytes)?;
            set_bytes = next_vals;
            if val_tag == 0x04
                && let Ok(s) = std::str::from_utf8(val_bytes)
            {
                values.push(s.to_string());
            }
        }
        attrs.insert(attr_name, values);
    }
    Ok(LdapSearchEntry { dn, attrs })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    #[test]
    fn unicode_username_and_dn_escaping_work() {
        assert_eq!(sanitize_ldap_username("柴正英").unwrap(), "柴正英");
        assert_eq!(sanitize_ldap_username("yy-1106").unwrap(), "yy-1106");
        assert_eq!(escape_ldap_dn_value("a,b+c=d"), "a\\,b\\+c\\=d");
    }

    fn build_ldap_result_body(code: i32, diag: &str) -> Vec<u8> {
        let mut out = encode_ber_enum(code);
        out.extend_from_slice(&encode_ber_octet_str(b""));
        out.extend_from_slice(&encode_ber_octet_str(diag.as_bytes()));
        out
    }

    fn build_ldap_msg(msg_id: i32, op_tag: u8, op_body: &[u8]) -> Vec<u8> {
        let mut body = encode_ber_int(msg_id);
        body.extend_from_slice(&encode_ber_tlv(op_tag, op_body));
        encode_ber_tlv(0x30, &body)
    }

    fn build_search_entry_msg(msg_id: i32, dn: &str, attrs: &[(&str, &[&str])]) -> Vec<u8> {
        let mut attr_seq = Vec::new();
        for (k, vals) in attrs {
            let mut set_body = Vec::new();
            for v in *vals {
                set_body.extend_from_slice(&encode_ber_octet_str(v.as_bytes()));
            }
            let mut part = encode_ber_octet_str(k.as_bytes());
            part.extend_from_slice(&encode_ber_tlv(0x31, &set_body));
            attr_seq.extend_from_slice(&encode_ber_tlv(0x30, &part));
        }
        let mut entry_body = encode_ber_octet_str(dn.as_bytes());
        entry_body.extend_from_slice(&encode_ber_tlv(0x30, &attr_seq));
        build_ldap_msg(msg_id, 0x64, &entry_body)
    }

    #[tokio::test]
    async fn ldap_sync_add_modify_and_delete_protocol_e2e() {
        #[derive(Default)]
        struct MockDir {
            entries: HashMap<String, HashMap<String, Vec<String>>>,
        }
        let dir = Arc::new(Mutex::new(MockDir::default()));
        {
            let mut g = dir.lock().unwrap();
            g.entries
                .insert("ou=users,dc=cangling,dc=cn".into(), HashMap::new());
            let mut u1 = HashMap::new();
            u1.insert("uid".into(), vec!["柴正英".into()]);
            u1.insert("cn".into(), vec!["柴正英".into()]);
            u1.insert("displayname".into(), vec!["柴正英".into()]);
            u1.insert("mail".into(), vec!["chai@cangling.cn".into()]);
            g.entries
                .insert("cn=柴正英,ou=users,dc=cangling,dc=cn".into(), u1);
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dir_srv = dir.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let dir_conn = dir_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 16384];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let Ok((0x30, frame_body, _)) = parse_ber_tlv(&buf[..n]) else {
                            break;
                        };
                        let Ok((0x02, id_bytes, rest)) = parse_ber_tlv(frame_body) else {
                            break;
                        };
                        let msg_id = decode_ber_int(id_bytes).unwrap();
                        let Ok((op_tag, op_body, _)) = parse_ber_tlv(rest) else {
                            break;
                        };
                        match op_tag {
                            0x60 => {
                                // BindRequest -> BindResponse(0)
                                let resp =
                                    build_ldap_msg(msg_id, 0x61, &build_ldap_result_body(0, ""));
                                let _ = sock.write_all(&resp).await;
                            }
                            0x63 => {
                                // SearchRequest
                                let (_, base_bytes, r1) = parse_ber_tlv(op_body).unwrap();
                                let base_dn = String::from_utf8_lossy(base_bytes).to_string();
                                let (_, scope_bytes, _) = parse_ber_tlv(r1).unwrap();
                                let scope = decode_ber_int(scope_bytes).unwrap();

                                let snapshot: Vec<(String, HashMap<String, Vec<String>>)> = {
                                    let g = dir_conn.lock().unwrap();
                                    g.entries
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.clone()))
                                        .collect()
                                };
                                if scope == 0 {
                                    let exists = snapshot
                                        .iter()
                                        .any(|(dn, _)| dn.eq_ignore_ascii_case(&base_dn));
                                    if exists {
                                        let ent = build_search_entry_msg(msg_id, &base_dn, &[]);
                                        let _ = sock.write_all(&ent).await;
                                        let done = build_ldap_msg(
                                            msg_id,
                                            0x65,
                                            &build_ldap_result_body(0, ""),
                                        );
                                        let _ = sock.write_all(&done).await;
                                    } else {
                                        let done = build_ldap_msg(
                                            msg_id,
                                            0x65,
                                            &build_ldap_result_body(32, "noSuchObject"),
                                        );
                                        let _ = sock.write_all(&done).await;
                                    }
                                } else {
                                    let raw_str = String::from_utf8_lossy(op_body);
                                    let searching_ous = raw_str.contains("organizationalUnit");
                                    for (dn, attrs) in &snapshot {
                                        let is_ou = dn.starts_with("ou=");
                                        if searching_ous && !is_ou {
                                            continue;
                                        }
                                        if !searching_ous && is_ou {
                                            continue;
                                        }
                                        if !searching_ous
                                            && raw_str.contains("newguy")
                                            && !dn.contains("newguy")
                                        {
                                            continue;
                                        }
                                        let owned: Vec<(String, Vec<String>)> = attrs
                                            .iter()
                                            .map(|(k, v)| (k.clone(), v.clone()))
                                            .collect();
                                        let refs: Vec<(&str, Vec<&str>)> = owned
                                            .iter()
                                            .map(|(k, v)| {
                                                (k.as_str(), v.iter().map(String::as_str).collect())
                                            })
                                            .collect();
                                        let slice_refs: Vec<(&str, &[&str])> =
                                            refs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
                                        let ent = build_search_entry_msg(msg_id, dn, &slice_refs);
                                        let _ = sock.write_all(&ent).await;
                                    }
                                    let done = build_ldap_msg(
                                        msg_id,
                                        0x65,
                                        &build_ldap_result_body(0, ""),
                                    );
                                    let _ = sock.write_all(&done).await;
                                }
                            }
                            0x68 => {
                                // AddRequest
                                let entry = parse_search_entry(op_body).unwrap();
                                dir_conn
                                    .lock()
                                    .unwrap()
                                    .entries
                                    .insert(entry.dn, entry.attrs);
                                let resp =
                                    build_ldap_msg(msg_id, 0x69, &build_ldap_result_body(0, ""));
                                let _ = sock.write_all(&resp).await;
                            }
                            0x66 => {
                                // ModifyRequest
                                let (_, dn_bytes, r1) = parse_ber_tlv(op_body).unwrap();
                                let dn = String::from_utf8_lossy(dn_bytes).to_string();
                                let (_, mut changes_bytes, _) = parse_ber_tlv(r1).unwrap();
                                let resp = {
                                    let mut g = dir_conn.lock().unwrap();
                                    if let Some(attrs) = g.entries.get_mut(&dn) {
                                        while !changes_bytes.is_empty() {
                                            let (_, chg_body, next_c) =
                                                parse_ber_tlv(changes_bytes).unwrap();
                                            changes_bytes = next_c;
                                            let (_, _op_b, part_rest) =
                                                parse_ber_tlv(chg_body).unwrap();
                                            let (_, part_body, _) =
                                                parse_ber_tlv(part_rest).unwrap();
                                            let (_, type_b, set_rest) =
                                                parse_ber_tlv(part_body).unwrap();
                                            let attr_name = String::from_utf8_lossy(type_b)
                                                .to_ascii_lowercase();
                                            let (_, mut set_b, _) =
                                                parse_ber_tlv(set_rest).unwrap();
                                            let mut vals = Vec::new();
                                            while !set_b.is_empty() {
                                                let (_, vb, nv) = parse_ber_tlv(set_b).unwrap();
                                                set_b = nv;
                                                vals.push(String::from_utf8_lossy(vb).to_string());
                                            }
                                            if vals.is_empty() {
                                                attrs.remove(&attr_name);
                                            } else {
                                                attrs.insert(attr_name, vals);
                                            }
                                        }
                                        build_ldap_msg(msg_id, 0x67, &build_ldap_result_body(0, ""))
                                    } else {
                                        build_ldap_msg(
                                            msg_id,
                                            0x67,
                                            &build_ldap_result_body(32, "noSuchObject"),
                                        )
                                    }
                                };
                                let _ = sock.write_all(&resp).await;
                            }
                            0x6c => {
                                // ModifyDNRequest (entry, newrdn, deleteoldrdn, [0] newSuperior)
                                let (_, entry_b, r1) = parse_ber_tlv(op_body).unwrap();
                                let old_dn = String::from_utf8_lossy(entry_b).to_string();
                                let (_, newrdn_b, r2) = parse_ber_tlv(r1).unwrap();
                                let new_rdn = String::from_utf8_lossy(newrdn_b).to_string();
                                let (_, _del_b, r3) = parse_ber_tlv(r2).unwrap();
                                let (_, sup_b, _) = parse_ber_tlv(r3).unwrap();
                                let new_sup = String::from_utf8_lossy(sup_b).to_string();
                                let new_dn = format!("{new_rdn},{new_sup}");
                                let resp = {
                                    let mut g = dir_conn.lock().unwrap();
                                    if let Some(attrs) = g.entries.remove(&old_dn) {
                                        g.entries.insert(new_dn, attrs);
                                        build_ldap_msg(msg_id, 0x6d, &build_ldap_result_body(0, ""))
                                    } else {
                                        build_ldap_msg(
                                            msg_id,
                                            0x6d,
                                            &build_ldap_result_body(32, "noSuchObject"),
                                        )
                                    }
                                };
                                let _ = sock.write_all(&resp).await;
                            }
                            0x4a => {
                                // DelRequest
                                let dn = String::from_utf8_lossy(op_body).to_string();
                                dir_conn.lock().unwrap().entries.remove(&dn);
                                let resp =
                                    build_ldap_msg(msg_id, 0x6b, &build_ldap_result_body(0, ""));
                                let _ = sock.write_all(&resp).await;
                            }
                            0x42 => break,
                            _ => break,
                        }
                    }
                });
            }
        });

        let cfg = LdapAuthConfig {
            enabled: true,
            url: format!("ldap://127.0.0.1:{}", addr.port()),
            base_dn: "dc=cangling,dc=cn".into(),
            search_pattern: DEFAULT_SEARCH_PATTERN.into(),
            manager_dn: "cn=admin,dc=cangling,dc=cn".into(),
            manager_password: "secret".into(),
            default_role: "viewer".into(),
            admin_group_dn: String::new(),
            default_org_id: "org-cangling".into(),
            user_ou_dn: String::new(),
            user_rdn_attr: String::new(),
            skip_tls_verify: false,
        };

        // 1. Initial bulk sync finds Chinese uid user
        let (users, skipped) = fetch_all_ldap_users(&cfg).await.unwrap();
        assert!(skipped.is_empty());
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].username, "柴正英");

        // 2. Ensure sub-OU `ou=hq,ou=users,dc=cangling,dc=cn` and create a new LDAP user directly in root `ou=users`
        ensure_ldap_organizational_unit(&cfg, "ou=hq,ou=users,dc=cangling,dc=cn", Some("总部研发"))
            .await
            .unwrap();

        let created = create_ldap_directory_user(
            &cfg,
            "newguy",
            "StrongPass123!",
            Some("新同事"),
            Some("newguy@cangling.cn"),
            Some("13912345678"),
            None,
        )
        .await
        .unwrap();
        assert_eq!(created.dn, "cn=newguy,ou=users,dc=cangling,dc=cn");

        // 3. Modify LDAP user attributes & move them into sub-OU `ou=hq,ou=users,dc=cangling,dc=cn` via ModifyDNRequest
        let moved_dn = update_ldap_directory_user(
            &cfg,
            Some(&created.dn),
            "newguy",
            "新同事(已更新)",
            Some("updated@cangling.cn"),
            None,
            Some("ou=hq,ou=users,dc=cangling,dc=cn"),
        )
        .await
        .unwrap();
        assert_eq!(moved_dn, "cn=newguy,ou=hq,ou=users,dc=cangling,dc=cn");

        // 4. Reset LDAP user password & verify directory snapshot discovers sub-OU
        set_ldap_directory_password(&cfg, Some(&moved_dn), "newguy", "ResetPass456!")
            .await
            .unwrap();

        let snap = fetch_ldap_directory_snapshot(&cfg).await.unwrap();
        assert!(
            snap.ous
                .iter()
                .any(|o| o.dn == "ou=hq,ou=users,dc=cangling,dc=cn")
        );
        assert_eq!(snap.users.len(), 2);
        let edited = snap.users.iter().find(|u| u.username == "newguy").unwrap();
        assert_eq!(edited.dn, "cn=newguy,ou=hq,ou=users,dc=cangling,dc=cn");
        assert_eq!(edited.display_name.as_deref(), Some("新同事(已更新)"));
        assert_eq!(edited.email.as_deref(), Some("updated@cangling.cn"));
        assert_eq!(edited.phone, None);

        // 5. Delete LDAP user
        delete_ldap_directory_user(&cfg, Some(&moved_dn), "newguy")
            .await
            .unwrap();
        let (users_final, _) = fetch_all_ldap_users(&cfg).await.unwrap();
        assert_eq!(users_final.len(), 1);
    }
}
