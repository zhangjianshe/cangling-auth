/* Cangling Auth — Embedded OIDC 1.0 & OAuth 2.1 Console */
(() => {
  'use strict';

  const state = {
    publicCfg: null,
    me: null,
    activeTab: 'overview',
    auditPage: 1,
    auditOutcome: '',
    userSearch: '',
    userPage: 1,
    userOrgFilter: '',
    userSourceFilter: '',
    usersOrgsSubTab: 'users',
    ldapSubTab: 'config',
    ldapUserPage: 1,
    ldapUserSearch: '',
    ldapBannerMsg: '',
    ldapBannerErr: false,
    sandboxResult: null,
  };

  function esc(val) {
    if (val === null || val === undefined) return '';
    return String(val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtTs(ts) {
    if (!ts) return '—';
    const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
    if (Number.isNaN(d.getTime())) return String(ts);
    return d.toLocaleString('zh-CN', { hour12: false });
  }

  const BASE_PATH = (() => {
    const p = window.location.pathname || '';
    if (p === '/auth' || p.startsWith('/auth/')) return '/auth';
    return '';
  })();

  // 由业务系统以 window.open 弹窗发起的 OIDC 登录（约 480×640），或窄屏设备：认证页采用全幅紧凑布局
  const IS_POPUP = (() => {
    try {
      return !!window.opener && window.opener !== window;
    } catch (_) {
      return false;
    }
  })();
  let hostedViewActive = false;

  function syncAuthCompact() {
    const compact = hostedViewActive && (IS_POPUP || window.innerWidth <= 560);
    document.body.classList.toggle('auth-compact', compact);
  }

  function setHostedView(on, title) {
    hostedViewActive = on;
    syncAuthCompact();
    if (title) document.title = title;
  }

  window.addEventListener('resize', syncAuthCompact);

  function describeAuthorizeReturn(returnTo) {
    if (!returnTo) return null;
    try {
      const u = new URL(returnTo, window.location.origin);
      if (!/\/oauth2\/authorize$/.test(u.pathname)) return null;
      const clientId = u.searchParams.get('client_id') || '';
      let host = '';
      try {
        host = new URL(u.searchParams.get('redirect_uri') || '').host;
      } catch (_) {
        host = '';
      }
      return host || clientId ? { clientId, host } : null;
    } catch (_) {
      return null;
    }
  }

  function withBase(path) {
    if (!BASE_PATH || typeof path !== 'string' || !path.startsWith('/')) return path;
    if (path === BASE_PATH || path.startsWith(BASE_PATH + '/')) return path;
    return BASE_PATH + path;
  }

  async function apiFetch(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.json);
    }
    const resp = await fetch(withBase(path), Object.assign({ credentials: 'same-origin' }, opts, { headers }));
    if (resp.status === 204) return null;
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (_) {
      data = { raw: text };
    }
    if (!resp.ok) {
      const msg = (data && (data.error_description || data.error || data.message)) || `HTTP ${resp.status}`;
      throw new Error(msg);
    }
    return data;
  }

  /* Theme */
  function initTheme() {
    const saved = localStorage.getItem('ca_theme') || 'light';
    applyTheme(saved);
    document.getElementById('btn-theme').addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
      applyTheme(cur === 'dark' ? 'light' : 'dark');
    });
  }

  function applyTheme(theme) {
    if (theme === 'dark') {
      document.documentElement.setAttribute('data-theme', 'dark');
      document.getElementById('btn-theme').textContent = '浅色';
    } else {
      document.documentElement.removeAttribute('data-theme');
      document.getElementById('btn-theme').textContent = '深色';
    }
    localStorage.setItem('ca_theme', theme);
  }

  /* Custom Modal Dialog */
  const modalRoot = document.getElementById('modal-root');
  const modalTitle = document.getElementById('modal-title');
  const modalBody = document.getElementById('modal-body');
  const modalFoot = document.getElementById('modal-foot');

  function closeModal() {
    modalRoot.classList.add('hidden');
    modalBody.innerHTML = '';
    modalFoot.innerHTML = '';
  }

  document.getElementById('modal-close-x').addEventListener('click', closeModal);
  modalRoot.addEventListener('click', (e) => {
    if (e.target === modalRoot) closeModal();
  });

  function showDialog({ title, bodyHtml, buttons }) {
    modalTitle.textContent = title;
    modalBody.innerHTML = bodyHtml;
    modalFoot.innerHTML = '';
    (buttons || [{ label: '关闭', primary: true, onClick: closeModal }]).forEach((b) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn' + (b.primary ? ' btn-primary' : '') + (b.danger ? ' btn-danger' : '');
      btn.textContent = b.label;
      btn.addEventListener('click', () => b.onClick && b.onClick(btn));
      modalFoot.appendChild(btn);
    });
    modalRoot.classList.remove('hidden');
  }

  function showNotice(title, message) {
    showDialog({
      title,
      bodyHtml: `<div style="font-size:13.5px;line-height:1.6;">${esc(message)}</div>`,
      buttons: [{ label: '确定', primary: true, onClick: closeModal }],
    });
  }

  function showSecretOnce(title, label, secretVal) {
    showDialog({
      title,
      bodyHtml: `
        <div class="alert-box alert-ok">请立即复制并妥善保存该密钥，数据库仅存储单向 SHA-256 摘要，关闭后无法再次查看明文。</div>
        <div class="field">
          <label>${esc(label)}</label>
          <pre class="code-block" id="once-secret-val">${esc(secretVal)}</pre>
        </div>
      `,
      buttons: [
        {
          label: '复制密钥',
          onClick: (btn) => {
            navigator.clipboard.writeText(secretVal).then(() => {
              btn.textContent = '已复制';
            });
          },
        },
        { label: '我已保存，关闭', primary: true, onClick: closeModal },
      ],
    });
  }

  function confirmAction(title, message, onConfirm) {
    showDialog({
      title,
      bodyHtml: `<div style="font-size:13.5px;line-height:1.6;">${esc(message)}</div>`,
      buttons: [
        { label: '取消', onClick: closeModal },
        {
          label: '确认执行',
          danger: true,
          onClick: async (btn) => {
            btn.disabled = true;
            try {
              await onConfirm();
              closeModal();
            } catch (err) {
              btn.disabled = false;
              showNotice('操作失败', err.message);
            }
          },
        },
      ],
    });
  }

  /* Isometric SVG KPI Icons (Anatomy 4-tone style) */
  const KPI_SVGS = {
    users: `<svg class="kpi-svg" viewBox="0 0 68 58" fill="none">
      <polygon points="34,8 56,19 34,30 12,19" fill="var(--anat-top)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="12,19 34,30 34,47 12,36" fill="var(--anat-left)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="34,30 56,19 56,36 34,47" fill="var(--anat-right)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <circle cx="34" cy="19" r="5" fill="var(--brand)"/>
    </svg>`,
    clients: `<svg class="kpi-svg" viewBox="0 0 68 58" fill="none">
      <polygon points="24,11 42,20 24,29 6,20" fill="var(--anat-top)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="6,20 24,29 24,43 6,34" fill="var(--anat-left)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="24,29 42,20 42,34 24,43" fill="var(--anat-right)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="46,17 62,25 46,33 30,25" fill="var(--anat-top)" stroke="var(--brand)" stroke-width="1.2"/>
      <polygon points="30,25 46,33 46,47 30,39" fill="var(--brand-soft)" stroke="var(--brand)" stroke-width="1.2"/>
      <polygon points="46,33 62,25 62,39 46,47" fill="var(--anat-right)" stroke="var(--brand)" stroke-width="1.2"/>
    </svg>`,
    keys: `<svg class="kpi-svg" viewBox="0 0 68 58" fill="none">
      <polygon points="34,6 54,16 34,26 14,16" fill="var(--anat-top)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="14,16 34,26 34,50 14,40" fill="var(--anat-left)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="34,26 54,16 54,40 34,50" fill="var(--anat-right)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="34,12 43,16.5 34,21 25,16.5" fill="var(--brand)"/>
      <line x1="20" y1="31" x2="29" y2="35.5" stroke="var(--brand)" stroke-width="1.6"/>
      <line x1="20" y1="36" x2="29" y2="40.5" stroke="var(--anat-stroke)" stroke-width="1.2"/>
    </svg>`,
    tokens: `<svg class="kpi-svg" viewBox="0 0 68 58" fill="none">
      <polygon points="34,9 58,21 34,33 10,21" fill="var(--anat-top)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="10,21 34,33 34,46 10,34" fill="var(--anat-left)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polygon points="34,33 58,21 58,34 34,46" fill="var(--anat-right)" stroke="var(--anat-stroke)" stroke-width="1"/>
      <polyline points="24,21 31,25 44,17" stroke="var(--brand)" stroke-width="2.2" fill="none"/>
    </svg>`,
  };

  /* PKCE WebCrypto Helpers for Built-in Sandbox */
  function base64UrlEncode(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function decodeJwtSegment(seg) {
    try {
      const b64 = seg.replace(/-/g, '+').replace(/_/g, '/');
      const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
      const json = decodeURIComponent(
        atob(b64 + pad)
          .split('')
          .map((c) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
          .join('')
      );
      return JSON.parse(json);
    } catch (_) {
      return null;
    }
  }

  async function createBrowserPkce() {
    const raw = new Uint8Array(36);
    crypto.getRandomValues(raw);
    const verifier = base64UrlEncode(raw);
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
    const challenge = base64UrlEncode(new Uint8Array(digest));
    return { verifier, challenge };
  }

  /* Entry Initialization */
  async function boot() {
    initTheme();
    try {
      state.publicCfg = await apiFetch('/api/v1/auth/public-config');
      document.getElementById('hdr-version').textContent = 'v' + state.publicCfg.version;
      document.getElementById('hdr-issuer').textContent = state.publicCfg.issuer;
      if (state.publicCfg.ldap_enabled) {
        document.getElementById('login-source-hint').textContent = '支持本地 SQLite 与企业 LDAP 联合认证';
      }
    } catch (_) {}

    state.me = await apiFetch('/api/v1/auth/me');
    updateHeaderAuth();

    const params = new URLSearchParams(window.location.search);
    const view = params.get('view');

    // Check if returning from Built-in PKCE Sandbox OAuth 2.1 callback (?code=...&state=ca_sbx_...)
    const code = params.get('code');
    const st = params.get('state');
    const oauthErr = params.get('error');
    if ((code || oauthErr) && st && st.startsWith('ca_sbx_')) {
      await finishSandboxCallback(params);
      window.history.replaceState({}, '', `${BASE_PATH}/`);
      if (state.me && state.me.authenticated) {
        state.activeTab = 'sandbox';
        enterConsole();
        return;
      }
    }

    if (view === 'consent') {
      if (!state.me || !state.me.authenticated) {
        const ret = withBase('/oauth2/authorize?') + params.toString().replace(/(^|&)view=consent(&|$)/, '$1').replace(/^&|&$/g, '');
        showLoginView(ret, params.get('login_hint'));
        return;
      }
      await showConsentView(params);
      return;
    }

    if (view === 'login' || !state.me || !state.me.authenticated) {
      showLoginView(params.get('return_to'), params.get('login_hint'), params.get('logged_out') === '1');
      return;
    }

    enterConsole();
  }

  function updateHeaderAuth() {
    const badge = document.getElementById('hdr-user-badge');
    const btnLogout = document.getElementById('btn-logout');
    if (state.me && state.me.authenticated && state.me.user) {
      const roleTag = state.me.is_admin ? ' · 管理员' : '';
      badge.textContent = `${state.me.user.username}${roleTag}`;
      badge.classList.remove('hidden');
      btnLogout.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
      btnLogout.classList.add('hidden');
    }
  }

  document.getElementById('btn-logout').addEventListener('click', async () => {
    await apiFetch('/api/v1/auth/logout', { method: 'POST' });
    state.me = { authenticated: false };
    updateHeaderAuth();
    showLoginView(null, null, true);
  });

  /* View 1: Hosted SSO Login */
  function showLoginView(returnTo, loginHint, loggedOut = false) {
    document.getElementById('view-consent').classList.add('hidden');
    document.getElementById('view-console').classList.add('hidden');
    document.getElementById('view-login').classList.remove('hidden');
    setHostedView(true, '登录 · 苍灵统一认证中心');

    const clientBox = document.getElementById('login-client');
    const clientInfo = describeAuthorizeReturn(returnTo);
    if (clientInfo && clientBox) {
      document.getElementById('login-client-host').textContent = clientInfo.host || clientInfo.clientId;
      document.getElementById('login-client-id').textContent = clientInfo.clientId ? `应用 ID：${clientInfo.clientId}` : '';
      clientBox.classList.remove('hidden');
    } else if (clientBox) {
      clientBox.classList.add('hidden');
    }

    const cancelBtn = document.getElementById('btn-login-cancel');
    if (cancelBtn) {
      cancelBtn.classList.toggle('hidden', !IS_POPUP);
      cancelBtn.onclick = () => window.close();
    }

    const pwdInput = document.getElementById('inp-login-pwd');
    const pwdToggle = document.getElementById('btn-login-pwd-toggle');
    if (pwdToggle && pwdInput) {
      pwdInput.type = 'password';
      pwdToggle.classList.remove('is-on');
      pwdToggle.onclick = () => {
        const show = pwdInput.type === 'password';
        pwdInput.type = show ? 'text' : 'password';
        pwdToggle.classList.toggle('is-on', show);
        pwdToggle.setAttribute('aria-label', show ? '隐藏密码' : '显示密码');
        pwdToggle.title = show ? '隐藏密码' : '显示密码';
        pwdInput.focus();
      };
    }

    const alertEl = document.getElementById('login-alert');
    if (loggedOut) {
      alertEl.className = 'alert-box alert-ok';
      alertEl.textContent = '您已安全退出统一身份会话。';
      alertEl.classList.remove('hidden');
    } else {
      alertEl.classList.add('hidden');
    }
    if (loginHint) {
      document.getElementById('inp-login-user').value = loginHint;
    }
    setTimeout(() => {
      const userInp = document.getElementById('inp-login-user');
      (userInp.value ? pwdInput : userInp).focus();
    }, 60);
    if (returnTo && (returnTo.startsWith('/oauth2/authorize') || returnTo.startsWith('/auth/oauth2/authorize'))) {
      document.getElementById('login-subtitle').textContent = '完成身份认证以继续应用 OAuth 2.1 授权';
    }

    const form = document.getElementById('form-login');
    form.onsubmit = async (e) => {
      e.preventDefault();
      alertEl.classList.add('hidden');
      const btn = document.getElementById('btn-login-submit');
      const idleLabel = '登录并继续';
      btn.disabled = true;
      btn.textContent = '正在验证身份…';
      let redirecting = false;
      try {
        const username = document.getElementById('inp-login-user').value.trim();
        const password = document.getElementById('inp-login-pwd').value;
        const res = await apiFetch('/api/v1/auth/login', {
          method: 'POST',
          json: { username, password },
        });
        state.me = {
          authenticated: true,
          is_admin: res.is_admin,
          session_id: res.session_id,
          user: res.user,
        };
        document.getElementById('inp-login-pwd').value = '';
        updateHeaderAuth();
        if (returnTo && returnTo.startsWith('/')) {
          redirecting = true;
          btn.textContent = '登录成功，正在返回应用…';
          window.location.href = withBase(returnTo);
          return;
        }
        window.history.replaceState({}, '', `${BASE_PATH}/`);
        enterConsole();
      } catch (err) {
        alertEl.className = 'alert-box alert-error';
        alertEl.textContent = err.message;
        alertEl.classList.remove('hidden');
      } finally {
        if (!redirecting) {
          btn.disabled = false;
          btn.textContent = idleLabel;
        }
      }
    };
  }

  /* View 2: Hosted OAuth 2.1 Consent */
  async function showConsentView(params) {
    document.getElementById('view-login').classList.add('hidden');
    document.getElementById('view-console').classList.add('hidden');
    document.getElementById('view-consent').classList.remove('hidden');
    setHostedView(true, '授权 · 苍灵统一认证中心');

    const authObj = {};
    for (const [k, v] of params.entries()) {
      if (k !== 'view') {
        authObj[k] = k === 'max_age' ? Number(v) : v;
      }
    }
    const qs = new URLSearchParams(authObj).toString();
    const alertEl = document.getElementById('consent-alert');
    alertEl.classList.add('hidden');

    try {
      const ctx = await apiFetch(`/api/v1/auth/consent-context?${qs}`);
      document.getElementById('consent-client-name').textContent = `${ctx.client_name} 请求访问授权`;
      document.getElementById('consent-redirect-host').textContent = `回调域: ${ctx.redirect_host} · ID: ${ctx.client_id}`;
      document.getElementById('consent-username').textContent = `${ctx.user.display_name || ctx.user.username} (${ctx.user.username})`;

      const ul = document.getElementById('consent-scope-list');
      ul.innerHTML = ctx.scopes
        .map(
          (s) => `<li>
            <span class="mono" style="font-weight:600;font-size:12.5px;color:var(--ink);">${esc(s.name)}</span>
            <span style="font-size:12px;color:var(--ink-2);">${esc(s.description)}</span>
          </li>`
        )
        .join('');

      const approveBtn = document.getElementById('btn-consent-approve');
      const denyBtn = document.getElementById('btn-consent-deny');
      const submitDecision = async (approved) => {
        const remember = document.getElementById('chk-consent-remember').checked;
        approveBtn.disabled = true;
        denyBtn.disabled = true;
        (approved ? approveBtn : denyBtn).textContent = approved ? '正在授权…' : '正在返回…';
        try {
          const res = await apiFetch('/api/v1/auth/consent-decision', {
            method: 'POST',
            json: { approved, remember, authorize: authObj },
          });
          window.location.href = res.redirect_to;
        } catch (err) {
          approveBtn.disabled = false;
          denyBtn.disabled = false;
          approveBtn.textContent = '同意并授权';
          denyBtn.textContent = '拒绝';
          alertEl.textContent = err.message;
          alertEl.classList.remove('hidden');
        }
      };

      document.getElementById('btn-consent-approve').onclick = () => submitDecision(true);
      document.getElementById('btn-consent-deny').onclick = () => submitDecision(false);
      document.getElementById('btn-consent-switch-user').onclick = async () => {
        await apiFetch('/api/v1/auth/logout', { method: 'POST' });
        state.me = { authenticated: false };
        updateHeaderAuth();
        showLoginView(withBase(`/oauth2/authorize?${qs}`));
      };
    } catch (err) {
      alertEl.textContent = err.message;
      alertEl.classList.remove('hidden');
    }
  }

  /* View 3: Management & Self-Service Console */
  function enterConsole() {
    document.getElementById('view-login').classList.add('hidden');
    document.getElementById('view-consent').classList.add('hidden');
    document.getElementById('view-console').classList.remove('hidden');
    setHostedView(false, '苍灵统一认证中心 · Cangling Auth');

    const adminNav = document.getElementById('nav-admin-section');
    if (state.me.is_admin) {
      adminNav.classList.remove('hidden');
    } else {
      adminNav.classList.add('hidden');
      if (!['sandbox', 'account'].includes(state.activeTab)) {
        state.activeTab = 'account';
      }
    }

    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.onclick = () => {
        state.activeTab = btn.dataset.tab;
        syncNavHighlight();
        renderActiveTab();
      };
    });
    syncNavHighlight();
    renderActiveTab();
  }

  function syncNavHighlight() {
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === state.activeTab);
    });
  }

  async function renderActiveTab() {
    const stage = document.getElementById('stage-content');
    stage.innerHTML = `<div class="anat-panel" style="color:var(--ink-2);">加载数据中…</div>`;
    try {
      switch (state.activeTab) {
        case 'overview':
          await renderOverview(stage);
          break;
        case 'users':
          await renderUsersAndOrgs(stage);
          break;
        case 'roles':
          await renderRolesAndScopes(stage);
          break;
        case 'clients':
          await renderClientsAndDcr(stage);
          break;
        case 'ldap':
          await renderLdapSettings(stage);
          break;
        case 'keys':
          await renderSigningKeys(stage);
          break;
        case 'audit':
          await renderSessionsAndAudit(stage);
          break;
        case 'sandbox':
          await renderPkceSandbox(stage);
          break;
        case 'account':
          await renderAccountCenter(stage);
          break;
      }
    } catch (err) {
      stage.innerHTML = `<div class="anat-panel"><div class="alert-box alert-error" style="margin:0;">加载失败：${esc(err.message)}</div></div>`;
    }
  }

  /* Tab 1: Overview & Protocol Topology */
  async function renderOverview(stage) {
    const ov = await apiFetch('/api/v1/admin/overview');
    const iss = ov.issuer_url.replace(/\/$/, '');
    const endpoints = [
      ['OIDC Discovery 1.0', `${iss}/.well-known/openid-configuration`],
      ['RFC 8414 AS Metadata', `${iss}/.well-known/oauth-authorization-server`],
      ['JWKS 公钥端点', `${iss}/oauth2/jwks`],
      ['OAuth 2.1 授权端点 (PKCE S256)', `${iss}/oauth2/authorize`],
      ['OAuth 2.1 令牌签发与轮换端点', `${iss}/oauth2/token`],
      ['OIDC UserInfo 用户声明端点', `${iss}/oauth2/userinfo`],
      ['RFC 7662 Token 自省端点', `${iss}/oauth2/introspect`],
      ['RFC 7009 Token 吊销端点', `${iss}/oauth2/revoke`],
      ['RFC 7591 动态客户端注册 (DCR)', `${iss}/oauth2/register`],
      ['OIDC RP-Initiated 单点登出', `${iss}/oauth2/logout`],
    ];

    stage.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi-card">
          ${KPI_SVGS.users}
          <div class="kpi-meta">
            <div class="kpi-label">注册用户 / 组织</div>
            <div class="kpi-val">${ov.total_users} <span style="font-size:13px;font-weight:500;color:var(--ink-2);">/ ${ov.total_orgs}</span></div>
            <div class="kpi-sub">LDAP 同步 ${ov.ldap_users} 人 · 活跃会话 ${ov.active_sso_sessions}</div>
          </div>
        </div>
        <div class="kpi-card">
          ${KPI_SVGS.clients}
          <div class="kpi-meta">
            <div class="kpi-label">OAuth 2.1 活跃应用</div>
            <div class="kpi-val">${ov.active_clients}</div>
            <div class="kpi-sub">DCR 注册 ${ov.dcr_clients} · 活跃刷新链 ${ov.active_refresh_families}</div>
          </div>
        </div>
        <div class="kpi-card">
          ${KPI_SVGS.keys}
          <div class="kpi-meta">
            <div class="kpi-label">当前签名密钥 (${esc(ov.active_key_alg)})</div>
            <div class="kpi-val" style="font-size:15px;">${esc(ov.active_key_kid)}</div>
            <div class="kpi-sub">过渡保留公钥 (Retired): ${ov.retired_keys_count}</div>
          </div>
        </div>
        <div class="kpi-card">
          ${KPI_SVGS.tokens}
          <div class="kpi-meta">
            <div class="kpi-label">近 24h 令牌签发</div>
            <div class="kpi-val" style="color:var(--brand);">${ov.tokens_issued_24h}</div>
            <div class="kpi-sub">累计失败/拦截事件: ${ov.security_alerts_total}</div>
          </div>
        </div>
      </div>

      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">OAuth 2.1 / OIDC 协议认证流水线</h2>
          <div class="panel-actions">
            <span class="badge ${ov.ldap_enabled ? 'badge-ok' : ''}">LDAP: ${ov.ldap_enabled ? '已启用' : '未启用'}</span>
            <span class="badge ${ov.dcr_enabled ? 'badge-info' : ''}">DCR: ${ov.dcr_enabled ? (ov.dcr_mode === 'open' ? '开放自注册' : '需初始令牌') : '已关闭'}</span>
            <button class="btn btn-sm" id="btn-ov-refresh" type="button">刷新</button>
          </div>
        </div>
        <svg viewBox="0 0 960 132" style="width:100%;height:auto;display:block;">
          <g font-family="var(--mono)" font-size="11" fill="var(--ink-3)">
            <text x="20" y="18">01 · 身份源核验</text>
            <text x="260" y="18">02 · 授权与强制 PKCE</text>
            <text x="515" y="18">03 · JWS 令牌签发</text>
            <text x="755" y="18">04 · 轮换自省与 SQLite WAL</text>
            <line x1="16" y1="27" x2="944" y2="27" stroke="var(--line)" stroke-width="1"/>
          </g>
          <!-- Box 1 -->
          <rect x="16" y="42" width="204" height="74" fill="var(--bg)" stroke="var(--anat-card-line)"/>
          <text x="30" y="65" font-size="13" font-weight="650" fill="var(--ink)">本地账号 + LDAP 联合</text>
          <text x="30" y="86" font-size="11.5" fill="var(--ink-2)">Argon2id / RFC 4511 Bind</text>
          <text x="30" y="104" font-size="11" font-family="var(--mono)" fill="var(--brand)">用户 ${ov.total_users} · 会话 ${ov.active_sso_sessions}</text>

          <line x1="220" y1="79" x2="254" y2="79" stroke="var(--anat-stroke)" stroke-width="1.2"/>
          <circle cx="237" cy="79" r="3" fill="var(--brand)"/>

          <!-- Box 2 -->
          <rect x="254" y="42" width="220" height="74" fill="var(--bg)" stroke="var(--anat-card-line)"/>
          <text x="268" y="65" font-size="13" font-weight="650" fill="var(--ink)">OAuth 2.1 授权端点</text>
          <text x="268" y="86" font-size="11.5" fill="var(--ink-2)">精确回调 · 强制 S256 · 单次码</text>
          <text x="268" y="104" font-size="11" font-family="var(--mono)" fill="var(--ink-3)">淘汰 Implicit / ROPC</text>

          <line x1="474" y1="79" x2="508" y2="79" stroke="var(--anat-stroke)" stroke-width="1.2"/>
          <circle cx="491" cy="79" r="3" fill="var(--brand)"/>

          <!-- Box 3 -->
          <rect x="508" y="42" width="210" height="74" fill="var(--bg)" stroke="var(--anat-card-line)"/>
          <text x="522" y="65" font-size="13" font-weight="650" fill="var(--ink)">ID Token &amp; Access JWT</text>
          <text x="522" y="86" font-size="11.5" fill="var(--ink-2)">at_hash · nonce · roles/org</text>
          <text x="522" y="104" font-size="11" font-family="var(--mono)" fill="var(--brand)">${esc(ov.active_key_alg)} · ${esc(ov.active_key_kid)}</text>

          <line x1="718" y1="79" x2="750" y2="79" stroke="var(--anat-stroke)" stroke-width="1.2"/>
          <circle cx="734" cy="79" r="3" fill="var(--brand)"/>

          <!-- Box 4 -->
          <rect x="750" y="42" width="194" height="74" fill="var(--bg)" stroke="var(--anat-card-line)"/>
          <text x="764" y="65" font-size="13" font-weight="650" fill="var(--ink)">家族轮换 &amp; 重放熔断</text>
          <text x="764" y="86" font-size="11.5" fill="var(--ink-2)">JWKS 离线验签 · RFC 7662</text>
          <text x="764" y="104" font-size="11" font-family="var(--mono)" fill="var(--ink-3)">SQLite WAL 持久化</text>
        </svg>
      </section>

      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">标准协议端点清单</h2>
          <div class="panel-actions">
            <button class="btn btn-sm btn-primary" id="btn-goto-sandbox" type="button">打开 PKCE 联调沙箱</button>
          </div>
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead>
              <tr><th>协议规范</th><th>端点 URL</th><th style="width:90px;">操作</th></tr>
            </thead>
            <tbody>
              ${endpoints
                .map(
                  ([label, url]) => `<tr>
                    <td style="font-weight:600;">${esc(label)}</td>
                    <td class="mono">${esc(url)}</td>
                    <td><button class="btn btn-sm btn-copy-url" data-url="${esc(url)}" type="button">复制</button></td>
                  </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>
    `;

    document.getElementById('btn-ov-refresh').onclick = () => renderOverview(stage);
    document.getElementById('btn-goto-sandbox').onclick = () => {
      state.activeTab = 'sandbox';
      syncNavHighlight();
      renderActiveTab();
    };
    stage.querySelectorAll('.btn-copy-url').forEach((btn) => {
      btn.onclick = () => {
        navigator.clipboard.writeText(btn.dataset.url).then(() => {
          btn.textContent = '已复制';
          setTimeout(() => (btn.textContent = '复制'), 1200);
        });
      };
    });
  }

  /* Hierarchical Organization Tree Helpers */
  function buildOrgTreeFlat(orgs) {
    const byId = new Map(orgs.map((o) => [o.id, o]));
    const childrenMap = new Map();
    const roots = [];
    orgs.forEach((o) => {
      const pid = o.parent_id && byId.has(o.parent_id) && o.parent_id !== o.id ? o.parent_id : null;
      if (!pid) {
        roots.push(o);
      } else {
        if (!childrenMap.has(pid)) childrenMap.set(pid, []);
        childrenMap.get(pid).push(o);
      }
    });

    const flat = [];
    const pathMap = {};
    const descendantSetMap = {};

    function visit(org, depth, ancestorNames, isLast) {
      const pathNames = [...ancestorNames, org.name];
      pathMap[org.id] = pathNames.join(' / ');
      const kids = childrenMap.get(org.id) || [];
      const node = {
        org,
        depth,
        isLast,
        pathLabel: pathMap[org.id],
        childCount: kids.length,
        subtreeMembers: org.member_count || 0,
      };
      flat.push(node);

      const descIds = new Set([org.id]);
      kids.forEach((child, idx) => {
        const childNode = visit(child, depth + 1, pathNames, idx + 1 === kids.length);
        node.subtreeMembers += childNode.subtreeMembers;
        descendantSetMap[child.id].forEach((did) => descIds.add(did));
      });
      descendantSetMap[org.id] = descIds;
      return node;
    }

    roots.forEach((r, idx) => visit(r, 0, [], idx + 1 === roots.length));
    return { flat, pathMap, descendantSetMap };
  }

  function buildOrgSelectOptionsHtml(orgs, selectedId, excludeRootOfId = null) {
    const { flat, descendantSetMap } = buildOrgTreeFlat(orgs);
    const excluded = excludeRootOfId && descendantSetMap[excludeRootOfId] ? descendantSetMap[excludeRootOfId] : new Set();
    return flat
      .filter((n) => !excluded.has(n.org.id))
      .map((n) => {
        const indent = n.depth > 0 ? `${'\u00A0\u00A0\u00A0'.repeat(n.depth - 1)}└─ ` : '';
        const ouHint = n.org.ldap_ou_dn ? ` [LDAP: ${n.org.ldap_ou_dn.split(',')[0]}]` : '';
        const sel = n.org.id === selectedId ? 'selected' : '';
        return `<option value="${esc(n.org.id)}" ${sel}>${indent}${esc(n.org.name)} (${esc(n.org.slug)})${esc(ouHint)}</option>`;
      })
      .join('');
  }

  /* Tab 2: Users & Organizations (Sub-tabs: 1. 用户管理 [15/page]  2. 组织与层级 [Tree + LDAP OU]) */
  async function renderUsersAndOrgs(stage) {
    const USER_PAGE_SIZE = 15;
    const qs = new URLSearchParams({
      page: String(state.userPage),
      page_size: String(USER_PAGE_SIZE),
      q: state.userSearch,
    });
    if (state.userOrgFilter) qs.set('org_id', state.userOrgFilter);
    if (state.userSourceFilter) qs.set('auth_source', state.userSourceFilter);

    const [userPage, orgs, roles, ldapCfg] = await Promise.all([
      apiFetch(`/api/v1/admin/users?${qs.toString()}`),
      apiFetch('/api/v1/admin/organizations'),
      apiFetch('/api/v1/admin/roles'),
      apiFetch('/api/v1/admin/ldap'),
    ]);
    state.userPage = userPage.page;
    const totalPages = Math.max(1, Math.ceil(userPage.total / userPage.page_size));
    const hasLdap = Boolean(ldapCfg && ldapCfg.url);
    const isUsersTab = state.usersOrgsSubTab !== 'orgs';
    const { flat: orgTreeNodes, pathMap: orgPathMap } = buildOrgTreeFlat(orgs);
    const defaultRootContainer =
      (ldapCfg && (ldapCfg.user_ou_dn || (ldapCfg.base_dn ? `ou=users,${ldapCfg.base_dn}` : ''))) || '';

    const subTabBarHtml = `
      <div class="subtab-bar">
        <button class="subtab-btn ${isUsersTab ? 'active' : ''}" data-subtab="users" type="button">
          <span>用户管理</span>
          <span class="subtab-count">${userPage.total}</span>
        </button>
        <button class="subtab-btn ${!isUsersTab ? 'active' : ''}" data-subtab="orgs" type="button">
          <span>组织与层级</span>
          <span class="subtab-count">${orgs.length}</span>
        </button>
      </div>
    `;

    const usersPanelHtml = `
      <section class="anat-panel">
        <div class="panel-head" style="flex-wrap:wrap;">
          <h2 class="panel-title">用户管理 (共 ${userPage.total} 个)</h2>
          <div class="panel-actions" style="flex-wrap:wrap;">
            <select id="sel-user-org" class="input" style="width:190px;height:31px;padding:3px 8px;">
              <option value="">全部组织 (含子组织)</option>
              ${buildOrgSelectOptionsHtml(orgs, state.userOrgFilter)}
            </select>
            <select id="sel-user-src" class="input" style="width:116px;height:31px;padding:3px 8px;">
              <option value="" ${!state.userSourceFilter ? 'selected' : ''}>全部来源</option>
              <option value="local" ${state.userSourceFilter === 'local' ? 'selected' : ''}>LOCAL 本地</option>
              <option value="ldap" ${state.userSourceFilter === 'ldap' ? 'selected' : ''}>LDAP 目录</option>
            </select>
            <input id="inp-user-search" class="input" style="width:195px;height:31px;" placeholder="搜索用户名 / 姓名 / 邮箱 / DN" value="${esc(state.userSearch)}" />
            <button class="btn" id="btn-user-search" type="button">查询</button>
            ${hasLdap ? '<button class="btn" id="btn-users-sync-ldap" type="button">从 LDAP 源同步</button>' : ''}
            ${hasLdap ? '<button class="btn" id="btn-new-ldap-user" type="button">+ 新建 LDAP 账号</button>' : ''}
            <button class="btn btn-primary" id="btn-new-user" type="button">+ 新建本地用户</button>
          </div>
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead>
              <tr>
                <th>用户名 / OIDC sub</th>
                <th>姓名 &amp; 联系方式</th>
                <th>来源</th>
                <th>所属组织 (层级)</th>
                <th>角色 (roles)</th>
                <th>状态</th>
                <th>最近登录</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${
                userPage.items.length === 0
                  ? '<tr><td colspan="8" style="color:var(--ink-3);">未检索到符合条件的用户账号。</td></tr>'
                  : userPage.items
                      .map(
                        (u) => `<tr>
                          <td>
                            <div style="font-weight:650;">${esc(u.username)}</div>
                            <div class="mono" style="font-size:11px;color:var(--ink-3);">${esc(u.id)}</div>
                            ${u.ldap_dn ? `<div class="mono" style="font-size:11px;color:var(--ink-2);" title="${esc(u.ldap_dn)}">DN: ${esc(u.ldap_dn)}</div>` : ''}
                          </td>
                          <td>
                            <div>${esc(u.display_name || '—')}</div>
                            <div class="mono" style="font-size:11.5px;color:var(--ink-2);">${esc(u.email || '—')}${u.phone ? ` · ${esc(u.phone)}` : ''}</div>
                          </td>
                          <td><span class="badge ${u.auth_source === 'ldap' ? 'badge-info' : ''}">${esc(u.auth_source.toUpperCase())}</span></td>
                          <td>${esc(orgPathMap[u.org_id] || u.org_name || u.org_id || '—')}</td>
                          <td>${u.roles.map((r) => `<span class="badge ${r === 'admin' ? 'badge-ok' : ''}">${esc(r)}</span>`).join('') || '—'}</td>
                          <td><span class="badge ${u.status === 'active' ? 'badge-ok' : 'badge-danger'}">${u.status === 'active' ? '正常' : '已停用'}</span></td>
                          <td class="mono" style="font-size:11.5px;color:var(--ink-2);">${fmtTs(u.last_login_at)}</td>
                          <td>
                            <div style="display:flex;gap:5px;">
                              <button class="btn btn-sm btn-edit-user" data-id="${esc(u.id)}" type="button">编辑</button>
                              <button class="btn btn-sm btn-pwd-user" data-id="${esc(u.id)}" type="button">重置密码</button>
                              ${u.id !== state.me.user.id ? `<button class="btn btn-sm btn-danger btn-del-user" data-id="${esc(u.id)}" type="button">删除</button>` : ''}
                            </div>
                          </td>
                        </tr>`
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
        <div class="pager-bar">
          <span style="font-size:12px;color:var(--ink-2);">第 ${userPage.page} / ${totalPages} 页 · 每页 ${userPage.page_size} 个 (共 ${userPage.total} 个)</span>
          <div class="pager-btns">${buildCompactPagerHtml(userPage.page, totalPages)}</div>
        </div>
      </section>
    `;

    const orgsPanelHtml = `
      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">多级组织架构与 LDAP 子目录 (OU) 映射 (${orgs.length})</h2>
          <div class="panel-actions">
            ${hasLdap ? '<button class="btn" id="btn-orgs-sync-ldap" type="button">从 LDAP 同步子目录与账号</button>' : ''}
            <button class="btn btn-primary" id="btn-new-org" type="button">+ 新建组织</button>
          </div>
        </div>
        <div style="font-size:12.5px;color:var(--ink-2);margin-bottom:12px;">
          提示：可点击任意组织右侧的 <strong>「+ 子组织」</strong> 逐级创建多级部门树。启用 LDAP 后，创建子组织将自动在上游 OpenLDAP 中生成对应的 <span class="mono">ou=...,${esc(defaultRootContainer || 'ou=users,dc=...')}</span> 目录节点；在组织间调整 LDAP 账号时也会通过 <span class="mono">ModifyDN</span> 自动迁移其目录条目。
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead>
              <tr>
                <th>组织层级与名称</th>
                <th>标识 (ID / Slug)</th>
                <th>映射 LDAP 目录节点 (organizationalUnit)</th>
                <th>成员数</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${orgTreeNodes
                .map((node) => {
                  const o = node.org;
                  const branchPrefix =
                    node.depth > 0
                      ? `<span class="mono" style="color:var(--ink-3);margin-right:5px;">${node.isLast ? '└─' : '├─'}</span>`
                      : '';
                  let ldapCell = '<span style="color:var(--ink-3);font-size:12px;">未映射</span>';
                  if (o.ldap_ou_dn) {
                    ldapCell = `<span class="badge badge-info" style="text-transform:none;">${esc(o.ldap_ou_dn)}</span>`;
                  } else if (o.id === 'org-cangling' && defaultRootContainer) {
                    ldapCell = `<span class="mono" style="font-size:11.5px;color:var(--ink-2);">默认根容器 (${esc(defaultRootContainer)})</span>`;
                  }
                  const memberText =
                    node.childCount > 0
                      ? `${o.member_count} <span style="color:var(--ink-3);font-size:11.5px;">(含下级 ${node.subtreeMembers})</span>`
                      : String(o.member_count);

                  return `<tr>
                    <td style="padding-left:${10 + node.depth * 22}px;">
                      <div style="font-weight:650;">${branchPrefix}${esc(o.name)}</div>
                      ${o.description ? `<div style="font-size:11.5px;color:var(--ink-3);padding-left:${node.depth > 0 ? '20px' : '0'};">${esc(o.description)}</div>` : ''}
                    </td>
                    <td>
                      <div class="mono" style="font-size:12px;">${esc(o.id)}</div>
                      <div class="mono" style="font-size:11px;color:var(--ink-3);">slug: ${esc(o.slug)}</div>
                    </td>
                    <td>${ldapCell}</td>
                    <td class="mono">${memberText}</td>
                    <td>
                      <div style="display:flex;gap:5px;flex-wrap:wrap;">
                        <button class="btn btn-sm btn-sub-org" data-id="${esc(o.id)}" type="button">+ 子组织</button>
                        <button class="btn btn-sm btn-edit-org" data-id="${esc(o.id)}" type="button">编辑</button>
                        ${
                          o.id !== 'org-cangling'
                            ? `<button class="btn btn-sm btn-danger btn-del-org" data-id="${esc(o.id)}" type="button">删除</button>`
                            : ''
                        }
                      </div>
                    </td>
                  </tr>`;
                })
                .join('')}
            </tbody>
          </table>
        </div>
      </section>
    `;

    stage.innerHTML = subTabBarHtml + (isUsersTab ? usersPanelHtml : orgsPanelHtml);

    stage.querySelectorAll('.subtab-btn').forEach((btn) => {
      btn.onclick = () => {
        if (state.usersOrgsSubTab === btn.dataset.subtab) return;
        state.usersOrgsSubTab = btn.dataset.subtab;
        renderUsersAndOrgs(stage);
      };
    });

    const runSyncShortcut = async (b) => {
      b.disabled = true;
      const origText = b.textContent;
      b.textContent = '同步中…';
      try {
        const res = await apiFetch('/api/v1/admin/ldap/sync', { method: 'POST', json: {} });
        await renderUsersAndOrgs(stage);
        showNotice('LDAP 同步完成', res.message);
      } catch (err) {
        b.disabled = false;
        b.textContent = origText;
        showNotice('LDAP 同步失败', err.message);
      }
    };

    if (isUsersTab) {
      const applyUserFilters = () => {
        state.userOrgFilter = document.getElementById('sel-user-org').value;
        state.userSourceFilter = document.getElementById('sel-user-src').value;
        state.userSearch = document.getElementById('inp-user-search').value.trim();
        state.userPage = 1;
        renderUsersAndOrgs(stage);
      };
      document.getElementById('btn-user-search').onclick = applyUserFilters;
      document.getElementById('sel-user-org').onchange = applyUserFilters;
      document.getElementById('sel-user-src').onchange = applyUserFilters;
      document.getElementById('inp-user-search').onkeydown = (e) => {
        if (e.key === 'Enter') applyUserFilters();
      };

      document.getElementById('btn-new-user').onclick = () =>
        openCreateUserModal(
          orgs,
          roles,
          () => renderUsersAndOrgs(stage),
          'local',
          ldapCfg,
          state.userOrgFilter || null
        );
      const btnNewLdapUser = document.getElementById('btn-new-ldap-user');
      if (btnNewLdapUser) {
        btnNewLdapUser.onclick = () =>
          openCreateUserModal(
            orgs,
            roles,
            () => renderUsersAndOrgs(stage),
            'ldap',
            ldapCfg,
            state.userOrgFilter || null
          );
      }
      const btnUsersSyncLdap = document.getElementById('btn-users-sync-ldap');
      if (btnUsersSyncLdap) {
        btnUsersSyncLdap.onclick = (e) => runSyncShortcut(e.currentTarget);
      }

      stage.querySelectorAll('.btn-edit-user').forEach((btn) => {
        btn.onclick = () => {
          const u = userPage.items.find((x) => x.id === btn.dataset.id);
          if (u) openEditUserModal(u, orgs, roles, () => renderUsersAndOrgs(stage));
        };
      });
      stage.querySelectorAll('.btn-pwd-user').forEach((btn) => {
        btn.onclick = () => {
          const u = userPage.items.find((x) => x.id === btn.dataset.id);
          if (u) openResetPasswordModal(u);
        };
      });
      stage.querySelectorAll('.btn-del-user').forEach((btn) => {
        btn.onclick = () => {
          const u = userPage.items.find((x) => x.id === btn.dataset.id);
          if (u) openDeleteUserModal(u, () => renderUsersAndOrgs(stage));
        };
      });
      stage.querySelectorAll('.page-btn[data-page]').forEach((btn) => {
        btn.onclick = () => {
          state.userPage = Number(btn.dataset.page);
          renderUsersAndOrgs(stage);
        };
      });
    } else {
      const btnOrgsSyncLdap = document.getElementById('btn-orgs-sync-ldap');
      if (btnOrgsSyncLdap) {
        btnOrgsSyncLdap.onclick = (e) => runSyncShortcut(e.currentTarget);
      }

      document.getElementById('btn-new-org').onclick = () =>
        openOrgModal(null, orgs, ldapCfg, 'org-cangling', () => renderUsersAndOrgs(stage));

      stage.querySelectorAll('.btn-sub-org').forEach((btn) => {
        btn.onclick = () =>
          openOrgModal(null, orgs, ldapCfg, btn.dataset.id, () => renderUsersAndOrgs(stage));
      });

      stage.querySelectorAll('.btn-edit-org').forEach((btn) => {
        btn.onclick = () => {
          const target = orgs.find((x) => x.id === btn.dataset.id);
          if (target) openOrgModal(target, orgs, ldapCfg, null, () => renderUsersAndOrgs(stage));
        };
      });

      stage.querySelectorAll('.btn-del-org').forEach((btn) => {
        btn.onclick = () => {
          const target = orgs.find((x) => x.id === btn.dataset.id);
          if (target) openDeleteOrgModal(target, orgTreeNodes, () => renderUsersAndOrgs(stage));
        };
      });
    }
  }

  function openOrgModal(existing, orgs, ldapCfg, defaultParentId, onSaved) {
    const isEdit = Boolean(existing);
    const hasLdap = Boolean(ldapCfg && ldapCfg.url);
    const isRootBuiltin = isEdit && existing.id === 'org-cangling';
    const curParentId = isEdit ? existing.parent_id || '' : defaultParentId || '';

    showDialog({
      title: isEdit ? `编辑组织 · ${existing.name}` : defaultParentId ? '新建子组织' : '新建组织',
      bodyHtml: `
        <div class="field-grid">
          <div class="field full">
            <label>上级父组织</label>
            <select id="m-org-parent" class="input" ${isRootBuiltin ? 'disabled' : ''}>
              <option value="" ${!curParentId ? 'selected' : ''}>(无上级 · 顶层组织)</option>
              ${buildOrgSelectOptionsHtml(orgs, curParentId, isEdit ? existing.id : null)}
            </select>
          </div>
          <div class="field">
            <label>组织标识 Slug ${isEdit ? '(只读)' : '(英文/数字/短横线)'}</label>
            <input id="m-org-slug" class="input mono" value="${esc(isEdit ? existing.slug : '')}" ${isEdit ? 'disabled' : ''} placeholder="如 hq 或 jinan-rs" />
          </div>
          <div class="field">
            <label>组织名称</label>
            <input id="m-org-name" class="input" value="${esc(isEdit ? existing.name : '')}" placeholder="如 总部研发中心 / 济南遥感分部" />
          </div>
          <div class="field full">
            <label>说明 (可选)</label>
            <input id="m-org-desc" class="input" value="${esc(isEdit ? existing.description : '')}" placeholder="部门职能或备注" />
          </div>
          ${
            !isRootBuiltin
              ? `<div class="field full">
                   <label>映射 LDAP 子目录 OU DN (留空则在同步开启时按父组织自动生成 ou=&lt;slug&gt;,...)</label>
                   <input id="m-org-ou" class="input mono" value="${esc(isEdit ? existing.ldap_ou_dn || '' : '')}" placeholder="留空自动推导，如 ou=hq,ou=users,${esc((ldapCfg && ldapCfg.base_dn) || 'dc=cangling,dc=cn')}" />
                 </div>
                 ${
                   hasLdap
                     ? `<div class="field full">
                          <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
                            <input type="checkbox" id="m-org-sync-ldap" checked />
                            <span>自动在上游 LDAP 服务器中创建/同步对应的 organizationalUnit (OU) 目录节点</span>
                          </label>
                        </div>`
                     : ''
                 }`
              : ''
          }
        </div>
      `,
      buttons: [
        { label: '取消', onClick: closeModal },
        {
          label: isEdit ? '保存更改' : '创建组织',
          primary: true,
          onClick: async (btn) => {
            btn.disabled = true;
            try {
              const parent_id = document.getElementById('m-org-parent').value || null;
              const name = document.getElementById('m-org-name').value;
              const description = document.getElementById('m-org-desc').value;
              const ouInput = document.getElementById('m-org-ou');
              const syncInput = document.getElementById('m-org-sync-ldap');
              const ldap_ou_dn = ouInput ? ouInput.value.trim() || null : null;
              const sync_ldap_ou = syncInput ? syncInput.checked : false;

              if (isEdit) {
                await apiFetch(`/api/v1/admin/organizations/${encodeURIComponent(existing.id)}`, {
                  method: 'PUT',
                  json: { name, description, parent_id, ldap_ou_dn, sync_ldap_ou },
                });
              } else {
                await apiFetch('/api/v1/admin/organizations', {
                  method: 'POST',
                  json: {
                    slug: document.getElementById('m-org-slug').value,
                    name,
                    description,
                    parent_id,
                    ldap_ou_dn,
                    sync_ldap_ou,
                  },
                });
              }
              closeModal();
              onSaved();
            } catch (err) {
              btn.disabled = false;
              showNotice(isEdit ? '保存失败' : '创建失败', err.message);
            }
          },
        },
      ],
    });
  }

  function openDeleteOrgModal(org, orgTreeNodes, onDeleted) {
    const node = orgTreeNodes.find((n) => n.org.id === org.id);
    if (node && node.childCount > 0) {
      showNotice(
        '无法直接删除父组织',
        `组织 "${org.name}" 下仍包含 ${node.childCount} 个子组织，请先删除或迁移其下级子组织。`
      );
      return;
    }
    const hasOu = Boolean(org.ldap_ou_dn);
    showDialog({
      title: `删除组织 · ${org.name}`,
      bodyHtml: `
        <div style="font-size:13.5px;line-height:1.6;margin-bottom:${hasOu ? '12px' : '0'};">
          确认删除组织 <strong>${esc(org.name)}</strong> (<span class="mono">${esc(org.id)}</span>) 吗？原归属该组织的用户将被置为无组织状态。
        </div>
        ${
          hasOu
            ? `<label style="display:flex;align-items:center;gap:7px;cursor:pointer;font-size:13px;color:var(--danger);">
                 <input type="checkbox" id="m-del-remote-ou" />
                 <span>同时删除上游 LDAP 目录中的空组织节点 (${esc(org.ldap_ou_dn)})</span>
               </label>`
            : ''
        }
      `,
      buttons: [
        { label: '取消', onClick: closeModal },
        {
          label: '确认删除',
          danger: true,
          onClick: async (btn) => {
            btn.disabled = true;
            try {
              const delOuEl = document.getElementById('m-del-remote-ou');
              const delOu = Boolean(delOuEl && delOuEl.checked);
              await apiFetch(
                `/api/v1/admin/organizations/${encodeURIComponent(org.id)}?delete_remote_ldap_ou=${delOu}`,
                { method: 'DELETE' }
              );
              closeModal();
              onDeleted();
            } catch (err) {
              btn.disabled = false;
              showNotice('删除失败', err.message);
            }
          },
        },
      ],
    });
  }

  function openCreateUserModal(
    orgs,
    roles,
    onSaved,
    defaultSource = 'local',
    ldapCfg = null,
    preferredOrgId = null
  ) {
    const isLdapDefault = defaultSource === 'ldap';
    const defOrg =
      preferredOrgId ||
      (isLdapDefault && ldapCfg && ldapCfg.default_org_id) ||
      'org-cangling';
    const defRole = (isLdapDefault && ldapCfg && ldapCfg.default_role) || 'viewer';

    showDialog({
      title: isLdapDefault ? '新建 LDAP 目录账号' : '新建账号',
      bodyHtml: `
        <div class="field-grid">
          <div class="field full">
            <label>账号存储源</label>
            <select id="m-u-source" class="input">
              <option value="local" ${!isLdapDefault ? 'selected' : ''}>本地 SQLite 账号 (Argon2id 密码哈希落库)</option>
              <option value="ldap" ${isLdapDefault ? 'selected' : ''}>LDAP 企业目录账号 (自动按所属组织落入对应 LDAP 子 OU)</option>
            </select>
          </div>
          <div class="field"><label>登录用户名 (uid / cn)</label><input id="m-u-name" class="input mono" placeholder="如 zhangsan" /></div>
          <div class="field"><label>初始密码 (至少 8 位)</label><input id="m-u-pwd" class="input" type="password" placeholder="至少 8 位字符" /></div>
          <div class="field"><label>显示姓名 (displayName)</label><input id="m-u-disp" class="input" placeholder="如 张三" /></div>
          <div class="field"><label>电子邮箱 (mail)</label><input id="m-u-mail" class="input" placeholder="zhangsan@cangling.cn" /></div>
          <div class="field"><label>联系电话 (telephoneNumber，可选)</label><input id="m-u-phone" class="input mono" placeholder="如 13800000000" /></div>
          <div class="field">
            <label>所属组织 (关联 LDAP 子 OU)</label>
            <select id="m-u-org" class="input">
              <option value="">(无组织)</option>
              ${buildOrgSelectOptionsHtml(orgs, defOrg)}
            </select>
          </div>
          <div class="field full">
            <label>分配角色</label>
            <div style="display:flex;flex-wrap:wrap;gap:12px;padding:6px 0;">
              ${roles.map((r) => `<label style="font-weight:400;display:flex;align-items:center;gap:5px;"><input type="checkbox" class="m-u-role" value="${esc(r.name)}" ${r.name === defRole ? 'checked' : ''}/> <span class="mono">${esc(r.name)}</span></label>`).join('')}
            </div>
          </div>
        </div>
      `,
      buttons: [
        { label: '取消', onClick: closeModal },
        {
          label: '创建账号',
          primary: true,
          onClick: async (btn) => {
            btn.disabled = true;
            try {
              const selectedRoles = Array.from(document.querySelectorAll('.m-u-role:checked')).map((el) => el.value);
              const auth_source = document.getElementById('m-u-source').value;
              await apiFetch('/api/v1/admin/users', {
                method: 'POST',
                json: {
                  auth_source,
                  username: document.getElementById('m-u-name').value,
                  password: document.getElementById('m-u-pwd').value,
                  display_name: document.getElementById('m-u-disp').value,
                  email: document.getElementById('m-u-mail').value,
                  phone: document.getElementById('m-u-phone').value,
                  org_id: document.getElementById('m-u-org').value || null,
                  roles: selectedRoles,
                },
              });
              closeModal();
              onSaved();
            } catch (err) {
              btn.disabled = false;
              showNotice('创建失败', err.message);
            }
          },
        },
      ],
    });
  }

  function openEditUserModal(u, orgs, roles, onSaved) {
    const isLdap = u.auth_source === 'ldap';
    showDialog({
      title: `编辑${isLdap ? ' LDAP 目录' : '本地'}账号 · ${u.username}`,
      bodyHtml: `
        <div class="field-grid">
          ${
            isLdap
              ? `<div class="field full">
                   <label>上游 LDAP 目录条目 DN</label>
                   <input class="input mono" value="${esc(u.ldap_dn || '自动按用户名解析')}" disabled />
                 </div>`
              : ''
          }
          <div class="field"><label>显示姓名${isLdap ? ' (displayName)' : ''}</label><input id="m-eu-disp" class="input" value="${esc(u.display_name)}" /></div>
          <div class="field"><label>电子邮箱${isLdap ? ' (mail)' : ''}</label><input id="m-eu-mail" class="input" value="${esc(u.email || '')}" /></div>
          <div class="field"><label>联系电话${isLdap ? ' (telephoneNumber)' : ''}</label><input id="m-eu-phone" class="input mono" value="${esc(u.phone || '')}" /></div>
          <div class="field">
            <label>所属组织${isLdap ? ' (切换组织将自动迁移 LDAP 子 OU)' : ''}</label>
            <select id="m-eu-org" class="input">
              <option value="">(无组织)</option>
              ${buildOrgSelectOptionsHtml(orgs, u.org_id || '')}
            </select>
          </div>
          <div class="field">
            <label>账号状态</label>
            <select id="m-eu-status" class="input">
              <option value="active" ${u.status === 'active' ? 'selected' : ''}>正常 (active)</option>
              <option value="disabled" ${u.status === 'disabled' ? 'selected' : ''}>停用 (disabled)</option>
            </select>
          </div>
          <div class="field full">
            <label>角色绑定</label>
            <div style="display:flex;flex-wrap:wrap;gap:12px;padding:6px 0;">
              ${roles.map((r) => `<label style="font-weight:400;display:flex;align-items:center;gap:5px;"><input type="checkbox" class="m-eu-role" value="${esc(r.name)}" ${u.roles.includes(r.name) ? 'checked' : ''}/> <span class="mono">${esc(r.name)}</span></label>`).join('')}
            </div>
          </div>
          ${
            isLdap
              ? `<div class="field full">
                   <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
                     <input type="checkbox" id="m-eu-sync-ldap" checked />
                     <span>同步将资料及所属组织子目录 (OU) 变更写回上游 LDAP 目录服务器</span>
                   </label>
                 </div>`
              : ''
          }
        </div>
      `,
      buttons: [
        { label: '取消', onClick: closeModal },
        {
          label: '保存修改',
          primary: true,
          onClick: async (btn) => {
            btn.disabled = true;
            try {
              const selectedRoles = Array.from(document.querySelectorAll('.m-eu-role:checked')).map((el) => el.value);
              const syncEl = document.getElementById('m-eu-sync-ldap');
              await apiFetch(`/api/v1/admin/users/${encodeURIComponent(u.id)}`, {
                method: 'PUT',
                json: {
                  display_name: document.getElementById('m-eu-disp').value,
                  email: document.getElementById('m-eu-mail').value,
                  email_verified: true,
                  phone: document.getElementById('m-eu-phone').value,
                  org_id: document.getElementById('m-eu-org').value || null,
                  status: document.getElementById('m-eu-status').value,
                  roles: selectedRoles,
                  sync_to_ldap: syncEl ? syncEl.checked : true,
                },
              });
              closeModal();
              onSaved();
            } catch (err) {
              btn.disabled = false;
              showNotice('保存失败', err.message);
            }
          },
        },
      ],
    });
  }

  function openResetPasswordModal(u) {
    const isLdap = u.auth_source === 'ldap';
    showDialog({
      title: `重置${isLdap ? ' LDAP 目录' : ''}密码 · ${u.username}`,
      bodyHtml: `
        <div class="field">
          <label>${isLdap ? `新密码 (将直接写回上游 LDAP 条目 ${u.ldap_dn || u.username}，至少 8 位)` : '新密码 (Argon2id 哈希落库，至少 8 位)'}</label>
          <input id="m-rp-pwd" class="input" type="password" placeholder="输入至少 8 位新密码" />
        </div>
      `,
      buttons: [
        { label: '取消', onClick: closeModal },
        {
          label: '确认重置',
          primary: true,
          onClick: async (btn) => {
            btn.disabled = true;
            try {
              const new_password = document.getElementById('m-rp-pwd').value;
              await apiFetch(`/api/v1/admin/users/${encodeURIComponent(u.id)}/reset-password`, {
                method: 'POST',
                json: { new_password },
              });
              showNotice(
                '密码已重置',
                isLdap
                  ? `已同步更新上游 LDAP 目录账号 ${u.username} 的登录密码。`
                  : `用户 ${u.username} 的本地登录密码已更新。`
              );
            } catch (err) {
              btn.disabled = false;
              showNotice('重置失败', err.message);
            }
          },
        },
      ],
    });
  }

  function openDeleteUserModal(u, onDeleted) {
    const isLdap = u.auth_source === 'ldap';
    showDialog({
      title: `删除${isLdap ? ' LDAP ' : ''}账号 · ${u.username}`,
      bodyHtml: `
        <div style="font-size:13.5px;line-height:1.6;margin-bottom:${isLdap ? '12px' : '0'};">
          确认移除账号 <strong>${esc(u.username)}</strong> 及其关联的本地 SSO 会话与授权令牌吗？
        </div>
        ${
          isLdap
            ? `<label style="display:flex;align-items:center;gap:7px;cursor:pointer;font-size:13px;color:var(--danger);">
                 <input type="checkbox" id="m-del-remote-ldap" />
                 <span>同时从上游 LDAP 目录服务器中永久删除条目 (${esc(u.ldap_dn || u.username)})</span>
               </label>`
            : ''
        }
      `,
      buttons: [
        { label: '取消', onClick: closeModal },
        {
          label: '确认删除',
          danger: true,
          onClick: async (btn) => {
            btn.disabled = true;
            try {
              const remoteEl = document.getElementById('m-del-remote-ldap');
              const delRemote = Boolean(remoteEl && remoteEl.checked);
              await apiFetch(
                `/api/v1/admin/users/${encodeURIComponent(u.id)}?delete_remote_ldap=${delRemote}`,
                { method: 'DELETE' }
              );
              closeModal();
              onDeleted();
            } catch (err) {
              btn.disabled = false;
              showNotice('删除失败', err.message);
            }
          },
        },
      ],
    });
  }

  /* Tab 3: Roles & Scopes */
  async function renderRolesAndScopes(stage) {
    const [roles, scopes] = await Promise.all([
      apiFetch('/api/v1/admin/roles'),
      apiFetch('/api/v1/admin/scopes'),
    ]);

    stage.innerHTML = `
      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">RBAC 角色定义 (${roles.length})</h2>
          <div class="panel-actions">
            <button class="btn btn-primary" id="btn-new-role" type="button">+ 新增角色</button>
          </div>
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead><tr><th>角色标识</th><th>职能描述</th><th>类型</th><th>关联用户数</th><th>操作</th></tr></thead>
            <tbody>
              ${roles
                .map(
                  (r) => `<tr>
                    <td class="mono" style="font-weight:650;">${esc(r.name)}</td>
                    <td>${esc(r.description)}</td>
                    <td><span class="badge ${r.is_builtin ? 'badge-info' : ''}">${r.is_builtin ? '系统内置' : '自定义'}</span></td>
                    <td class="mono">${r.user_count}</td>
                    <td>${r.is_builtin ? '—' : `<button class="btn btn-sm btn-danger btn-del-role" data-name="${esc(r.name)}" type="button">删除</button>`}</td>
                  </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>

      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">OAuth 2.1 / OIDC 权限域 Scopes (${scopes.length})</h2>
          <div class="panel-actions">
            <button class="btn btn-primary" id="btn-new-scope" type="button">+ 新增权限域</button>
          </div>
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead><tr><th>Scope 名称</th><th>授权同意页展示说明</th><th>默认授予</th><th>类型</th><th>操作</th></tr></thead>
            <tbody>
              ${scopes
                .map(
                  (s) => `<tr>
                    <td class="mono" style="font-weight:650;">${esc(s.name)}</td>
                    <td>${esc(s.description)}</td>
                    <td><span class="badge ${s.is_default ? 'badge-ok' : ''}">${s.is_default ? '默认' : '按需'}</span></td>
                    <td><span class="badge ${s.is_builtin ? 'badge-info' : ''}">${s.is_builtin ? '内置标准' : '自定义'}</span></td>
                    <td>${s.is_builtin ? '—' : `<button class="btn btn-sm btn-danger btn-del-scope" data-name="${esc(s.name)}" type="button">删除</button>`}</td>
                  </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>
    `;

    document.getElementById('btn-new-role').onclick = () => {
      showDialog({
        title: '新增 RBAC 角色',
        bodyHtml: `
          <div class="field-grid">
            <div class="field"><label>角色标识 (英文小写)</label><input id="m-role-name" class="input mono" placeholder="如 auditor" /></div>
            <div class="field"><label>职能说明</label><input id="m-role-desc" class="input" placeholder="如 安全与质量审计员" /></div>
          </div>
        `,
        buttons: [
          { label: '取消', onClick: closeModal },
          {
            label: '创建',
            primary: true,
            onClick: async () => {
              await apiFetch('/api/v1/admin/roles', {
                method: 'POST',
                json: {
                  name: document.getElementById('m-role-name').value,
                  description: document.getElementById('m-role-desc').value,
                },
              });
              closeModal();
              renderRolesAndScopes(stage);
            },
          },
        ],
      });
    };

    document.getElementById('btn-new-scope').onclick = () => {
      showDialog({
        title: '新增 OAuth 2.1 Scope',
        bodyHtml: `
          <div class="field-grid">
            <div class="field"><label>Scope 标识 (如 broker:publish)</label><input id="m-sc-name" class="input mono" placeholder="service:action" /></div>
            <div class="field"><label>授权页说明</label><input id="m-sc-desc" class="input" placeholder="向用户解释该权限的作用" /></div>
          </div>
        `,
        buttons: [
          { label: '取消', onClick: closeModal },
          {
            label: '创建',
            primary: true,
            onClick: async () => {
              await apiFetch('/api/v1/admin/scopes', {
                method: 'POST',
                json: {
                  name: document.getElementById('m-sc-name').value,
                  description: document.getElementById('m-sc-desc').value,
                  is_default: false,
                },
              });
              closeModal();
              renderRolesAndScopes(stage);
            },
          },
        ],
      });
    };

    stage.querySelectorAll('.btn-del-role').forEach((btn) => {
      btn.onclick = () =>
        confirmAction('删除角色', `确认删除角色 "${btn.dataset.name}" 吗？`, async () => {
          await apiFetch(`/api/v1/admin/roles/${encodeURIComponent(btn.dataset.name)}`, { method: 'DELETE' });
          await renderRolesAndScopes(stage);
        });
    });

    stage.querySelectorAll('.btn-del-scope').forEach((btn) => {
      btn.onclick = () =>
        confirmAction('删除 Scope', `确认删除权限域 "${btn.dataset.name}" 吗？`, async () => {
          await apiFetch(`/api/v1/admin/scopes/${encodeURIComponent(btn.dataset.name)}`, { method: 'DELETE' });
          await renderRolesAndScopes(stage);
        });
    });
  }

  /* Tab 4: OAuth 2.1 Clients & RFC 7591 DCR */
  async function renderClientsAndDcr(stage) {
    const [clients, dcr, scopes] = await Promise.all([
      apiFetch('/api/v1/admin/clients'),
      apiFetch('/api/v1/admin/dcr'),
      apiFetch('/api/v1/admin/scopes'),
    ]);

    stage.innerHTML = `
      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">OAuth 2.1 客户端应用 (${clients.length})</h2>
          <div class="panel-actions">
            <button class="btn btn-primary" id="btn-new-client" type="button">+ 注册应用客户端</button>
          </div>
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead>
              <tr>
                <th>应用名称 / client_id</th>
                <th>类型 &amp; 认证</th>
                <th>授权模式 (grant_types)</th>
                <th>精确回调地址 (redirect_uris)</th>
                <th>免确认</th>
                <th>来源</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${clients
                .map(
                  (c) => `<tr>
                    <td>
                      <div style="font-weight:650;">${esc(c.client_name)}</div>
                      <div class="mono" style="font-size:11.5px;color:var(--ink-2);">${esc(c.client_id)}</div>
                    </td>
                    <td>
                      <span class="badge ${c.client_type === 'confidential' ? 'badge-info' : ''}">${esc(c.client_type)}</span>
                      <div class="mono" style="font-size:11px;color:var(--ink-3);margin-top:2px;">${esc(c.token_endpoint_auth_method)} · PKCE S256</div>
                    </td>
                    <td>${c.grant_types.map((g) => `<span class="badge">${esc(g)}</span>`).join('')}</td>
                    <td class="mono" style="font-size:11.5px;max-width:260px;word-break:break-all;">${c.redirect_uris.map(esc).join('<br/>') || '—'}</td>
                    <td><span class="badge ${c.skip_consent ? 'badge-ok' : ''}">${c.skip_consent ? '一方免确认' : '需用户同意'}</span></td>
                    <td><span class="badge">${esc(c.created_via)}</span></td>
                    <td>
                      <div style="display:flex;gap:5px;flex-wrap:wrap;">
                        <button class="btn btn-sm btn-edit-client" data-id="${esc(c.client_id)}" type="button">编辑</button>
                        ${c.client_type === 'confidential' ? `<button class="btn btn-sm btn-rot-secret" data-id="${esc(c.client_id)}" data-name="${esc(c.client_name)}" type="button">轮换密钥</button>` : ''}
                        ${c.client_id !== 'cangling-pkce-sandbox' ? `<button class="btn btn-sm btn-danger btn-del-client" data-id="${esc(c.client_id)}" data-name="${esc(c.client_name)}" type="button">删除</button>` : ''}
                      </div>
                    </td>
                  </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>

      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">RFC 7591 动态客户端注册 (DCR) 策略与初始令牌</h2>
          <div class="panel-actions">
            <button class="btn" id="btn-new-dcr-token" type="button">+ 签发 DCR 初始访问令牌</button>
            <button class="btn btn-primary" id="btn-save-dcr-policy" type="button">保存 DCR 策略</button>
          </div>
        </div>
        <div class="field-grid" style="margin-bottom:14px;">
          <div class="field">
            <label>动态注册总开关</label>
            <select id="dcr-enabled" class="input">
              <option value="true" ${dcr.policy.enabled ? 'selected' : ''}>启用 (/oauth2/register)</option>
              <option value="false" ${!dcr.policy.enabled ? 'selected' : ''}>禁用</option>
            </select>
          </div>
          <div class="field">
            <label>准入认证策略</label>
            <select id="dcr-mode" class="input">
              <option value="token_required" ${dcr.policy.mode === 'token_required' ? 'selected' : ''}>需携带 Initial Access Token (推荐生产环境)</option>
              <option value="open" ${dcr.policy.mode === 'open' ? 'selected' : ''}>开放匿名自注册 (仅限受信内网/联调)</option>
            </select>
          </div>
          <div class="field full">
            <label>动态注册允许申请的最大 Scope 集合 (空格分隔)</label>
            <input id="dcr-scopes" class="input mono" value="${esc(dcr.policy.default_allowed_scopes)}" />
          </div>
          <div class="field">
            <label style="display:flex;align-items:center;gap:6px;cursor:pointer;">
              <input type="checkbox" id="dcr-allow-conf" ${dcr.policy.allow_confidential_clients ? 'checked' : ''}/>
              <span>允许动态注册机密客户端 (Confidential)</span>
            </label>
          </div>
          <div class="field">
            <label style="display:flex;align-items:center;gap:6px;cursor:pointer;">
              <input type="checkbox" id="dcr-allow-cc" ${dcr.policy.allow_client_credentials ? 'checked' : ''}/>
              <span>允许动态注册申请 client_credentials 模式</span>
            </label>
          </div>
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead><tr><th>令牌备注名称</th><th>已用次数 / 配额上限</th><th>过期时间</th><th>状态</th><th>操作</th></tr></thead>
            <tbody>
              ${
                dcr.tokens.length === 0
                  ? `<tr><td colspan="5" style="color:var(--ink-3);">暂无已签发的 DCR 初始访问令牌</td></tr>`
                  : dcr.tokens
                      .map(
                        (t) => `<tr>
                          <td style="font-weight:600;">${esc(t.name)}</td>
                          <td class="mono">${t.used_count} / ${t.max_uses ?? '∞'}</td>
                          <td class="mono">${t.expires_at ? fmtTs(t.expires_at) : '永不过期'}</td>
                          <td><span class="badge ${t.revoked_at ? 'badge-danger' : 'badge-ok'}">${t.revoked_at ? '已吊销' : '有效'}</span></td>
                          <td>${t.revoked_at ? '—' : `<button class="btn btn-sm btn-danger btn-rev-dcr" data-id="${esc(t.id)}" type="button">吊销</button>`}</td>
                        </tr>`
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </section>
    `;

    const allScopeStr = scopes.map((s) => s.name).join(' ');
    document.getElementById('btn-new-client').onclick = () =>
      openClientModal(null, allScopeStr, () => renderClientsAndDcr(stage));

    stage.querySelectorAll('.btn-edit-client').forEach((btn) => {
      btn.onclick = () => {
        const c = clients.find((x) => x.client_id === btn.dataset.id);
        if (c) openClientModal(c, allScopeStr, () => renderClientsAndDcr(stage));
      };
    });

    stage.querySelectorAll('.btn-rot-secret').forEach((btn) => {
      btn.onclick = () =>
        confirmAction(
          '轮换 Client Secret',
          `确认立即为 "${btn.dataset.name}" 生成新密钥并使旧密钥立刻失效吗？`,
          async () => {
            const res = await apiFetch(`/api/v1/admin/clients/${encodeURIComponent(btn.dataset.id)}/rotate-secret`, {
              method: 'POST',
            });
            setTimeout(() => showSecretOnce('Client Secret 已轮换', `Client ID: ${res.client_id}`, res.client_secret), 80);
          }
        );
    });

    stage.querySelectorAll('.btn-del-client').forEach((btn) => {
      btn.onclick = () =>
        confirmAction('删除应用客户端', `确认删除客户端 "${btn.dataset.name}" 吗？`, async () => {
          await apiFetch(`/api/v1/admin/clients/${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
          await renderClientsAndDcr(stage);
        });
    });

    document.getElementById('btn-save-dcr-policy').onclick = async () => {
      await apiFetch('/api/v1/admin/dcr/policy', {
        method: 'PUT',
        json: {
          enabled: document.getElementById('dcr-enabled').value === 'true',
          mode: document.getElementById('dcr-mode').value,
          default_allowed_scopes: document.getElementById('dcr-scopes').value,
          allow_confidential_clients: document.getElementById('dcr-allow-conf').checked,
          allow_client_credentials: document.getElementById('dcr-allow-cc').checked,
        },
      });
      showNotice('已保存', 'RFC 7591 动态客户端注册策略已更新生效。');
    };

    document.getElementById('btn-new-dcr-token').onclick = () => {
      showDialog({
        title: '签发 DCR 初始访问令牌 (Initial Access Token)',
        bodyHtml: `
          <div class="field-grid">
            <div class="field full"><label>用途备注</label><input id="m-dcr-name" class="input" placeholder="如 苍灵桌面端自动注册配额" /></div>
            <div class="field"><label>最大注册次数 (留空不限)</label><input id="m-dcr-max" class="input mono" type="number" min="1" value="10" /></div>
            <div class="field"><label>有效小时数 (留空长期有效)</label><input id="m-dcr-ttl" class="input mono" type="number" min="1" value="72" /></div>
          </div>
        `,
        buttons: [
          { label: '取消', onClick: closeModal },
          {
            label: '签发令牌',
            primary: true,
            onClick: async () => {
              const maxVal = document.getElementById('m-dcr-max').value.trim();
              const ttlVal = document.getElementById('m-dcr-ttl').value.trim();
              const res = await apiFetch('/api/v1/admin/dcr/tokens', {
                method: 'POST',
                json: {
                  name: document.getElementById('m-dcr-name').value || 'DCR Access Token',
                  max_uses: maxVal ? Number(maxVal) : null,
                  ttl_hours: ttlVal ? Number(ttlVal) : null,
                },
              });
              await renderClientsAndDcr(stage);
              showSecretOnce('DCR 初始访问令牌已签发', 'Bearer Initial Access Token (/oauth2/register)', res.initial_access_token);
            },
          },
        ],
      });
    };

    stage.querySelectorAll('.btn-rev-dcr').forEach((btn) => {
      btn.onclick = async () => {
        await apiFetch(`/api/v1/admin/dcr/tokens/${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
        renderClientsAndDcr(stage);
      };
    });
  }

  function openClientModal(existing, defaultScopes, onSaved) {
    const isEdit = Boolean(existing);
    const c = existing || {
      client_id: '',
      client_name: '',
      description: '',
      client_uri: '',
      client_type: 'confidential',
      token_endpoint_auth_method: 'client_secret_basic',
      redirect_uris: ['http://127.0.0.1:7605/oauth/callback'],
      post_logout_redirect_uris: [],
      grant_types: ['authorization_code', 'refresh_token'],
      allowed_scopes: defaultScopes,
      skip_consent: true,
      access_token_ttl_secs: 3600,
      refresh_token_ttl_secs: 2592000,
      status: 'active',
    };

    showDialog({
      title: isEdit ? `编辑客户端 · ${c.client_name}` : '注册 OAuth 2.1 应用客户端',
      bodyHtml: `
        <div class="field-grid">
          <div class="field"><label>应用名称</label><input id="m-cl-name" class="input" value="${esc(c.client_name)}" placeholder="如 苍灵空间编目中心" /></div>
          <div class="field"><label>Client ID ${isEdit ? '(只读)' : '(可选自定义)'}</label><input id="m-cl-id" class="input mono" value="${esc(c.client_id)}" ${isEdit ? 'disabled' : ''} placeholder="留空自动生成 ca_app_..." /></div>
          <div class="field">
            <label>客户端类型</label>
            <select id="m-cl-type" class="input" ${isEdit ? 'disabled' : ''}>
              <option value="confidential" ${c.client_type === 'confidential' ? 'selected' : ''}>机密客户端 (Confidential · 服务端/M2M)</option>
              <option value="public" ${c.client_type === 'public' ? 'selected' : ''}>公开客户端 (Public · SPA/桌面/CLI + PKCE)</option>
            </select>
          </div>
          <div class="field">
            <label>Token 端点认证方式</label>
            <select id="m-cl-auth" class="input">
              <option value="client_secret_basic" ${c.token_endpoint_auth_method === 'client_secret_basic' ? 'selected' : ''}>client_secret_basic (HTTP Basic)</option>
              <option value="client_secret_post" ${c.token_endpoint_auth_method === 'client_secret_post' ? 'selected' : ''}>client_secret_post (表单参数)</option>
              <option value="none" ${c.token_endpoint_auth_method === 'none' ? 'selected' : ''}>none (公开客户端)</option>
            </select>
          </div>
          <div class="field full">
            <label>允许的授权模式 (OAuth 2.1)</label>
            <div style="display:flex;gap:14px;flex-wrap:wrap;padding:4px 0;">
              ${['authorization_code', 'refresh_token', 'client_credentials']
                .map(
                  (g) => `<label style="font-weight:400;display:flex;align-items:center;gap:5px;"><input type="checkbox" class="m-cl-gt" value="${g}" ${c.grant_types.includes(g) ? 'checked' : ''}/> <span class="mono">${g}</span></label>`
                )
                .join('')}
            </div>
          </div>
          <div class="field full">
            <label>精确回调地址 Redirect URIs (每行一个，仅允许 https://、本地回环或自定义 Scheme)</label>
            <textarea id="m-cl-redirects" class="input">${esc(c.redirect_uris.join('\n'))}</textarea>
          </div>
          <div class="field full">
            <label>登出后回调地址 Post-Logout Redirect URIs (每行一个，可选)</label>
            <textarea id="m-cl-postlogout" class="input" style="min-height:52px;">${esc(c.post_logout_redirect_uris.join('\n'))}</textarea>
          </div>
          <div class="field full">
            <label>允许申请的 Scopes (空格分隔)</label>
            <input id="m-cl-scopes" class="input mono" value="${esc(c.allowed_scopes)}" />
          </div>
          <div class="field">
            <label>Access Token 有效期 (秒)</label>
            <input id="m-cl-attl" class="input mono" type="number" value="${c.access_token_ttl_secs}" />
          </div>
          <div class="field" style="justify-content:flex-end;">
            <label style="display:flex;align-items:center;gap:6px;cursor:pointer;padding-bottom:6px;">
              <input type="checkbox" id="m-cl-skip" ${c.skip_consent ? 'checked' : ''}/>
              <span>苍灵一方受信应用 (免弹出用户授权确认页)</span>
            </label>
          </div>
        </div>
      `,
      buttons: [
        { label: '取消', onClick: closeModal },
        {
          label: isEdit ? '保存更改' : '注册客户端',
          primary: true,
          onClick: async (btn) => {
            btn.disabled = true;
            try {
              const grant_types = Array.from(document.querySelectorAll('.m-cl-gt:checked')).map((el) => el.value);
              const redirect_uris = document
                .getElementById('m-cl-redirects')
                .value.split('\n')
                .map((s) => s.trim())
                .filter(Boolean);
              const post_logout_redirect_uris = document
                .getElementById('m-cl-postlogout')
                .value.split('\n')
                .map((s) => s.trim())
                .filter(Boolean);
              const payload = {
                client_id: document.getElementById('m-cl-id').value.trim() || null,
                client_name: document.getElementById('m-cl-name').value.trim(),
                description: c.description || '',
                client_uri: c.client_uri || '',
                client_type: document.getElementById('m-cl-type').value,
                token_endpoint_auth_method: document.getElementById('m-cl-auth').value,
                redirect_uris,
                post_logout_redirect_uris,
                grant_types,
                allowed_scopes: document.getElementById('m-cl-scopes').value,
                skip_consent: document.getElementById('m-cl-skip').checked,
                access_token_ttl_secs: Number(document.getElementById('m-cl-attl').value) || 3600,
                refresh_token_ttl_secs: 2592000,
                status: 'active',
              };

              if (isEdit) {
                await apiFetch(`/api/v1/admin/clients/${encodeURIComponent(c.client_id)}`, {
                  method: 'PUT',
                  json: payload,
                });
                closeModal();
                onSaved();
              } else {
                const created = await apiFetch('/api/v1/admin/clients', {
                  method: 'POST',
                  json: payload,
                });
                closeModal();
                await onSaved();
                if (created.client_secret) {
                  showSecretOnce(
                    '机密客户端已创建',
                    `Client ID: ${created.client.client_id} · Client Secret`,
                    created.client_secret
                  );
                }
              }
            } catch (err) {
              btn.disabled = false;
              showNotice('操作失败', err.message);
            }
          },
        },
      ],
    });
  }

  /* Tab 5: LDAP / AD Federation (Sub-tabs: 1. LDAP连接配置  2. LDAP账号 [15/page]) */
  async function renderLdapSettings(stage) {
    const LDAP_PAGE_SIZE = 15;
    const [cfg, orgs, roles, ldapPage] = await Promise.all([
      apiFetch('/api/v1/admin/ldap'),
      apiFetch('/api/v1/admin/organizations'),
      apiFetch('/api/v1/admin/roles'),
      apiFetch(
        `/api/v1/admin/ldap/users?page=${state.ldapUserPage}&page_size=${LDAP_PAGE_SIZE}&q=${encodeURIComponent(state.ldapUserSearch)}`
      ),
    ]);
    state.ldapUserPage = ldapPage.page;
    const totalPages = Math.max(1, Math.ceil(ldapPage.total / ldapPage.page_size));
    const isConfigTab = state.ldapSubTab !== 'users';
    const { pathMap: ldapOrgPathMap } = buildOrgTreeFlat(orgs);

    const bannerCls = state.ldapBannerMsg
      ? `alert-box ${state.ldapBannerErr ? 'alert-error' : 'alert-ok'}`
      : 'hidden';

    const tabBarHtml = `
      <div class="subtab-bar">
        <button class="subtab-btn ${isConfigTab ? 'active' : ''}" data-subtab="config" type="button">LDAP 连接配置</button>
        <button class="subtab-btn ${!isConfigTab ? 'active' : ''}" data-subtab="users" type="button">
          <span>LDAP 账号</span>
          <span class="subtab-count">${ldapPage.total}</span>
        </button>
      </div>
    `;

    const configPanelHtml = `
      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">LDAP 连接配置</h2>
          <div class="panel-actions">
            <button class="btn" id="btn-ldap-sync" type="button">从 LDAP 源同步</button>
            <button class="btn" id="btn-ldap-test" type="button">测试连接与检索</button>
            <button class="btn btn-primary" id="btn-ldap-save" type="button">保存配置</button>
          </div>
        </div>
        <div id="ldap-probe-box" class="${bannerCls}" style="margin-bottom:14px;">${esc(state.ldapBannerMsg)}</div>
        <div class="field-grid">
          <div class="field">
            <label>启用 LDAP 联合登录</label>
            <select id="ldap-enabled" class="input">
              <option value="true" ${cfg.enabled ? 'selected' : ''}>启用 (支持统一单点登录与目录同步)</option>
              <option value="false" ${!cfg.enabled ? 'selected' : ''}>停用 (仅允许本地 SQLite 账号)</option>
            </select>
          </div>
          <div class="field">
            <label>目录服务地址 (ldap:// 或 ldaps://)</label>
            <input id="ldap-url" class="input mono" value="${esc(cfg.url)}" placeholder="ldaps://ldap.cangling.cn:636" />
          </div>
          <div class="field">
            <label>用户检索基础 DN (Base DN)</label>
            <input id="ldap-basedn" class="input mono" value="${esc(cfg.base_dn)}" placeholder="dc=cangling,dc=cn" />
          </div>
          <div class="field">
            <label>RFC 4515 用户过滤表达式 ({0} 为登录名占位符)</label>
            <input id="ldap-filter" class="input mono" value="${esc(cfg.search_pattern)}" />
          </div>
          <div class="field">
            <label>管理绑定 DN (同步/创建/编辑账号时需具备目录读写权限)</label>
            <input id="ldap-mgr-dn" class="input mono" value="${esc(cfg.manager_dn)}" placeholder="cn=admin,dc=cangling,dc=cn" />
          </div>
          <div class="field">
            <label>管理绑定密码 ${cfg.has_manager_password ? '(已保存，留空保持不变)' : '(可选)'}</label>
            <input id="ldap-mgr-pwd" class="input" type="password" placeholder="${cfg.has_manager_password ? '•••••••• (留空保持现有口令)' : '输入管理绑定密码'}" />
          </div>
          <div class="field">
            <label>新建账号父级 OU DN (可选，留空自动探测 ou=users)</label>
            <input id="ldap-user-ou" class="input mono" value="${esc(cfg.user_ou_dn || '')}" placeholder="留空自动探测 ou=users,${esc(cfg.base_dn || 'dc=cangling,dc=cn')}" />
          </div>
          <div class="field">
            <label>新建账号 RDN 命名属性</label>
            <select id="ldap-user-rdn" class="input">
              <option value="" ${!cfg.user_rdn_attr ? 'selected' : ''}>自动探测目录现有条目惯例 (推荐)</option>
              <option value="cn" ${cfg.user_rdn_attr === 'cn' ? 'selected' : ''}>cn (如 cn=zhangsan,ou=users,...)</option>
              <option value="uid" ${cfg.user_rdn_attr === 'uid' ? 'selected' : ''}>uid (如 uid=zhangsan,ou=users,...)</option>
            </select>
          </div>
          <div class="field">
            <label>同步/首次登录默认授予角色</label>
            <select id="ldap-role" class="input">
              ${roles.map((r) => `<option value="${esc(r.name)}" ${cfg.default_role === r.name ? 'selected' : ''}>${esc(r.name)}</option>`).join('')}
            </select>
          </div>
          <div class="field">
            <label>默认归属根组织</label>
            <select id="ldap-org" class="input">
              ${buildOrgSelectOptionsHtml(orgs, cfg.default_org_id)}
            </select>
          </div>
          <div class="field">
            <label>自动映射为管理员的 LDAP 组 DN (memberOf，可选)</label>
            <input id="ldap-admin-grp" class="input mono" value="${esc(cfg.admin_group_dn)}" placeholder="cn=admins,ou=groups,dc=cangling,dc=cn" />
          </div>
          <div class="field">
            <label>检索测试账号名 (仅用于上方「测试连接与检索」按钮)</label>
            <input id="ldap-probe-user" class="input mono" placeholder="可选输入目录用户名测试检索命中" />
          </div>
          <div class="field full">
            <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
              <input type="checkbox" id="ldap-skip-tls" ${cfg.skip_tls_verify ? 'checked' : ''}/>
              <span>跳过 LDAPS 服务端自签名证书链校验 (适用于内网私有 CA 证书)</span>
            </label>
          </div>
        </div>
      </section>
    `;

    const usersPanelHtml = `
      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">LDAP 账号 (共 ${ldapPage.total} 个)</h2>
          <div class="panel-actions">
            <input id="inp-ldap-user-q" class="input" style="width:220px;height:31px;" placeholder="搜索用户名 / 姓名 / 邮箱 / DN" value="${esc(state.ldapUserSearch)}" />
            <button class="btn" id="btn-ldap-user-filter" type="button">查询</button>
            <button class="btn" id="btn-ldap-sync-2" type="button">从 LDAP 源同步</button>
            <button class="btn btn-primary" id="btn-ldap-new-user" type="button">+ 新建 LDAP 账号</button>
          </div>
        </div>
        <div id="ldap-users-banner" class="${bannerCls}" style="margin-bottom:14px;">${esc(state.ldapBannerMsg)}</div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead>
              <tr>
                <th>用户名 / 目录 DN</th>
                <th>姓名 &amp; 联系方式</th>
                <th>所属组织</th>
                <th>角色 (roles)</th>
                <th>状态</th>
                <th>最近登录</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${
                ldapPage.items.length === 0
                  ? `<tr><td colspan="7" style="color:var(--ink-3);">${
                      state.ldapUserSearch
                        ? '没有匹配当前查询条件的 LDAP 账号。'
                        : '尚未同步任何 LDAP 账号，请点击右上角「从 LDAP 源同步」或「+ 新建 LDAP 账号」。'
                    }</td></tr>`
                  : ldapPage.items
                      .map(
                        (u) => `<tr>
                          <td>
                            <div style="font-weight:650;">${esc(u.username)}</div>
                            <div class="mono" style="font-size:11px;color:var(--ink-2);">${esc(u.ldap_dn || '—')}</div>
                            <div class="mono" style="font-size:10.5px;color:var(--ink-3);">sub: ${esc(u.id)}</div>
                          </td>
                          <td>
                            <div>${esc(u.display_name || '—')}</div>
                            <div class="mono" style="font-size:11.5px;color:var(--ink-2);">${esc(u.email || '—')}${u.phone ? ` · ${esc(u.phone)}` : ''}</div>
                          </td>
                          <td>${esc(ldapOrgPathMap[u.org_id] || u.org_name || u.org_id || '—')}</td>
                          <td>${u.roles.map((r) => `<span class="badge ${r === 'admin' ? 'badge-ok' : ''}">${esc(r)}</span>`).join('') || '—'}</td>
                          <td><span class="badge ${u.status === 'active' ? 'badge-ok' : 'badge-danger'}">${u.status === 'active' ? '正常' : '已停用'}</span></td>
                          <td class="mono" style="font-size:11.5px;color:var(--ink-2);">${fmtTs(u.last_login_at)}</td>
                          <td>
                            <div style="display:flex;gap:5px;">
                              <button class="btn btn-sm btn-ldap-edit" data-id="${esc(u.id)}" type="button">编辑</button>
                              <button class="btn btn-sm btn-ldap-pwd" data-id="${esc(u.id)}" type="button">重置密码</button>
                              ${u.id !== state.me.user.id ? `<button class="btn btn-sm btn-danger btn-ldap-del" data-id="${esc(u.id)}" type="button">删除</button>` : ''}
                            </div>
                          </td>
                        </tr>`
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
        <div class="pager-bar">
          <span style="font-size:12px;color:var(--ink-2);">第 ${ldapPage.page} / ${totalPages} 页 · 每页 ${ldapPage.page_size} 个 (共 ${ldapPage.total} 个)</span>
          <div class="pager-btns">${buildCompactPagerHtml(ldapPage.page, totalPages)}</div>
        </div>
      </section>
    `;

    stage.innerHTML = tabBarHtml + (isConfigTab ? configPanelHtml : usersPanelHtml);

    stage.querySelectorAll('.subtab-btn').forEach((btn) => {
      btn.onclick = () => {
        if (state.ldapSubTab === btn.dataset.subtab) return;
        state.ldapSubTab = btn.dataset.subtab;
        state.ldapBannerMsg = '';
        state.ldapBannerErr = false;
        renderLdapSettings(stage);
      };
    });

    const runLdapSync = async (triggerBtn, syncPayload, bannerId) => {
      triggerBtn.disabled = true;
      const box = document.getElementById(bannerId);
      if (box) {
        box.className = 'alert-box';
        box.textContent = '正在从上游 LDAP 目录批量同步账号…';
        box.classList.remove('hidden');
      }
      try {
        const res = await apiFetch('/api/v1/admin/ldap/sync', {
          method: 'POST',
          json: syncPayload,
        });
        const detailSuffix =
          res.skipped_details && res.skipped_details.length > 0
            ? `（跳过明细: ${res.skipped_details.slice(0, 5).join('；')}）`
            : '';
        state.ldapBannerMsg = res.message + detailSuffix;
        state.ldapBannerErr = false;
        await renderLdapSettings(stage);
      } catch (err) {
        state.ldapBannerMsg = `同步失败：${err.message}`;
        state.ldapBannerErr = true;
        if (box) {
          box.className = 'alert-box alert-error';
          box.textContent = state.ldapBannerMsg;
        }
        triggerBtn.disabled = false;
      }
    };

    if (isConfigTab) {
      const collectFormValues = () => ({
        enabled: document.getElementById('ldap-enabled').value === 'true',
        url: document.getElementById('ldap-url').value,
        base_dn: document.getElementById('ldap-basedn').value,
        search_pattern: document.getElementById('ldap-filter').value,
        manager_dn: document.getElementById('ldap-mgr-dn').value,
        manager_password: document.getElementById('ldap-mgr-pwd').value || null,
        clear_manager_password: false,
        default_role: document.getElementById('ldap-role').value,
        admin_group_dn: document.getElementById('ldap-admin-grp').value,
        default_org_id: document.getElementById('ldap-org').value,
        user_ou_dn: document.getElementById('ldap-user-ou').value,
        user_rdn_attr: document.getElementById('ldap-user-rdn').value,
        skip_tls_verify: document.getElementById('ldap-skip-tls').checked,
      });

      document.getElementById('btn-ldap-save').onclick = async () => {
        await apiFetch('/api/v1/admin/ldap', {
          method: 'PUT',
          json: collectFormValues(),
        });
        state.ldapBannerMsg = '';
        state.ldapBannerErr = false;
        showNotice('已保存', 'LDAP 联合身份源配置已持久化至 SQLite 并即时热生效。');
        renderLdapSettings(stage);
      };

      document.getElementById('btn-ldap-test').onclick = async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true;
        const box = document.getElementById('ldap-probe-box');
        box.className = 'alert-box';
        box.textContent = '正在探测 LDAP 目录连接…';
        box.classList.remove('hidden');
        try {
          const fv = collectFormValues();
          const res = await apiFetch('/api/v1/admin/ldap/test', {
            method: 'POST',
            json: {
              url: fv.url,
              base_dn: fv.base_dn,
              search_pattern: fv.search_pattern,
              manager_dn: fv.manager_dn,
              manager_password: fv.manager_password,
              skip_tls_verify: fv.skip_tls_verify,
              test_username: document.getElementById('ldap-probe-user').value || null,
            },
          });
          state.ldapBannerMsg = res.message;
          state.ldapBannerErr = false;
          box.className = 'alert-box alert-ok';
          box.textContent = res.message;
        } catch (err) {
          state.ldapBannerMsg = `连接失败：${err.message}`;
          state.ldapBannerErr = true;
          box.className = 'alert-box alert-error';
          box.textContent = state.ldapBannerMsg;
        } finally {
          btn.disabled = false;
        }
      };

      document.getElementById('btn-ldap-sync').onclick = (e) => {
        const fv = collectFormValues();
        runLdapSync(
          e.currentTarget,
          {
            url: fv.url,
            base_dn: fv.base_dn,
            search_pattern: fv.search_pattern,
            manager_dn: fv.manager_dn,
            manager_password: fv.manager_password,
            default_role: fv.default_role,
            admin_group_dn: fv.admin_group_dn,
            default_org_id: fv.default_org_id,
            skip_tls_verify: fv.skip_tls_verify,
          },
          'ldap-probe-box'
        );
      };
    } else {
      document.getElementById('btn-ldap-sync-2').onclick = (e) =>
        runLdapSync(e.currentTarget, {}, 'ldap-users-banner');

      document.getElementById('btn-ldap-user-filter').onclick = () => {
        state.ldapUserSearch = document.getElementById('inp-ldap-user-q').value.trim();
        state.ldapUserPage = 1;
        renderLdapSettings(stage);
      };
      document.getElementById('inp-ldap-user-q').onkeydown = (e) => {
        if (e.key === 'Enter') document.getElementById('btn-ldap-user-filter').click();
      };

      document.getElementById('btn-ldap-new-user').onclick = () =>
        openCreateUserModal(orgs, roles, () => renderLdapSettings(stage), 'ldap', cfg);

      stage.querySelectorAll('.btn-ldap-edit').forEach((btn) => {
        btn.onclick = () => {
          const u = ldapPage.items.find((x) => x.id === btn.dataset.id);
          if (u) openEditUserModal(u, orgs, roles, () => renderLdapSettings(stage));
        };
      });
      stage.querySelectorAll('.btn-ldap-pwd').forEach((btn) => {
        btn.onclick = () => {
          const u = ldapPage.items.find((x) => x.id === btn.dataset.id);
          if (u) openResetPasswordModal(u);
        };
      });
      stage.querySelectorAll('.btn-ldap-del').forEach((btn) => {
        btn.onclick = () => {
          const u = ldapPage.items.find((x) => x.id === btn.dataset.id);
          if (u) openDeleteUserModal(u, () => renderLdapSettings(stage));
        };
      });
      stage.querySelectorAll('.page-btn[data-page]').forEach((btn) => {
        btn.onclick = () => {
          state.ldapUserPage = Number(btn.dataset.page);
          renderLdapSettings(stage);
        };
      });
    }
  }

  /* Tab 6: Signing Keys (JWKS & Zero-Downtime Rotation) */
  async function renderSigningKeys(stage) {
    const keys = await apiFetch('/api/v1/admin/keys');
    stage.innerHTML = `
      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">JWS 签名密钥与无感轮换 (JWKS)</h2>
          <div class="panel-actions">
            <select id="sel-rot-alg" class="input" style="width:155px;height:31px;padding:3px 8px;">
              <option value="RS256">RS256 (RSA-2048)</option>
              <option value="ES256">ES256 (EC P-256)</option>
            </select>
            <button class="btn btn-primary" id="btn-rotate-key" type="button">无感轮换签名密钥</button>
          </div>
        </div>
        <div style="font-size:12.5px;color:var(--ink-2);margin-bottom:12px;">
          说明：轮换新密钥后，原 <span class="mono">active</span> 密钥自动退居 <span class="mono">retired</span> 状态——停止签发新令牌，但仍保留在 <a href="${withBase('/oauth2/jwks')}" target="_blank" class="mono" style="color:var(--brand);">/oauth2/jwks</a> 公钥集中供存量未过期令牌平滑验签；确认存量令牌全部过期后可手动吊销移除。
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead><tr><th>密钥标识 (kid)</th><th>算法</th><th>生命周期状态</th><th>创建时间</th><th>退居/吊销时间</th><th>操作</th></tr></thead>
            <tbody>
              ${keys
                .map(
                  (k) => `<tr>
                    <td class="mono" style="font-weight:650;">${esc(k.kid)}</td>
                    <td><span class="badge">${esc(k.alg)}</span></td>
                    <td>
                      <span class="badge ${k.status === 'active' ? 'badge-ok' : k.status === 'retired' ? 'badge-warn' : 'badge-danger'}">
                        ${k.status === 'active' ? 'ACTIVE (当前签发+验签)' : k.status === 'retired' ? 'RETIRED (仅公钥验签)' : 'REVOKED (已从 JWKS 移除)'}
                      </span>
                    </td>
                    <td class="mono">${fmtTs(k.created_at)}</td>
                    <td class="mono">${fmtTs(k.retired_at)}</td>
                    <td>
                      <div style="display:flex;gap:5px;">
                        <button class="btn btn-sm btn-view-jwk" data-kid="${esc(k.kid)}" type="button">公钥 JWK</button>
                        ${k.status === 'retired' ? `<button class="btn btn-sm btn-danger btn-revoke-key" data-kid="${esc(k.kid)}" type="button">吊销移除</button>` : ''}
                      </div>
                    </td>
                  </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>
    `;

    document.getElementById('btn-rotate-key').onclick = () => {
      const alg = document.getElementById('sel-rot-alg').value;
      confirmAction(
        `轮换签名密钥 (${alg})`,
        `确认立即生成新的 ${alg} 活跃签名密钥，并将当前密钥转为 retired 过渡验签状态吗？`,
        async () => {
          await apiFetch('/api/v1/admin/keys/rotate', { method: 'POST', json: { alg } });
          await renderSigningKeys(stage);
        }
      );
    };

    stage.querySelectorAll('.btn-view-jwk').forEach((btn) => {
      btn.onclick = () => {
        const k = keys.find((x) => x.kid === btn.dataset.kid);
        if (!k) return;
        showDialog({
          title: `RFC 7517 公钥 JWK · ${k.kid}`,
          bodyHtml: `<pre class="code-block">${esc(JSON.stringify(k.public_jwk, null, 2))}</pre>`,
        });
      };
    });

    stage.querySelectorAll('.btn-revoke-key').forEach((btn) => {
      btn.onclick = () =>
        confirmAction(
          '吊销过渡密钥',
          `确认从 /oauth2/jwks 移除密钥 "${btn.dataset.kid}" 吗？由该密钥签发且尚未过期的令牌将立即无法通过验签。`,
          async () => {
            await apiFetch(`/api/v1/admin/keys/${encodeURIComponent(btn.dataset.kid)}/revoke`, { method: 'POST' });
            await renderSigningKeys(stage);
          }
        );
    });
  }

  /* Tab 7: Active SSO Sessions & Paginated Security Audit Logs */
  async function renderSessionsAndAudit(stage) {
    const [sessions, logs] = await Promise.all([
      apiFetch('/api/v1/admin/sessions'),
      apiFetch(`/api/v1/admin/audit-logs?page=${state.auditPage}&page_size=15&outcome=${encodeURIComponent(state.auditOutcome)}`),
    ]);

    const totalPages = Math.max(1, Math.ceil(logs.total / logs.page_size));
    stage.innerHTML = `
      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">全局活跃 SSO 会话 (${sessions.length})</h2>
          <div class="panel-actions">
            <button class="btn btn-sm" id="btn-audit-refresh" type="button">刷新</button>
          </div>
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead><tr><th>用户</th><th>认证方式</th><th>来源 IP</th><th>终端 User-Agent</th><th>最近活跃</th><th>过期时间</th><th>操作</th></tr></thead>
            <tbody>
              ${sessions
                .map(
                  (s) => `<tr>
                    <td style="font-weight:650;">${esc(s.username)} ${s.is_current ? '<span class="badge badge-ok">当前会话</span>' : ''}</td>
                    <td><span class="badge">${esc(s.amr)}</span></td>
                    <td class="mono">${esc(s.ip_addr)}</td>
                    <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--ink-2);">${esc(s.user_agent)}</td>
                    <td class="mono">${fmtTs(s.last_active_at)}</td>
                    <td class="mono">${fmtTs(s.expires_at)}</td>
                    <td>${s.is_current ? '—' : `<button class="btn btn-sm btn-danger btn-kick-sess" data-id="${esc(s.id)}" type="button">强制下线</button>`}</td>
                  </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>

      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">安全审计日志 (共 ${logs.total} 条)</h2>
          <div class="seg-group">
            ${[
              ['', '全部'],
              ['success', '成功'],
              ['failure', '失败'],
              ['denied', '拦截/拒绝'],
            ]
              .map(
                ([val, label]) => `<button class="seg-btn ${state.auditOutcome === val ? 'active' : ''}" data-outcome="${val}" type="button">${label}</button>`
              )
              .join('')}
          </div>
        </div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead><tr><th>时间</th><th>事件类型</th><th>操作主体</th><th>客户端</th><th>IP</th><th>结果</th><th>明细摘要</th></tr></thead>
            <tbody>
              ${logs.items
                .map(
                  (l) => `<tr>
                    <td class="mono" style="font-size:11.5px;white-space:nowrap;">${fmtTs(l.created_at)}</td>
                    <td class="mono" style="font-weight:600;">${esc(l.event_type)}</td>
                    <td>${esc(l.actor_name || l.actor_id || '—')}</td>
                    <td class="mono">${esc(l.client_id || '—')}</td>
                    <td class="mono">${esc(l.ip_addr)}</td>
                    <td>
                      <span class="badge ${l.outcome === 'success' ? 'badge-ok' : l.outcome === 'denied' ? 'badge-warn' : 'badge-danger'}">
                        ${esc(l.outcome)}
                      </span>
                    </td>
                    <td class="mono" style="font-size:11.5px;color:var(--ink-2);max-width:300px;word-break:break-all;">${esc(JSON.stringify(l.detail))}</td>
                  </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
        <div class="pager-bar">
          <span style="font-size:12px;color:var(--ink-2);">第 ${logs.page} / ${totalPages} 页</span>
          <div class="pager-btns">${buildCompactPagerHtml(logs.page, totalPages)}</div>
        </div>
      </section>
    `;

    document.getElementById('btn-audit-refresh').onclick = () => renderSessionsAndAudit(stage);
    stage.querySelectorAll('.btn-kick-sess').forEach((btn) => {
      btn.onclick = async () => {
        await apiFetch(`/api/v1/admin/sessions/${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
        renderSessionsAndAudit(stage);
      };
    });
    stage.querySelectorAll('.seg-btn').forEach((btn) => {
      btn.onclick = () => {
        state.auditOutcome = btn.dataset.outcome;
        state.auditPage = 1;
        renderSessionsAndAudit(stage);
      };
    });
    stage.querySelectorAll('.page-btn[data-page]').forEach((btn) => {
      btn.onclick = () => {
        state.auditPage = Number(btn.dataset.page);
        renderSessionsAndAudit(stage);
      };
    });
  }

  function buildCompactPagerHtml(current, total) {
    const prev = `<button class="page-btn nav-arrow" type="button" ${current <= 1 ? 'disabled' : `data-page="${current - 1}"`}>‹</button>`;
    const next = `<button class="page-btn nav-arrow" type="button" ${current >= total ? 'disabled' : `data-page="${current + 1}"`}>›</button>`;
    const pages = [];
    if (total <= 7) {
      for (let i = 1; i <= total; i++) pages.push(i);
    } else {
      pages.push(1);
      if (current > 3) pages.push({ jump: Math.max(1, current - 5) });
      for (let i = Math.max(2, current - 1); i <= Math.min(total - 1, current + 1); i++) pages.push(i);
      if (current < total - 2) pages.push({ jump: Math.min(total, current + 5) });
      pages.push(total);
    }
    const mid = pages
      .map((p) =>
        typeof p === 'number'
          ? `<button class="page-btn ${p === current ? 'active' : ''}" data-page="${p}" type="button">${p}</button>`
          : `<button class="page-btn" data-page="${p.jump}" title="跳转至第 ${p.jump} 页" type="button">…</button>`
      )
      .join('');
    return prev + mid + next;
  }

  /* Tab 8: Built-in Interactive OAuth 2.1 PKCE (S256) Sandbox */
  async function finishSandboxCallback(params) {
    const savedRaw = sessionStorage.getItem('ca_pkce_sandbox_tx');
    sessionStorage.removeItem('ca_pkce_sandbox_tx');
    if (!savedRaw) return;
    const tx = JSON.parse(savedRaw);
    if (params.get('error')) {
      state.sandboxResult = {
        error: params.get('error'),
        error_description: params.get('error_description'),
      };
      return;
    }
    if (params.get('state') !== tx.state) {
      state.sandboxResult = { error: 'state_mismatch', error_description: '回调 state 与发起请求不一致' };
      return;
    }
    try {
      const body = new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: 'cangling-pkce-sandbox',
        code: params.get('code'),
        redirect_uri: tx.redirect_uri,
        code_verifier: tx.verifier,
      });
      const resp = await fetch(withBase('/oauth2/token'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
      });
      const tokenJson = await resp.json();
      if (!resp.ok) {
        state.sandboxResult = tokenJson;
        return;
      }
      const uResp = await fetch(withBase('/oauth2/userinfo'), {
        headers: { Authorization: `Bearer ${tokenJson.access_token}` },
      });
      const userinfo = await uResp.json();
      state.sandboxResult = {
        pkce_verifier: tx.verifier,
        pkce_challenge: tx.challenge,
        tokens: tokenJson,
        userinfo,
      };
    } catch (err) {
      state.sandboxResult = { error: 'exchange_failed', error_description: err.message };
    }
  }

  async function renderPkceSandbox(stage) {
    const redirectUri = `${window.location.origin}${BASE_PATH}/`;
    const res = state.sandboxResult;
    let resultHtml = `<div style="color:var(--ink-2);font-size:13px;">点击右上角「发起真实 PKCE S256 授权流程」，浏览器将通过 WebCrypto 生成 <span class="mono">code_verifier</span> 与 <span class="mono">S256 code_challenge</span>，完整执行重定向授权同意、单次授权码兑换、ID Token 解码与 <span class="mono">/oauth2/userinfo</span> 拉取。</div>`;

    if (res) {
      if (res.error) {
        resultHtml = `<div class="alert-box alert-error" style="margin:0;">OAuth 2.1 返回错误：<strong class="mono">${esc(res.error)}</strong> — ${esc(res.error_description || '')}</div>`;
      } else if (res.tokens) {
        const atHeader = decodeJwtSegment(res.tokens.access_token.split('.')[0]);
        const atClaims = decodeJwtSegment(res.tokens.access_token.split('.')[1]);
        const idClaims = res.tokens.id_token ? decodeJwtSegment(res.tokens.id_token.split('.')[1]) : null;
        resultHtml = `
          <div class="alert-box alert-ok">OAuth 2.1 授权码 + PKCE (S256) 兑换成功 · 已签发 Bearer JWT 与轮换 Refresh Token</div>
          <div class="field-grid">
            <div class="field">
              <label>JWS Header &amp; Access Token Claims (RFC 9068)</label>
              <pre class="code-block">${esc(JSON.stringify({ header: atHeader, claims: atClaims }, null, 2))}</pre>
            </div>
            <div class="field">
              <label>OIDC ID Token Claims (含 nonce &amp; at_hash)</label>
              <pre class="code-block">${esc(JSON.stringify(idClaims, null, 2))}</pre>
            </div>
            <div class="field full">
              <label>/oauth2/userinfo 响应</label>
              <pre class="code-block">${esc(JSON.stringify(res.userinfo, null, 2))}</pre>
            </div>
          </div>
          ${
            res.tokens.refresh_token
              ? `<div style="margin-top:12px;display:flex;align-items:center;gap:10px;">
                  <button class="btn" id="btn-sbx-refresh" type="button">测试 Refresh Token 轮换刷新</button>
                  <span class="mono" style="font-size:11.5px;color:var(--ink-2);">当前 Refresh Token: ${esc(res.tokens.refresh_token.slice(0, 24))}…</span>
                </div>`
              : ''
          }
        `;
      }
    }

    stage.innerHTML = `
      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">OAuth 2.1 授权码 + PKCE (S256) 交互式联调沙箱</h2>
          <div class="panel-actions">
            <input id="sbx-scopes" class="input mono" style="width:310px;height:31px;" value="openid profile email roles org offline_access" />
            <button class="btn btn-primary" id="btn-run-pkce" type="button">发起真实 PKCE S256 授权流程</button>
          </div>
        </div>
        ${resultHtml}
      </section>
    `;

    document.getElementById('btn-run-pkce').onclick = async () => {
      const { verifier, challenge } = await createBrowserPkce();
      const rand = new Uint8Array(12);
      crypto.getRandomValues(rand);
      const st = 'ca_sbx_' + base64UrlEncode(rand);
      const nonce = 'nc_' + base64UrlEncode(rand);
      const scope = document.getElementById('sbx-scopes').value.trim();

      sessionStorage.setItem(
        'ca_pkce_sandbox_tx',
        JSON.stringify({ verifier, challenge, state: st, nonce, redirect_uri: redirectUri })
      );
      const qs = new URLSearchParams({
        response_type: 'code',
        client_id: 'cangling-pkce-sandbox',
        redirect_uri: redirectUri,
        scope,
        state: st,
        nonce,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        prompt: 'consent',
      });
      window.location.href = withBase(`/oauth2/authorize?${qs.toString()}`);
    };

    const btnRef = document.getElementById('btn-sbx-refresh');
    if (btnRef && res && res.tokens && res.tokens.refresh_token) {
      btnRef.onclick = async () => {
        btnRef.disabled = true;
        try {
          const body = new URLSearchParams({
            grant_type: 'refresh_token',
            client_id: 'cangling-pkce-sandbox',
            refresh_token: res.tokens.refresh_token,
          });
          const r = await fetch(withBase('/oauth2/token'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body,
          });
          const nextTok = await r.json();
          if (!r.ok) throw new Error(nextTok.error_description || nextTok.error);
          state.sandboxResult.tokens = nextTok;
          renderPkceSandbox(stage);
        } catch (err) {
          btnRef.disabled = false;
          showNotice('刷新失败', err.message);
        }
      };
    }
  }

  /* Tab 9: Self-Service Account Center */
  async function renderAccountCenter(stage) {
    const [meRes, sessions, consents] = await Promise.all([
      apiFetch('/api/v1/auth/me'),
      apiFetch('/api/v1/account/sessions'),
      apiFetch('/api/v1/account/consents'),
    ]);
    state.me = meRes;
    const u = meRes.user;

    stage.innerHTML = `
      <section class="anat-panel">
        <div class="panel-head">
          <h2 class="panel-title">个人身份档案 (${esc(u.username)})</h2>
          <div class="panel-actions">
            ${u.auth_source === 'ldap' ? '<span class="badge badge-info">LDAP 目录账号</span>' : ''}
            <button class="btn" id="btn-acc-pwd" type="button">修改登录密码</button>
            <button class="btn btn-primary" id="btn-acc-save" type="button">保存资料</button>
          </div>
        </div>
        <div class="field-grid">
          <div class="field"><label>OIDC 唯一主体标识 (sub)</label><input class="input mono" value="${esc(u.id)}" disabled /></div>
          <div class="field"><label>所属组织 &amp; 角色</label><input class="input mono" value="${esc(u.org_name || '无组织')} · [${esc(u.roles.join(', '))}]" disabled /></div>
          <div class="field"><label>显示姓名</label><input id="acc-disp" class="input" value="${esc(u.display_name)}" /></div>
          <div class="field"><label>电子邮箱</label><input id="acc-mail" class="input" value="${esc(u.email || '')}" /></div>
          <div class="field"><label>联系电话</label><input id="acc-phone" class="input" value="${esc(u.phone || '')}" /></div>
          <div class="field"><label>头像 URL</label><input id="acc-avatar" class="input mono" value="${esc(u.avatar_url || '')}" placeholder="https://..." /></div>
        </div>
      </section>

      <section class="anat-panel">
        <div class="panel-head"><h2 class="panel-title">已授权的第三方 / 内部应用 (${consents.length})</h2></div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead><tr><th>应用名称</th><th>Client ID</th><th>已授予 Scopes</th><th>最近授权时间</th><th>操作</th></tr></thead>
            <tbody>
              ${
                consents.length === 0
                  ? '<tr><td colspan="5" style="color:var(--ink-3);">暂无持久化的应用授权记录</td></tr>'
                  : consents
                      .map(
                        (c) => `<tr>
                          <td style="font-weight:600;">${esc(c.client_name)}</td>
                          <td class="mono">${esc(c.client_id)}</td>
                          <td class="mono">${esc(c.granted_scopes)}</td>
                          <td class="mono">${fmtTs(c.updated_at)}</td>
                          <td><button class="btn btn-sm btn-danger btn-rev-consent" data-cid="${esc(c.client_id)}" type="button">撤销授权与令牌</button></td>
                        </tr>`
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </section>

      <section class="anat-panel">
        <div class="panel-head"><h2 class="panel-title">我的在线登录设备 (${sessions.length})</h2></div>
        <div class="table-wrap">
          <table class="anat-table">
            <thead><tr><th>IP 地址</th><th>终端浏览器</th><th>认证时间</th><th>操作</th></tr></thead>
            <tbody>
              ${sessions
                .map(
                  (s) => `<tr>
                    <td class="mono">${esc(s.ip_addr)} ${s.is_current ? '<span class="badge badge-ok">当前设备</span>' : ''}</td>
                    <td style="color:var(--ink-2);">${esc(s.user_agent)}</td>
                    <td class="mono">${fmtTs(s.auth_time)}</td>
                    <td>${s.is_current ? '—' : `<button class="btn btn-sm btn-danger btn-rev-mysess" data-id="${esc(s.id)}" type="button">退出该设备</button>`}</td>
                  </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>
    `;

    document.getElementById('btn-acc-save').onclick = async () => {
      await apiFetch('/api/v1/account/profile', {
        method: 'PUT',
        json: {
          display_name: document.getElementById('acc-disp').value,
          email: document.getElementById('acc-mail').value,
          phone: document.getElementById('acc-phone').value,
          avatar_url: document.getElementById('acc-avatar').value,
        },
      });
      showNotice('已保存', '个人身份资料已更新。');
    };

    const btnPwd = document.getElementById('btn-acc-pwd');
    if (btnPwd) {
      btnPwd.onclick = () => {
        showDialog({
          title: '修改登录密码',
          bodyHtml: `
            <div class="field-grid">
              <div class="field full"><label>当前旧密码</label><input id="m-my-oldpwd" class="input" type="password" /></div>
              <div class="field full"><label>新密码 (至少 8 位字符)</label><input id="m-my-newpwd" class="input" type="password" /></div>
            </div>
          `,
          buttons: [
            { label: '取消', onClick: closeModal },
            {
              label: '更新密码',
              primary: true,
              onClick: async () => {
                await apiFetch('/api/v1/account/password', {
                  method: 'POST',
                  json: {
                    current_password: document.getElementById('m-my-oldpwd').value,
                    new_password: document.getElementById('m-my-newpwd').value,
                  },
                });
                showNotice('密码已更新', '您的新密码已生效，其他设备上的会话已被自动清理。');
              },
            },
          ],
        });
      };
    }

    stage.querySelectorAll('.btn-rev-consent').forEach((btn) => {
      btn.onclick = async () => {
        await apiFetch(`/api/v1/account/consents/${encodeURIComponent(btn.dataset.cid)}`, { method: 'DELETE' });
        renderAccountCenter(stage);
      };
    });

    stage.querySelectorAll('.btn-rev-mysess').forEach((btn) => {
      btn.onclick = async () => {
        await apiFetch(`/api/v1/account/sessions/${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
        renderAccountCenter(stage);
      };
    });
  }

  boot();
})();
