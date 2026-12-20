(() => {
  const TOKEN_KEY = 'startauth_admin_token';

  const authScreen = document.getElementById('auth-screen');
  const vaultMount = document.getElementById('startauth-vault-mount');
  const loginForm = document.getElementById('login-form');
  const usernameInput = document.getElementById('username');
  const passwordInput = document.getElementById('password');
  const togglePwBtn = document.getElementById('toggle-pw');
  const eyeOpen = document.getElementById('eye-icon-open');
  const eyeClosed = document.getElementById('eye-icon-closed');
  const loginBtn = document.getElementById('btn-login');
  const feedbackEl = document.getElementById('login-feedback');
  const toastContainer = document.getElementById('toast-container');

  const TABS = [
    {
      id: 'tab-overview',
      label: 'แดชบอร์ดภาพรวม',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>',
    },
    {
      id: 'tab-apps',
      label: 'แอปพลิเคชัน Auth',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>',
    },
    {
      id: 'tab-variables',
      label: 'ฝากของ Global Variable',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>',
    },
    {
      id: 'tab-downloads',
      label: 'ฝากโปรแกรม',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>',
    },
    {
      id: 'tab-licenses',
      label: 'จัดการคีย์ไลเซนส์',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    },
    {
      id: 'tab-generator',
      label: 'สร้างคีย์ใหม่',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="12" y1="1" x2="12" y2="23"/><path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/></svg>',
    },
  ];

  let state = {
    token: localStorage.getItem(TOKEN_KEY) || '',
    username: '',
    role: 'Owner',
    activeTab: 'tab-overview',
    stats: { total: 0, active: 0, used: 0, banned: 0 },
    apps: [],
    variables: [],
    files: [],
    licenses: [],
    revealedSecrets: {},
    varSearch: '',
    licSearch: '',
    varModal: null,
    pendingUploadFile: null,
  };

  function showToast(message, type = 'info') {
    const toast = document.createElement('div');
    toast.className = `toast ${type === 'error' ? 'toast--error' : type === 'success' ? 'toast--success' : ''}`;
    toast.textContent = message;
    toastContainer.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transition = 'opacity 0.2s ease';
      setTimeout(() => toast.remove(), 220);
    }, 2800);
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async function copyText(text, label = 'คัดลอกแล้ว') {
    try {
      await navigator.clipboard.writeText(String(text));
      showToast(label, 'success');
    } catch {
      showToast('ไม่สามารถคัดลอกได้', 'error');
    }
  }

  function formatThaiDate(iso) {
    if (!iso) return 'ถาวร';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return `${d.getDate()}/${d.getMonth() + 1}/${d.getFullYear() + 543}`;
  }

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${(bytes / Math.pow(k, i)).toFixed(i === 0 ? 0 : 2)} ${sizes[i]}`;
  }

  async function apiFetch(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    if (options.body && typeof options.body !== 'string' && !(options.body instanceof ArrayBuffer)) {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(url, { ...options, headers });
    const data = await res.json().catch(() => ({ ok: false, message: 'Server error' }));
    if (res.status === 401 && state.token && !url.includes('/api/auth/login')) {
      logout(false);
    }
    return { ok: res.ok && data.ok !== false, data };
  }

  togglePwBtn.addEventListener('click', () => {
    const isPw = passwordInput.type === 'password';
    passwordInput.type = isPw ? 'text' : 'password';
    eyeOpen.classList.toggle('hidden', isPw);
    eyeClosed.classList.toggle('hidden', !isPw);
  });

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = usernameInput.value.trim();
    const password = passwordInput.value;
    if (!username || !password) {
      feedbackEl.textContent = 'กรุณากรอกชื่อผู้ใช้และรหัสผ่าน';
      feedbackEl.className = 'is-error';
      return;
    }

    loginBtn.disabled = true;
    const span = loginBtn.querySelector('span');
    const orig = span.textContent;
    span.textContent = 'กำลังตรวจสอบ...';
    feedbackEl.textContent = '';

    const { ok, data } = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: { username, password },
    });

    loginBtn.disabled = false;
    span.textContent = orig;

    if (!ok) {
      feedbackEl.textContent = data.message || 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง';
      feedbackEl.className = 'is-error';
      showToast(feedbackEl.textContent, 'error');
      return;
    }

    state.token = data.token;
    state.username = data.username;
    state.role = data.role || 'Owner';
    localStorage.setItem(TOKEN_KEY, state.token);
    showToast('เข้าสู่ระบบสำเร็จ', 'success');
    await enterVault();
  });

  async function logout(notify = true) {
    if (state.token) {
      await apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
    }
    state.token = '';
    localStorage.removeItem(TOKEN_KEY);
    vaultMount.innerHTML = '';
    authScreen.classList.remove('hidden');
    passwordInput.value = '';
    feedbackEl.textContent = '';
    if (notify) showToast('ออกจากระบบแล้ว');
  }

  async function loadAllData() {
    const [ov, vars, files, lics] = await Promise.all([
      apiFetch('/api/admin/overview'),
      apiFetch(`/api/admin/variables?q=${encodeURIComponent(state.varSearch)}`),
      apiFetch('/api/admin/files'),
      apiFetch(`/api/admin/licenses?q=${encodeURIComponent(state.licSearch)}`),
    ]);
    if (ov.ok) {
      state.stats = ov.data.stats;
      state.apps = ov.data.apps || [];
      state.username = ov.data.username;
      state.role = ov.data.role || 'Owner';
    }
    if (vars.ok) state.variables = vars.data.variables || [];
    if (files.ok) state.files = files.data.files || [];
    if (lics.ok) state.licenses = lics.data.licenses || [];
  }

  async function enterVault() {
    authScreen.classList.add('hidden');
    await loadAllData();
    renderVault();
  }

  function renderVault() {
    const currentTabObj = TABS.find((t) => t.id === state.activeTab) || TABS[0];
    const apiBase = `${window.location.origin}/api/1.2`;

    vaultMount.innerHTML = `
      <div class="app-layout">
        <aside class="sidebar">
          <div class="sidebar-brand">
            <img src="./logo.svg" alt="2002auth">
            <div>
              <div class="sidebar-brand-title">2002auth</div>
              <div class="sidebar-brand-sub">LICENSE CONTROL</div>
            </div>
          </div>
          <div class="menu-section-label">เมนูหลัก</div>
          <nav class="sidebar-nav">
            ${TABS.map(
              (t) => `
              <button class="nav-item ${state.activeTab === t.id ? 'active' : ''}" data-tab="${t.id}">
                ${t.icon}
                <span>${t.label}</span>
              </button>`
            ).join('')}
          </nav>
          <div class="sidebar-footer">
            <div class="sidebar-user">
              <img src="./logo.svg" alt="User">
              <div style="min-width:0;">
                <div class="sidebar-username">${escapeHtml(state.username)}</div>
                <div class="sidebar-role">${escapeHtml(state.role)}</div>
              </div>
            </div>
            <button class="logout-icon-btn" id="btn-logout" title="ออกจากระบบ">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>
              </svg>
            </button>
          </div>
        </aside>

        <main class="main-content">
          <header class="top-bar">
            <h2 id="page-title" class="page-title">${currentTabObj.label}</h2>
          </header>

          ${state.activeTab === 'tab-overview' ? renderOverviewTab(apiBase) : ''}
          ${state.activeTab === 'tab-apps' ? renderAppsTab(apiBase) : ''}
          ${state.activeTab === 'tab-variables' ? renderVariablesTab() : ''}
          ${state.activeTab === 'tab-downloads' ? renderDownloadsTab() : ''}
          ${state.activeTab === 'tab-licenses' ? renderLicensesTab() : ''}
          ${state.activeTab === 'tab-generator' ? renderGeneratorTab() : ''}
        </main>
      </div>
      ${state.varModal ? renderVarModal() : ''}
    `;

    bindEvents();
  }

  function renderOverviewTab(apiBase) {
    return `
      <section class="stats-grid">
        <div class="stat-card blue-glow">
          <div class="stat-top">
            <div class="stat-icon-box">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            </div>
            <span class="stat-pill">Total Keys</span>
          </div>
          <div class="stat-label">คีย์ทั้งหมด</div>
          <div id="st-total" class="stat-value">${state.stats.total}</div>
        </div>

        <div class="stat-card green-glow">
          <div class="stat-top">
            <div class="stat-icon-box">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
            </div>
            <span class="stat-pill">Active</span>
          </div>
          <div class="stat-label">คีย์ที่ใช้งานได้</div>
          <div id="st-active" class="stat-value">${state.stats.active}</div>
        </div>

        <div class="stat-card purple-glow">
          <div class="stat-top">
            <div class="stat-icon-box">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>
            </div>
            <span class="stat-pill">Bound</span>
          </div>
          <div class="stat-label">ผูกเครื่องแล้ว</div>
          <div id="st-used" class="stat-value">${state.stats.used}</div>
        </div>

        <div class="stat-card red-glow">
          <div class="stat-top">
            <div class="stat-icon-box">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>
            </div>
            <span class="stat-pill">Banned</span>
          </div>
          <div class="stat-label">ถูกแบน</div>
          <div id="st-banned" class="stat-value">${state.stats.banned}</div>
        </div>
      </section>

      <section class="card">
        <div class="card-title">API Endpoint</div>
        <div class="card-sub">URL สำหรับเชื่อมต่อโปรแกรมของเว็บนี้</div>
        <div style="margin-top:16px;">
          <label class="field-label">API URL</label>
          <input id="ov-api-url" class="field-input mono" readonly value="${escapeHtml(apiBase)}">
        </div>
      </section>
    `;
  }

  function renderAppsTab(apiBase) {
    return `
      <section class="card">
        <div class="card-title">สร้างแอปพลิเคชันใหม่</div>
        <div class="card-sub">สร้าง App ID, Owner ID และ Secret สำหรับเชื่อมต่อโปรแกรม</div>
        <form id="create-app-form" class="inline-app-form">
          <div>
            <label class="field-label">ชื่อแอป</label>
            <input id="new-app-name" class="field-input" placeholder="เช่น MyProgram" required>
          </div>
          <div>
            <label class="field-label">เวอร์ชัน</label>
            <input id="new-app-ver" class="field-input" value="1.0" required>
          </div>
          <button type="submit" class="btn-white">+ สร้างแอป</button>
        </form>
      </section>

      <div class="section-header-row">
        <h3 style="font-size:17px;font-weight:700;">แอปพลิเคชันของคุณ</h3>
        <button class="btn-dark" id="btn-refresh-apps">รีเฟรช</button>
      </div>

      <section class="apps-grid">
        ${state.apps
          .map((a) => {
            const revealed = !!state.revealedSecrets[a.id];
            const secretDisplay = revealed ? a.app_secret : '••••••••••••••••';
            const modeUpper = (a.security_mode || 'compat').toUpperCase();
            return `
            <article class="app-card">
              <div class="app-card-head">
                <div class="app-monogram">${escapeHtml((a.name || 'A')[0].toUpperCase())}</div>
                <div>
                  <div style="font-weight:700;font-size:15px;">${escapeHtml(a.name)}</div>
                  <div class="app-pills" style="margin-top:4px;">
                    <span class="pill-tag">${a.status === 'active' ? 'ใช้งานอยู่' : 'หยุดชั่วคราว'}</span>
                    <span class="pill-tag">${modeUpper}</span>
                  </div>
                </div>
              </div>

              <div class="app-mini-grid">
                <div class="mini-box">
                  <div class="mini-box-label">ชื่อแอปพลิเคชัน</div>
                  <div class="mini-box-row">
                    <span class="mini-box-val">${escapeHtml(a.name)}</span>
                    <button class="btn-dark" data-copy="${escapeHtml(a.name)}">คัดลอก</button>
                  </div>
                </div>
                <div class="mini-box">
                  <div class="mini-box-label">โหมดความปลอดภัย</div>
                  <div class="mini-box-row">
                    <span class="mini-box-val">${escapeHtml(a.security_mode)}</span>
                    <button class="btn-dark" data-copy="${escapeHtml(a.security_mode)}">คัดลอก</button>
                  </div>
                </div>
                <div class="mini-box">
                  <div class="mini-box-label">เวอร์ชัน</div>
                  <div class="mini-box-row">
                    <span class="mini-box-val">v${escapeHtml(a.version)}</span>
                    <button class="btn-dark" data-copy="${escapeHtml(a.version)}">คัดลอก</button>
                  </div>
                </div>
                <div class="mini-box">
                  <div class="mini-box-label">Owner ID</div>
                  <div class="mini-box-row">
                    <span class="mini-box-val">${escapeHtml(a.owner_id)}</span>
                    <button class="btn-dark" data-copy="${escapeHtml(a.owner_id)}">คัดลอก</button>
                  </div>
                </div>
                <div class="mini-box">
                  <div class="mini-box-label">Application ID</div>
                  <div class="mini-box-row">
                    <span class="mini-box-val">${escapeHtml(a.app_id)}</span>
                    <button class="btn-dark" data-copy="${escapeHtml(a.app_id)}">คัดลอก</button>
                  </div>
                </div>
                <div class="mini-box">
                  <div class="mini-box-label">ที่อยู่ API</div>
                  <div class="mini-box-row">
                    <span class="mini-box-val">${escapeHtml(apiBase)}</span>
                    <button class="btn-dark" data-copy="${escapeHtml(apiBase)}">คัดลอก</button>
                  </div>
                </div>
              </div>

              <div class="mini-box">
                <div class="mini-box-label">Application Secret</div>
                <div class="mini-box-row">
                  <span class="mini-box-val">${escapeHtml(secretDisplay)}</span>
                  <div style="display:flex;gap:6px;">
                    <button class="btn-dark" data-copy="${escapeHtml(a.app_secret)}">คัดลอก</button>
                    <button class="btn-dark" data-toggle-secret="${a.id}">${revealed ? 'ซ่อน' : 'แสดง'}</button>
                  </div>
                </div>
              </div>

              <button class="btn-white" style="width:100%;" data-copy-all-app="${a.id}">⧉ คัดลอกข้อมูลทั้งหมด</button>

              <div style="display:flex;gap:8px;">
                <button class="btn-dark" data-toggle-strict="${a.id}">สลับ Strict</button>
                <button class="btn-dark btn-dark--danger" data-del-app="${a.id}">ลบแอป</button>
              </div>
            </article>`;
          })
          .join('')}
      </section>
    `;
  }

  function renderVariablesTab() {
    const rows = state.variables.length
      ? state.variables
          .map(
            (v) => `
          <tr>
            <td><span class="key-badge">${escapeHtml(v.var_name)}</span></td>
            <td>${escapeHtml(v.app_name || v.app_id)}</td>
            <td class="mono" style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(v.var_value)}</td>
            <td>
              <div style="display:flex;gap:6px;">
                <button class="btn-dark" data-copy="${escapeHtml(v.var_value)}">คัดลอกค่า</button>
                <button class="btn-dark" data-edit-var="${v.id}">แก้ไข</button>
                <button class="btn-dark btn-dark--danger" data-del-var="${v.id}">ลบ</button>
              </div>
            </td>
          </tr>`
          )
          .join('')
      : `<tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:28px;">ยังไม่มี Global Variable</td></tr>`;

    return `
      <div class="section-header-row">
        <div>
          <div style="font-weight:700;font-size:15px;">ระบบฝากของ Global Variable & File Vault</div>
          <div class="card-sub">ฝากค่าคอนฟิก สคริปต์ หรือไฟล์ให้โปรแกรมยืนยันคีย์ผ่าน API Auth ก่อนดึงไปใช้งาน</div>
        </div>
        <button class="btn-white" id="btn-open-var-modal">+ สร้าง Global Variable</button>
      </div>

      <section class="card">
        <div class="section-header-row">
          <div class="card-title">รายการตัวแปร</div>
          <div style="display:flex;gap:8px;align-items:center;">
            <input id="search-vars" class="field-input" style="width:240px;" placeholder="ค้นหาชื่อตัวแปร / แอป..." value="${escapeHtml(state.varSearch)}">
            <button class="btn-dark" id="btn-refresh-vars">รีเฟรช</button>
          </div>
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>Variable Name</th><th>แอปพลิเคชัน</th><th>ข้อมูลที่ฝากไว้</th><th>จัดการ</th></tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>
    `;
  }

  function renderDownloadsTab() {
    const rows = state.files.length
      ? state.files
          .map((f) => {
            const dlUrl = `${window.location.origin}/api/files/${f.id}/${encodeURIComponent(f.filename)}`;
            return `
            <tr>
              <td>${escapeHtml(f.title)}</td>
              <td class="mono">${escapeHtml(f.filename)}</td>
              <td>${formatBytes(f.size_bytes)}</td>
              <td>
                <div style="display:flex;gap:6px;align-items:center;">
                  <a href="${dlUrl}" target="_blank" class="btn-dark" style="text-decoration:none;">ดาวน์โหลด</a>
                  <button class="btn-dark" data-copy="${escapeHtml(dlUrl)}">คัดลอกลิงก์</button>
                </div>
              </td>
              <td><button class="btn-dark btn-dark--danger" data-del-file="${f.id}">ลบ</button></td>
            </tr>`;
          })
          .join('')
      : `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:28px;">ยังไม่มีไฟล์ที่ฝากไว้</td></tr>`;

    return `
      <section class="card">
        <div class="card-title">ฝากโปรแกรม</div>
        <div class="card-sub">อัปโหลดไฟล์เพื่อสร้างลิงก์ดาวน์โหลดตรง</div>
        <form id="upload-file-form" style="margin-top:18px;display:flex;flex-direction:column;gap:14px;">
          <div>
            <label class="field-label">ชื่อรายการ</label>
            <input id="up-title" class="field-input" placeholder="เช่น Loader v1.0" required>
          </div>
          <div>
            <label class="field-label">เลือกไฟล์ (รองรับไฟล์ใหญ่หลาย GB)</label>
            <label class="file-dropzone">
              <span class="plus-box">+</span>
              <span id="up-file-label">${state.pendingUploadFile ? escapeHtml(state.pendingUploadFile.name) : 'เลือกไฟล์ที่ต้องการอัปโหลด'}</span>
              <input type="file" id="up-file-input" class="hidden">
            </label>
          </div>
          <button type="submit" class="btn-white" style="width:100%;">อัปโหลดไฟล์</button>
        </form>
      </section>

      <section class="card">
        <div class="section-header-row">
          <div class="card-title">ไฟล์ที่ฝากไว้</div>
          <button class="btn-dark" id="btn-refresh-files">รีเฟรช</button>
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>ชื่อ</th><th>ไฟล์</th><th>ขนาด</th><th>ลิงก์ดาวน์โหลด</th><th>จัดการ</th></tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>
    `;
  }

  function renderLicensesTab() {
    const rows = state.licenses.length
      ? state.licenses
          .map((l) => {
            const stHtml =
              l.status === 'active'
                ? '<span class="status-ok">ปกติ</span>'
                : l.status === 'banned'
                ? '<span class="status-banned">ถูกแบน</span>'
                : '<span class="status-expired">หมดอายุ</span>';
            return `
            <tr>
              <td><span class="key-badge" title="คลิกเพื่อคัดลอก" data-copy="${escapeHtml(l.license_key)}">${escapeHtml(l.license_key)}</span></td>
              <td>${escapeHtml(l.app_name || '-')}</td>
              <td>${escapeHtml(l.note || '-')}</td>
              <td class="mono" style="max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(l.hwid || '-')}</td>
              <td>${stHtml}</td>
              <td>${formatThaiDate(l.expires_at)}</td>
              <td>
                <div class="action-grid-2x2">
                  <button class="btn-dark" data-copy="${escapeHtml(l.license_key)}">คัดลอก</button>
                  <button class="btn-dark" data-lic-action="reset_hwid" data-id="${l.id}">Reset HWID</button>
                  <button class="btn-dark ${l.status === 'banned' ? '' : 'btn-dark--danger'}" data-lic-action="ban" data-id="${l.id}">${l.status === 'banned' ? 'ปลดแบน' : 'แบน'}</button>
                  <button class="btn-dark btn-dark--danger" data-lic-action="delete" data-id="${l.id}">ลบ</button>
                </div>
              </td>
            </tr>`;
          })
          .join('')
      : `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:28px;">ไม่พบคีย์ไลเซนส์</td></tr>`;

    return `
      <section class="card">
        <div class="section-header-row">
          <div>
            <div class="card-title">จัดการคีย์ไลเซนส์</div>
            <div class="card-sub">ตรวจสอบ รีเซ็ต HWID แบน หรือลบคีย์ของคุณ</div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;">
            <input id="search-licenses" class="field-input" style="width:220px;" placeholder="ค้นหาคีย์ / HWID..." value="${escapeHtml(state.licSearch)}">
            <button class="btn-dark" id="btn-refresh-licenses">รีเฟรช</button>
          </div>
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>คีย์</th><th>แอป</th><th>หมายเหตุ</th><th>HWID</th><th>สถานะ</th><th>หมดอายุ</th><th>จัดการ</th></tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>
    `;
  }

  function renderGeneratorTab() {
    const appOpts = state.apps.map((a) => `<option value="${escapeHtml(a.app_id)}">${escapeHtml(a.name)}</option>`).join('');
    return `
      <section class="card" style="max-width:720px;">
        <div class="card-title">สร้างคีย์ไลเซนส์ใหม่</div>
        <div class="card-sub">กำหนดแอป คำนำหน้า และระยะเวลาใช้งาน</div>
        <form id="generate-keys-form" style="margin-top:18px;display:flex;flex-direction:column;gap:14px;">
          <div class="grid-2">
            <div>
              <label class="field-label">เลือกแอปพลิเคชัน</label>
              <select id="gen-app" class="field-select">${appOpts}</select>
            </div>
            <div>
              <label class="field-label">คำนำหน้าคีย์</label>
              <input id="gen-prefix" class="field-input mono" value="KEY-" required>
            </div>
            <div>
              <label class="field-label">ระยะเวลาใช้งาน</label>
              <select id="gen-days" class="field-select">
                <option value="1">1 วัน</option>
                <option value="7">7 วัน</option>
                <option value="30" selected>30 วัน</option>
                <option value="90">90 วัน</option>
                <option value="365">365 วัน</option>
                <option value="0">ตลอดชีพ</option>
              </select>
            </div>
            <div>
              <label class="field-label">จำนวนคีย์</label>
              <input id="gen-count" type="number" class="field-input" min="1" max="100" value="1" required>
            </div>
          </div>
          <div>
            <label class="field-label">หมายเหตุ</label>
            <input id="gen-note" class="field-input" placeholder="เช่น ลูกค้า VIP">
          </div>
          <button type="submit" class="btn-white" style="width:100%;">สร้างคีย์ไลเซนส์ทันที</button>
        </form>
      </section>
    `;
  }

  function renderVarModal() {
    const m = state.varModal;
    const appOpts = state.apps
      .map((a) => `<option value="${escapeHtml(a.app_id)}" ${m.app_id === a.app_id ? 'selected' : ''}>${escapeHtml(a.name)}</option>`)
      .join('');
    return `
      <div class="modal-backdrop">
        <div class="modal-panel">
          <div style="font-size:17px;font-weight:700;">${m.mode === 'edit' ? 'แก้ไข Global Variable' : 'สร้าง Global Variable'}</div>
          <div class="card-sub" style="margin-bottom:16px;">กรอกข้อมูลหรือเลือกไฟล์เพื่อฝากค่าให้แอปดึงไปใช้</div>
          <form id="var-modal-form" style="display:flex;flex-direction:column;gap:14px;">
            <div class="grid-2">
              <div>
                <label class="field-label">แอปพลิเคชัน</label>
                <select id="vm-app" class="field-select">${appOpts}</select>
              </div>
              <div>
                <label class="field-label">ชื่อตัวแปร</label>
                <input id="vm-name" class="field-input mono" placeholder="เช่น PULSE_CONFIG" value="${escapeHtml(m.var_name)}" required>
              </div>
            </div>
            <div>
              <label class="field-label">นำเข้าจากไฟล์ (ไม่บังคับ)</label>
              <label class="file-dropzone">
                <span class="plus-box">+</span>
                <span>เลือกไฟล์ (.txt, .json, .reg, .bat, .lua ฯลฯ)</span>
                <input type="file" id="vm-import-file" class="hidden" accept=".txt,.json,.reg,.bat,.lua,.ini,.cfg,.yaml,.xml">
              </label>
            </div>
            <div>
              <label class="field-label">ข้อมูล / Value</label>
              <textarea id="vm-value" class="field-textarea" placeholder="พิมพ์ข้อมูลหรือวางสคริปต์ที่ต้องการฝาก..." required>${escapeHtml(m.var_value)}</textarea>
            </div>
            <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:4px;">
              <button type="button" class="btn-dark" id="vm-cancel">ยกเลิก</button>
              <button type="submit" class="btn-white">บันทึกตัวแปร</button>
            </div>
          </form>
        </div>
      </div>
    `;
  }

  function bindEvents() {
    document.getElementById('btn-logout')?.addEventListener('click', () => logout(true));

    vaultMount.querySelectorAll('[data-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeTab = btn.getAttribute('data-tab');
        renderVault();
      });
    });

    vaultMount.querySelectorAll('[data-copy]').forEach((el) => {
      el.addEventListener('click', () => copyText(el.getAttribute('data-copy')));
    });

    // Apps tab
    document.getElementById('create-app-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = document.getElementById('new-app-name').value.trim();
      const version = document.getElementById('new-app-ver').value.trim();
      const { ok, data } = await apiFetch('/api/admin/apps', { method: 'POST', body: { action: 'create', name, version } });
      if (!ok) return showToast(data.message || 'สร้างแอปไม่สำเร็จ', 'error');
      showToast('สร้างแอปพลิเคชันเรียบร้อย', 'success');
      await loadAllData();
      renderVault();
    });

    document.getElementById('btn-refresh-apps')?.addEventListener('click', async () => {
      await loadAllData();
      renderVault();
    });

    vaultMount.querySelectorAll('[data-toggle-secret]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-toggle-secret');
        state.revealedSecrets[id] = !state.revealedSecrets[id];
        renderVault();
      });
    });

    vaultMount.querySelectorAll('[data-copy-all-app]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = Number(btn.getAttribute('data-copy-all-app'));
        const app = state.apps.find((x) => x.id === id);
        if (!app) return;
        const info = `Name: ${app.name}\nOwnerID: ${app.owner_id}\nAppID: ${app.app_id}\nSecret: ${app.app_secret}\nVersion: ${app.version}\nAPI: ${window.location.origin}/api/1.2`;
        copyText(info, 'คัดลอกข้อมูลแอปทั้งหมดแล้ว');
      });
    });

    vaultMount.querySelectorAll('[data-toggle-strict]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await apiFetch('/api/admin/apps', { method: 'POST', body: { action: 'toggle_strict', id: Number(btn.getAttribute('data-toggle-strict')) } });
        await loadAllData();
        renderVault();
      });
    });

    vaultMount.querySelectorAll('[data-del-app]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await apiFetch('/api/admin/apps', { method: 'POST', body: { action: 'delete', id: Number(btn.getAttribute('data-del-app')) } });
        showToast('ลบแอปแล้ว');
        await loadAllData();
        renderVault();
      });
    });

    // Global Variables tab
    document.getElementById('btn-open-var-modal')?.addEventListener('click', () => {
      state.varModal = { mode: 'create', app_id: state.apps[0]?.app_id || '', var_name: '', var_value: '' };
      renderVault();
    });

    vaultMount.querySelectorAll('[data-edit-var]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = Number(btn.getAttribute('data-edit-var'));
        const v = state.variables.find((x) => x.id === id);
        if (!v) return;
        state.varModal = { mode: 'edit', id: v.id, app_id: v.app_id, var_name: v.var_name, var_value: v.var_value };
        renderVault();
      });
    });

    vaultMount.querySelectorAll('[data-del-var]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await apiFetch('/api/admin/variables', { method: 'POST', body: { action: 'delete', id: Number(btn.getAttribute('data-del-var')) } });
        showToast('ลบตัวแปรแล้ว');
        await loadAllData();
        renderVault();
      });
    });

    const searchVars = document.getElementById('search-vars');
    if (searchVars) {
      searchVars.addEventListener('input', async (e) => {
        state.varSearch = e.target.value;
        await loadAllData();
        renderVault();
        const el = document.getElementById('search-vars');
        if (el) {
          el.focus();
          el.setSelectionRange(el.value.length, el.value.length);
        }
      });
    }
    document.getElementById('btn-refresh-vars')?.addEventListener('click', async () => {
      await loadAllData();
      renderVault();
    });

    // Var modal events
    document.getElementById('vm-cancel')?.addEventListener('click', () => {
      state.varModal = null;
      renderVault();
    });

    document.getElementById('vm-import-file')?.addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const text = await file.text();
      document.getElementById('vm-value').value = text;
      showToast(`นำเข้าเนื้อหาจาก ${file.name} แล้ว`, 'success');
    });

    document.getElementById('var-modal-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const app_id = document.getElementById('vm-app').value;
      const var_name = document.getElementById('vm-name').value.trim();
      const var_value = document.getElementById('vm-value').value;
      const { ok, data } = await apiFetch('/api/admin/variables', {
        method: 'POST',
        body: { action: 'save', id: state.varModal?.id, app_id, var_name, var_value },
      });
      if (!ok) return showToast(data.message || 'บันทึกไม่สำเร็จ', 'error');
      state.varModal = null;
      showToast('บันทึกตัวแปรเรียบร้อย', 'success');
      await loadAllData();
      renderVault();
    });

    // Downloads tab
    document.getElementById('up-file-input')?.addEventListener('change', (e) => {
      state.pendingUploadFile = e.target.files?.[0] || null;
      const lbl = document.getElementById('up-file-label');
      if (lbl && state.pendingUploadFile) lbl.textContent = state.pendingUploadFile.name;
    });

    document.getElementById('upload-file-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!state.pendingUploadFile) return showToast('กรุณาเลือกไฟล์ก่อนอัปโหลด', 'error');
      const title = document.getElementById('up-title').value.trim();
      const file = state.pendingUploadFile;
      const buf = await file.arrayBuffer();
      const res = await fetch('/api/admin/files/upload', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${state.token}`,
          'X-File-Title': encodeURIComponent(title),
          'X-File-Name': encodeURIComponent(file.name),
        },
        body: buf,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) return showToast(data.message || 'อัปโหลดไม่สำเร็จ', 'error');
      state.pendingUploadFile = null;
      showToast('อัปโหลดไฟล์สำเร็จ', 'success');
      await loadAllData();
      renderVault();
    });

    document.getElementById('btn-refresh-files')?.addEventListener('click', async () => {
      await loadAllData();
      renderVault();
    });

    vaultMount.querySelectorAll('[data-del-file]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await apiFetch('/api/admin/files/delete', { method: 'POST', body: { id: Number(btn.getAttribute('data-del-file')) } });
        showToast('ลบไฟล์แล้ว');
        await loadAllData();
        renderVault();
      });
    });

    // Licenses tab
    const searchLic = document.getElementById('search-licenses');
    if (searchLic) {
      searchLic.addEventListener('input', async (e) => {
        state.licSearch = e.target.value;
        await loadAllData();
        renderVault();
        const el = document.getElementById('search-licenses');
        if (el) {
          el.focus();
          el.setSelectionRange(el.value.length, el.value.length);
        }
      });
    }

    document.getElementById('btn-refresh-licenses')?.addEventListener('click', async () => {
      await loadAllData();
      renderVault();
    });

    vaultMount.querySelectorAll('[data-lic-action]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = Number(btn.getAttribute('data-id'));
        const action = btn.getAttribute('data-lic-action');
        await apiFetch('/api/admin/licenses/action', { method: 'POST', body: { id, action } });
        showToast('อัปเดตคีย์เรียบร้อย', 'success');
        await loadAllData();
        renderVault();
      });
    });

    // Generator tab
    document.getElementById('generate-keys-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const app_id = document.getElementById('gen-app').value;
      const prefix = document.getElementById('gen-prefix').value.trim();
      const days = Number(document.getElementById('gen-days').value);
      const count = Number(document.getElementById('gen-count').value);
      const note = document.getElementById('gen-note').value.trim();
      const { ok, data } = await apiFetch('/api/admin/licenses/generate', {
        method: 'POST',
        body: { app_id, prefix, days, count, note },
      });
      if (!ok) return showToast(data.message || 'สร้างคีย์ไม่สำเร็จ', 'error');
      await copyText(data.keys.join('\n'), `สร้างคีย์ ${data.keys.length} รายการและคัดลอกแล้ว`);
      state.activeTab = 'tab-licenses';
      await loadAllData();
      renderVault();
    });
  }

  (async () => {
    if (state.token) {
      const { ok, data } = await apiFetch('/api/auth/session');
      if (ok) {
        state.username = data.username;
        state.role = data.role || 'Owner';
        await enterVault();
        return;
      }
      localStorage.removeItem(TOKEN_KEY);
      state.token = '';
    }
  })();
})();
