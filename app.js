(() => {
  const TOKEN_KEY = '2002auth_admin_token';
  const authScreen = document.getElementById('auth-screen');
  const vaultMount = document.getElementById('startauth-vault-mount');
  const loginForm = document.getElementById('login-form');
  const usernameInput = document.getElementById('username');
  const passwordInput = document.getElementById('password');
  const togglePwBtn = document.getElementById('toggle-pw');
  const eyeOpen = document.getElementById('eye-icon-open');
  const eyeClosed = document.getElementById('eye-icon-closed');
  const loginFeedback = document.getElementById('login-feedback');
  const toastContainer = document.getElementById('toast-container');
  const pwMeterSpans = document.querySelectorAll('#pw-meter span');

  const state = {
    token: localStorage.getItem(TOKEN_KEY) || '',
    username: '',
    role: 'Owner',
    activeTab: 'overview',
    stats: { total: 0, active: 0, used: 0, banned: 0 },
    apps: [],
    variables: [],
    files: [],
    licenses: [],
    logs: [],
    bans: [],
    selectedAppId: '',
    searchQuery: '',
    logFilter: '',
  };

  function showToast(message, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    toastContainer.appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 250); }, 3200);
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function copyText(text, label = 'คัดลอกแล้ว') {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label, 'success');
    } catch {
      showToast('ไม่สามารถคัดลอกได้', 'error');
    }
  }

  function formatThaiDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return escapeHtml(iso);
    return d.toLocaleString('th-TH', { dateStyle: 'short', timeStyle: 'short' });
  }

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
  }

  async function apiFetch(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    if (options.body && typeof options.body === 'string' && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(url, { ...options, headers });
    const data = await res.json().catch(() => ({ ok: false, message: 'Invalid JSON' }));
    if (res.status === 401 && !url.includes('/api/auth/login')) {
      logout(false);
      throw new Error(data.message || 'เซสชันหมดอายุ');
    }
    if (!res.ok) throw new Error(data.message || 'เกิดข้อผิดพลาด');
    return data;
  }

  async function logout(notify = true) {
    try {
      if (state.token) await fetch('/api/auth/logout', { method: 'POST', headers: { Authorization: `Bearer ${state.token}` } });
    } catch {}
    state.token = '';
    localStorage.removeItem(TOKEN_KEY);
    vaultMount.innerHTML = '';
    authScreen.classList.remove('hidden');
    if (notify) showToast('ออกจากระบบแล้ว');
  }

  async function loadAllData() {
    const [ov, vars, files, lics, logsData] = await Promise.all([
      apiFetch('/api/admin/overview'),
      apiFetch('/api/admin/variables'),
      apiFetch('/api/admin/files'),
      apiFetch('/api/admin/licenses'),
      apiFetch('/api/admin/logs'),
    ]);
    state.username = ov.username;
    state.role = ov.role || 'Owner';
    state.stats = ov.stats;
    state.apps = ov.apps || [];
    state.variables = vars.variables || [];
    state.files = files.files || [];
    state.licenses = lics.licenses || [];
    state.logs = logsData.logs || [];
    state.bans = logsData.bans || [];
    if (!state.selectedAppId && state.apps.length) state.selectedAppId = state.apps[0].app_id;
  }

  async function enterVault() {
    try {
      await loadAllData();
      authScreen.classList.add('hidden');
      renderVault();
    } catch (err) {
      showToast(err.message, 'error');
      logout(false);
    }
  }

  function renderVault() {
    const tabs = [
      { id: 'overview', label: 'ภาพรวมระบบ', icon: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>' },
      { id: 'apps', label: 'แอปพลิเคชัน', icon: '<path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/>' },
      { id: 'variables', label: 'Global Variables', icon: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>' },
      { id: 'downloads', label: 'ฝากโปรแกรม', icon: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>' },
      { id: 'licenses', label: 'คีย์ไลเซนส์', icon: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>' },
      { id: 'generator', label: 'สร้างคีย์ใหม่', icon: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/>' },
      { id: 'logs', label: 'Logs &amp; ป้องกัน IP', icon: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>' },
    ];

    const apiBase = `${window.location.origin}/api/1.2`;
    let bodyHtml = '';
    if (state.activeTab === 'overview') bodyHtml = renderOverviewTab(apiBase);
    else if (state.activeTab === 'apps') bodyHtml = renderAppsTab(apiBase);
    else if (state.activeTab === 'variables') bodyHtml = renderVariablesTab();
    else if (state.activeTab === 'downloads') bodyHtml = renderDownloadsTab();
    else if (state.activeTab === 'licenses') bodyHtml = renderLicensesTab();
    else if (state.activeTab === 'generator') bodyHtml = renderGeneratorTab();
    else if (state.activeTab === 'logs') bodyHtml = renderLogsTab();

    vaultMount.innerHTML = `
      <div class="app-layout">
        <aside class="sidebar">
          <div class="sidebar-brand">
            <img src="./logo.svg" alt="2002auth">
            <div>
              <div class="sidebar-brand-title">2002auth</div>
              <div class="sidebar-brand-sub">ARSHI SECURITY VAULT</div>
            </div>
          </div>
          <div class="menu-section-label">เมนูหลัก</div>
          ${tabs.map(t => `
            <button class="nav-item ${state.activeTab === t.id ? 'active' : ''}" data-tab="${t.id}">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${t.icon}</svg>
              <span>${t.label}</span>
            </button>
          `).join('')}
          <div class="sidebar-footer">
            <div class="user-chip">
              <div class="user-chip-avatar">${escapeHtml((state.username || 'A')[0].toUpperCase())}</div>
              <div>
                <div class="user-chip-name">${escapeHtml(state.username)}</div>
                <div class="user-chip-role">● ${escapeHtml(state.role)}</div>
              </div>
            </div>
            <button class="btn btn-danger" id="btn-logout">ออกจากระบบ</button>
          </div>
        </aside>
        <main class="main-content">${bodyHtml}</main>
      </div>
    `;
    bindEvents();
  }

  function renderOverviewTab(apiBase) {
    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">ภาพรวมระบบ 2002auth</h1>
          <p class="page-sub">ตรวจสอบคีย์ไลเซนส์, ฝากโปรแกรม, Global Variables และบันทึกความปลอดภัย</p>
        </div>
        <button class="btn btn-primary" id="btn-refresh">รีเฟรชข้อมูล</button>
      </div>
      <div class="stats-grid">
        <div class="stat-card"><div class="stat-label">คีย์ทั้งหมด</div><div class="stat-val">${state.stats.total}</div></div>
        <div class="stat-card"><div class="stat-label">คีย์ใช้งานได้</div><div class="stat-val" style="color:#34d399">${state.stats.active}</div></div>
        <div class="stat-card"><div class="stat-label">ผูก HWID แล้ว</div><div class="stat-val">${state.stats.used}</div></div>
        <div class="stat-card"><div class="stat-label">คีย์ถูกแบน</div><div class="stat-val" style="color:#fb7185">${state.stats.banned}</div></div>
      </div>
      <div class="panel-card">
        <h3>การเชื่อมต่อ Client API (/api/1.2)</h3>
        <div class="form-grid">
          <div class="field"><label>API Endpoint</label><input readonly class="mono" value="${escapeHtml(apiBase)}"></div>
          <div class="field"><label>จำนวนแอปพลิเคชัน</label><input readonly value="${state.apps.length} Apps"></div>
          <div class="field"><label>ไฟล์โปรแกรมที่ฝากไว้</label><input readonly value="${state.files.length} Files"></div>
          <div class="field"><label>IP ที่ถูกแบน</label><input readonly value="${state.bans.length} IPs"></div>
        </div>
      </div>
    `;
  }

  function renderAppsTab(apiBase) {
    return `
      <div class="page-header">
        <div><h1 class="page-title">จัดการแอปพลิเคชัน</h1><p class="page-sub">สร้าง App ID, Owner ID และ Secret สำหรับโปรแกรมของคุณ</p></div>
      </div>
      <div class="panel-card">
        <h3>สร้างแอปพลิเคชันใหม่</h3>
        <div class="form-grid">
          <div class="field"><label>ชื่อแอป (App Name)</label><input id="new-app-name" placeholder="เช่น 2002LOADER"></div>
          <div class="field"><label>เวอร์ชัน</label><input id="new-app-ver" value="1.0"></div>
          <div class="field" style="display:flex;align-items:flex-end"><button class="btn btn-primary" id="btn-create-app" style="width:100%">+ สร้างแอป</button></div>
        </div>
      </div>
      <div class="panel-card table-wrap">
        <table>
          <thead><tr><th>ชื่อแอป</th><th>Owner ID</th><th>App Secret</th><th>เวอร์ชัน</th><th>จัดการ</th></tr></thead>
          <tbody>
            ${state.apps.map(a => `
              <tr>
                <td><strong>${escapeHtml(a.name)}</strong></td>
                <td class="mono">${escapeHtml(a.owner_id)} <button class="btn btn-sm" onclick="window.__copy('${escapeHtml(a.owner_id)}')">คัดลอก</button></td>
                <td class="mono">${escapeHtml(a.app_secret.slice(0, 14))}... <button class="btn btn-sm" onclick="window.__copy('${escapeHtml(a.app_secret)}')">คัดลอก</button></td>
                <td>${escapeHtml(a.version)}</td>
                <td><button class="btn btn-danger btn-sm" data-del-app="${a.id}">ลบ</button></td>
              </tr>
            `).join('') || '<tr><td colspan="5">ยังไม่มีแอป</td></tr>'}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderVariablesTab() {
    return `
      <div class="page-header">
        <div><h1 class="page-title">Global Variables</h1><p class="page-sub">เก็บค่าตัวแปรฝั่งเซิร์ฟเวอร์ให้โปรแกรมดึงไปใช้งานหลังล็อกอินผ่าน</p></div>
      </div>
      <div class="panel-card">
        <h3>เพิ่ม / แก้ไข Global Variable</h3>
        <div class="form-grid">
          <div class="field"><label>แอปพลิเคชัน</label><select id="var-app">${state.apps.map(a => `<option value="${escapeHtml(a.app_id)}">${escapeHtml(a.name)}</option>`).join('')}</select></div>
          <div class="field"><label>ชื่อตัวแปร (Var Name)</label><input id="var-name" placeholder="เช่น CONFIG_URL"></div>
          <div class="field"><label>ค่าตัวแปร (Var Value)</label><input id="var-value" placeholder="ค่าที่ต้องการส่งให้โปรแกรม"></div>
          <div class="field" style="display:flex;align-items:flex-end"><button class="btn btn-primary" id="btn-save-var" style="width:100%">บันทึกตัวแปร</button></div>
        </div>
      </div>
      <div class="panel-card table-wrap">
        <table>
          <thead><tr><th>ชื่อตัวแปร</th><th>ค่า (Value)</th><th>อัปเดตล่าสุด</th><th>จัดการ</th></tr></thead>
          <tbody>
            ${state.variables.map(v => `
              <tr>
                <td class="mono"><strong>${escapeHtml(v.var_name)}</strong></td>
                <td class="mono">${escapeHtml(v.var_value)}</td>
                <td>${formatThaiDate(v.updated_at)}</td>
                <td><button class="btn btn-danger btn-sm" data-del-var="${v.id}">ลบ</button></td>
              </tr>
            `).join('') || '<tr><td colspan="4">ยังไม่มีตัวแปร</td></tr>'}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderDownloadsTab() {
    return `
      <div class="page-header">
        <div><h1 class="page-title">ฝากโปรแกรม (Hosted Files)</h1><p class="page-sub">อัปโหลดไฟล์ .exe, .zip, .dll หรือตัวอัปเดตเพื่อให้โปรแกรมดาวน์โหลดได้จริง 100%</p></div>
      </div>
      <div class="panel-card">
        <h3>อัปโหลดไฟล์ใหม่ (สูงสุด 100 MB)</h3>
        <div class="form-grid">
          <div class="field"><label>ชื่อเรียกไฟล์</label><input id="up-title" placeholder="เช่น 2002 Loader v2"></div>
          <div class="field"><label>เลือกไฟล์จากเครื่อง</label><input id="up-file" type="file"></div>
          <div class="field" style="display:flex;align-items:flex-end"><button class="btn btn-primary" id="btn-upload-file" style="width:100%">อัปโหลดไฟล์</button></div>
        </div>
      </div>
      <div class="panel-card table-wrap">
        <table>
          <thead><tr><th>ชื่อเรียก</th><th>ชื่อไฟล์</th><th>ขนาด</th><th>ลิงก์ดาวน์โหลด</th><th>จัดการ</th></tr></thead>
          <tbody>
            ${state.files.map(f => {
              const dlUrl = `${window.location.origin}/api/files/${f.id}/${encodeURIComponent(f.filename)}`;
              return `
                <tr>
                  <td><strong>${escapeHtml(f.title)}</strong></td>
                  <td class="mono">${escapeHtml(f.filename)}</td>
                  <td>${formatBytes(f.size_bytes)}</td>
                  <td>
                    <button class="btn btn-sm" onclick="window.__copy('${escapeHtml(dlUrl)}', 'คัดลอกลิงก์ดาวน์โหลดแล้ว')">คัดลอกลิงก์</button>
                    <a class="btn btn-sm" href="${escapeHtml(dlUrl)}" target="_blank">ดาวน์โหลด</a>
                  </td>
                  <td><button class="btn btn-danger btn-sm" data-del-file="${f.id}">ลบ</button></td>
                </tr>
              `;
            }).join('') || '<tr><td colspan="5">ยังไม่มีไฟล์ที่ฝากไว้</td></tr>'}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderLicensesTab() {
    const q = state.searchQuery.toLowerCase();
    const filtered = state.licenses.filter(l => !q || l.license_key.toLowerCase().includes(q) || (l.note || '').toLowerCase().includes(q));
    return `
      <div class="page-header">
        <div><h1 class="page-title">จัดการคีย์ไลเซนส์</h1><p class="page-sub">ตรวจสอบ HWID, รีเซ็ตเครื่อง, แบน หรือลบคีย์</p></div>
        <div class="field" style="width:260px"><input id="lic-search" value="${escapeHtml(state.searchQuery)}" placeholder="ค้นหาคีย์ หรือ หมายเหตุ..."></div>
      </div>
      <div class="panel-card table-wrap">
        <table>
          <thead><tr><th>License Key</th><th>หมายเหตุ</th><th>สถานะ</th><th>HWID</th><th>วันหมดอายุ</th><th>จัดการ</th></tr></thead>
          <tbody>
            ${filtered.map(l => `
              <tr>
                <td class="mono"><strong>${escapeHtml(l.license_key)}</strong> <button class="btn btn-sm" onclick="window.__copy('${escapeHtml(l.license_key)}')">คัดลอก</button></td>
                <td>${escapeHtml(l.note || '—')}</td>
                <td><span class="badge ${l.status === 'active' ? 'badge-ok' : (l.status === 'banned' ? 'badge-err' : 'badge-warn')}">${escapeHtml(l.status)}</span></td>
                <td class="mono">${l.hwid ? escapeHtml(l.hwid.slice(0, 12)) + '...' : 'ยังไม่ผูก'}</td>
                <td>${l.expires_at ? formatThaiDate(l.expires_at) : 'ถาวร'}</td>
                <td style="display:flex;gap:6px;flex-wrap:wrap">
                  <button class="btn btn-sm" data-lic-act="reset_hwid" data-id="${l.id}">รีเซ็ต HWID</button>
                  <button class="btn btn-sm" data-lic-act="ban" data-id="${l.id}">${l.status === 'banned' ? 'ปลดแบน' : 'แบน'}</button>
                  <button class="btn btn-danger btn-sm" data-lic-act="delete" data-id="${l.id}">ลบ</button>
                </td>
              </tr>
            `).join('') || '<tr><td colspan="6">ไม่พบคีย์ไลเซนส์</td></tr>'}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderGeneratorTab() {
    return `
      <div class="page-header"><div><h1 class="page-title">สร้างคีย์ไลเซนส์ใหม่</h1><p class="page-sub">สร้างคีย์เดี่ยวหรือสร้างจำนวนมากพร้อมกัน</p></div></div>
      <div class="panel-card" style="max-width:680px">
        <div class="form-grid">
          <div class="field"><label>แอปพลิเคชัน</label><select id="gen-app">${state.apps.map(a => `<option value="${escapeHtml(a.app_id)}">${escapeHtml(a.name)}</option>`).join('')}</select></div>
          <div class="field"><label>คำนำหน้าคีย์ (Prefix)</label><input id="gen-prefix" value="2002-"></div>
          <div class="field"><label>จำนวนวัน (0 = ถาวร)</label><input id="gen-days" type="number" min="0" value="30"></div>
          <div class="field"><label>จำนวนคีย์ที่สร้าง</label><input id="gen-count" type="number" min="1" max="100" value="1"></div>
        </div>
        <div class="field" style="margin-top:12px"><label>หมายเหตุ (ชื่อลูกค้า)</label><input id="gen-note" placeholder="เช่น ลูกค้า VIP"></div>
        <button class="btn btn-primary" id="btn-gen-keys" style="margin-top:14px;width:100%">สร้างคีย์ไลเซนส์</button>
      </div>
    `;
  }

  function renderLogsTab() {
    const f = state.logFilter.toLowerCase();
    const filtered = state.logs.filter(l => !f || l.event.toLowerCase().includes(f) || l.ip.toLowerCase().includes(f) || (l.detail || '').toLowerCase().includes(f));
    return `
      <div class="page-header">
        <div><h1 class="page-title">Logs &amp; ป้องกัน IP (ทุกกิจกรรมบนเว็บ)</h1><p class="page-sub">บันทึกการล็อกอิน, การเจาะไฟล์, การสร้าง/ใช้คีย์, ดาวน์โหลดไฟล์ และ IP Blacklist</p></div>
        <div class="field" style="width:260px"><input id="log-filter" value="${escapeHtml(state.logFilter)}" placeholder="กรองตาม Event / IP / รายละเอียด..."></div>
      </div>
      <div class="panel-card">
        <h3>IP ที่ถูกแบน (${state.bans.length})</h3>
        <div class="form-grid" style="margin-bottom:12px">
          <div class="field"><label>IP Address ที่ต้องการแบน</label><input id="ban-ip-input" placeholder="เช่น 1.2.3.4"></div>
          <div class="field"><label>เหตุผล</label><input id="ban-ip-reason" value="Suspicious activity"></div>
          <div class="field" style="display:flex;align-items:flex-end"><button class="btn btn-danger" id="btn-ban-ip" style="width:100%">แบน IP นี้</button></div>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:8px">
          ${state.bans.map(b => `<span class="badge badge-err">${escapeHtml(b.ip)} (${escapeHtml(b.reason)}) <button style="background:none;border:none;color:#fff;cursor:pointer;margin-left:4px" data-unban-ip="${escapeHtml(b.ip)}">✕</button></span>`).join('') || '<span class="page-sub">ยังไม่มี IP ที่ถูกแบน</span>'}
        </div>
      </div>
      <div class="panel-card table-wrap">
        <table>
          <thead><tr><th>เวลา</th><th>เหตุการณ์ (Event)</th><th>IP Address</th><th>รายละเอียด</th><th>จัดการ</th></tr></thead>
          <tbody>
            ${filtered.map(l => `
              <tr>
                <td>${formatThaiDate(l.created_at)}</td>
                <td><span class="badge ${l.event.includes('FAIL') || l.event.includes('BLOCK') || l.event.includes('MISMATCH') || l.event.includes('LOCKOUT') ? 'badge-err' : 'badge-ok'}">${escapeHtml(l.event)}</span></td>
                <td class="mono">${escapeHtml(l.ip)}</td>
                <td class="mono">${escapeHtml(l.detail || '—')}</td>
                <td><button class="btn btn-danger btn-sm" data-quick-ban="${escapeHtml(l.ip)}">แบน IP</button></td>
              </tr>
            `).join('') || '<tr><td colspan="5">ยังไม่มีบันทึก</td></tr>'}
          </tbody>
        </table>
      </div>
    `;
  }

  function bindEvents() {
    window.__copy = copyText;
    vaultMount.querySelectorAll('[data-tab]').forEach(btn => {
      btn.addEventListener('click', () => { state.activeTab = btn.getAttribute('data-tab'); renderVault(); });
    });
    document.getElementById('btn-logout')?.addEventListener('click', () => logout(true));
    document.getElementById('btn-refresh')?.addEventListener('click', async () => { await loadAllData(); renderVault(); showToast('อัปเดตข้อมูลล่าสุดแล้ว', 'success'); });

    document.getElementById('btn-create-app')?.addEventListener('click', async () => {
      await apiFetch('/api/admin/apps', { method: 'POST', body: JSON.stringify({ action: 'create', name: document.getElementById('new-app-name').value, version: document.getElementById('new-app-ver').value }) });
      await loadAllData(); renderVault(); showToast('สร้างแอปสำเร็จ', 'success');
    });
    vaultMount.querySelectorAll('[data-del-app]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch('/api/admin/apps', { method: 'POST', body: JSON.stringify({ action: 'delete', id: b.dataset.delApp }) });
      await loadAllData(); renderVault();
    }));

    document.getElementById('btn-save-var')?.addEventListener('click', async () => {
      await apiFetch('/api/admin/variables', { method: 'POST', body: JSON.stringify({ action: 'save', app_id: document.getElementById('var-app').value, var_name: document.getElementById('var-name').value, var_value: document.getElementById('var-value').value }) });
      await loadAllData(); renderVault(); showToast('บันทึก Global Variable แล้ว', 'success');
    });
    vaultMount.querySelectorAll('[data-del-var]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch('/api/admin/variables', { method: 'POST', body: JSON.stringify({ action: 'delete', id: b.dataset.delVar }) });
      await loadAllData(); renderVault();
    }));

    document.getElementById('btn-upload-file')?.addEventListener('click', async () => {
      const f = document.getElementById('up-file').files?.[0];
      if (!f) return showToast('กรุณาเลือกไฟล์ก่อน', 'error');
      const title = document.getElementById('up-title').value.trim() || f.name;
      const buf = await f.arrayBuffer();
      const res = await fetch('/api/admin/files/upload', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${state.token}`,
          'X-File-Title': encodeURIComponent(title),
          'X-File-Name': encodeURIComponent(f.name),
        },
        body: buf,
      });
      if (!res.ok) return showToast('อัปโหลดไฟล์ไม่สำเร็จ', 'error');
      await loadAllData(); renderVault(); showToast('อัปโหลดไฟล์สำเร็จ!', 'success');
    });
    vaultMount.querySelectorAll('[data-del-file]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch('/api/admin/files/delete', { method: 'POST', body: JSON.stringify({ id: b.dataset.delFile }) });
      await loadAllData(); renderVault();
    }));

    document.getElementById('lic-search')?.addEventListener('input', (e) => { state.searchQuery = e.target.value; renderVault(); document.getElementById('lic-search').focus(); });
    vaultMount.querySelectorAll('[data-lic-act]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch('/api/admin/licenses/action', { method: 'POST', body: JSON.stringify({ id: b.dataset.id, action: b.dataset.licAct }) });
      await loadAllData(); renderVault();
    }));

    document.getElementById('btn-gen-keys')?.addEventListener('click', async () => {
      const res = await apiFetch('/api/admin/licenses/generate', { method: 'POST', body: JSON.stringify({ app_id: document.getElementById('gen-app').value, prefix: document.getElementById('gen-prefix').value, days: Number(document.getElementById('gen-days').value), count: Number(document.getElementById('gen-count').value), note: document.getElementById('gen-note').value }) });
      await loadAllData(); state.activeTab = 'licenses'; renderVault(); showToast(`สร้าง ${res.keys.length} คีย์สำเร็จ!`, 'success');
    });

    document.getElementById('log-filter')?.addEventListener('input', (e) => { state.logFilter = e.target.value; renderVault(); document.getElementById('log-filter').focus(); });
    document.getElementById('btn-ban-ip')?.addEventListener('click', async () => {
      await apiFetch('/api/admin/ip-ban', { method: 'POST', body: JSON.stringify({ ip: document.getElementById('ban-ip-input').value, reason: document.getElementById('ban-ip-reason').value }) });
      await loadAllData(); renderVault(); showToast('แบน IP เรียบร้อย', 'success');
    });
    vaultMount.querySelectorAll('[data-quick-ban]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch('/api/admin/ip-ban', { method: 'POST', body: JSON.stringify({ ip: b.dataset.quickBan, reason: 'Blocked from logs' }) });
      await loadAllData(); renderVault(); showToast(`แบน IP ${b.dataset.quickBan} แล้ว`, 'success');
    }));
    vaultMount.querySelectorAll('[data-unban-ip]').forEach(b => b.addEventListener('click', async () => {
      await apiFetch('/api/admin/ip-unban', { method: 'POST', body: JSON.stringify({ ip: b.dataset.unbanIp }) });
      await loadAllData(); renderVault(); showToast('ปลดแบน IP แล้ว', 'success');
    }));
  }

  togglePwBtn?.addEventListener('click', () => {
    const isPw = passwordInput.type === 'password';
    passwordInput.type = isPw ? 'text' : 'password';
    eyeOpen.classList.toggle('hidden', isPw);
    eyeClosed.classList.toggle('hidden', !isPw);
  });

  passwordInput?.addEventListener('input', () => {
    const litCount = Math.min(8, Math.ceil(passwordInput.value.length / 2));
    pwMeterSpans.forEach((s, idx) => s.classList.toggle('lit', idx < litCount));
  });

  loginForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    loginFeedback.textContent = '';
    try {
      const res = await apiFetch('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username: usernameInput.value.trim(), password: passwordInput.value }),
      });
      state.token = res.token;
      localStorage.setItem(TOKEN_KEY, res.token);
      await enterVault();
    } catch (err) {
      loginFeedback.textContent = err.message;
      showToast(err.message, 'error');
    }
  });

  if (state.token) enterVault();
})();
