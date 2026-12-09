/* WebSentry 控制台 —— 零依赖原生实现 */
'use strict';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const TOKEN_KEY = 'websentry_token';
let TOKEN = localStorage.getItem(TOKEN_KEY) || '';
let ME = null;
let CACHE = {};

const esc = (v) => String(v == null ? '' : v)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const fmt = (v) => v == null || v === '' ? '-' : esc(v);
const dt = (v) => v ? esc(String(v).replace('T', ' ').slice(0, 19)) : '-';
const num = (v, d = 0) => Number(v || 0).toFixed(d);

async function api(path, opts = {}) {
  const headers = Object.assign(
    { 'Content-Type': 'application/json' },
    TOKEN ? { Authorization: 'Bearer ' + TOKEN } : {},
    opts.headers || {}
  );
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (res.status === 401) { logout(false); throw new Error('登录已过期，请重新登录'); }
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('json') ? await res.json() : await res.text();
  if (!res.ok) {
    let msg = (data && data.detail) || data || ('HTTP ' + res.status);
    if (Array.isArray(msg)) msg = msg.map(x => x.msg || x.loc).join('; ');
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
  }
  return data;
}

function toast(msg, kind = '') {
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = msg;
  $('#toast-root').appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

function openModal({ title, body, okText = '保存', onOk, wide = false, okClass = 'primary' }) {
  const root = $('#modal-root');
  root.className = 'modal-root';
  root.innerHTML =
    '<div class="modal ' + (wide ? 'wide' : '') + '">' +
      '<div class="modal-head"><h3>' + esc(title) + '</h3><button class="x" data-act="close-modal">&times;</button></div>' +
      '<div class="modal-body">' + body + '</div>' +
      (onOk ? '<div class="modal-foot"><button class="btn" data-act="close-modal">取消</button>' +
        '<button class="btn ' + okClass + '" data-act="modal-ok">' + esc(okText) + '</button></div>' :
        '<div class="modal-foot"><button class="btn" data-act="close-modal">关闭</button></div>') +
    '</div>';
  root._onOk = onOk || null;
}
function closeModal() { const r = $('#modal-root'); r.className = 'modal-root hidden'; r.innerHTML = ''; r._onOk = null; }
const val = (id) => ($('#' + id) ? $('#' + id).value.trim() : '');
const chk = (id) => ($('#' + id) ? $('#' + id).checked : false);
const setv = (id, v) => { const e = $('#' + id); if (e) e.value = v == null ? '' : v; };
const lines2arr = (s) => String(s || '').split(/[\n,，]+/).map(x => x.trim()).filter(Boolean);

/* ---------------- 图标与导航 ---------------- */
const P = {
  dashboard: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  sites: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M8 4v5"/>',
  results: '<path d="M4 6h16M4 12h16M4 18h10"/>',
  events: '<path d="M12 3l9 16H3z"/><path d="M12 9v5M12 17h.01"/>',
  channels: '<path d="M4 4h16v12H8l-4 4z"/><path d="M8 9h8M8 12h5"/>',
  reports: '<path d="M5 20V10M12 20V4M19 20v-7"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>',
  users: '<circle cx="9" cy="8" r="3"/><path d="M3 20c0-3 3-5 6-5s6 2 6 5M17 8h4M17 12h4"/>',
  audit: '<path d="M6 3h9l4 4v14H6z"/><path d="M9 11h7M9 15h7M9 7h4"/>'
};
const icon = (k) => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">' + (P[k] || '') + '</svg>';

const NAV = [
  { g: '监测运营' },
  { k: 'dashboard', t: '仪表盘', sub: '全局态势与可用性总览' },
  { k: 'sites', t: '站点资产', sub: '管理已授权的监测目标' },
  { k: 'results', t: '检测记录', sub: '历次检查项明细' },
  { k: 'events', t: '告警中心', sub: '事件确认、关闭与通知' },
  { g: '配置与分析' },
  { k: 'reports', t: '统计报表', sub: '分析报告与数据导出' },
  { k: 'channels', t: '通知渠道', sub: '邮件与 Webhook 告警' },
  { k: 'settings', t: '系统设置', sub: '监测策略与词库' },
  { k: 'tenants', t: '租户管理', sub: 'SaaS 租户与租户账号' },
  { k: 'vulns', t: '漏洞库', sub: '规则库与漏洞探测结果' },
  { k: 'users', t: '账号与审计', sub: '用户管理及操作日志' },
];

function buildNav() {
  const isAdmin = ME && ME.role === 'admin';
  // 「租户管理」仅平台管理员可见；「账号与审计」仅管理员/租户管理员可见，
  // 普通成员（member）不展示该模块入口。
  const canManageAccount = isAdmin || (ME && ME.role === 'tenant_admin');
  const items = NAV.filter(n => {
    if (n.k === 'tenants') return isAdmin;
    if (n.k === 'users') return canManageAccount;
    return true;
  }).map(n => (n.k === 'users' && !isAdmin)
    ? { ...n, t: '账号管理', sub: '本租户账号管理' } : n);
  $('#nav').innerHTML = items.map(n => n.g
    ? '<div class="nav-group">' + esc(n.g) + '</div>'
    : '<div class="nav-item" data-nav="' + n.k + '">' + icon(n.k === 'users' ? 'users' : n.k) + '<span>' + esc(n.t) + '</span></div>'
  ).join('');
  $$('[data-nav]').forEach(el => el.addEventListener('click', () => { location.hash = '#/' + el.dataset.nav; }));
}

function currentPage() {
  const k = (location.hash || '#/dashboard').replace('#/', '').split('?')[0];
  return NAV.some(n => n.k === k) ? k : 'dashboard';
}
function setActiveNav(k) {
  $$('[data-nav]').forEach(el => el.classList.toggle('active', el.dataset.nav === k));
  const n = NAV.find(x => x.k === k) || NAV[1];
  $('#page-title').textContent = n.t;
  $('#page-sub').textContent = n.sub || '';
}

/* ---------------- 登录 / 启动 ---------------- */
function logout(doApi = true) {
  if (doApi && TOKEN) { api('/api/auth/logout', { method: 'POST' }).catch(() => {}); }
  TOKEN = ''; localStorage.removeItem(TOKEN_KEY); ME = null;
  $('#app-view').classList.add('hidden');
  $('#login-view').classList.remove('hidden');
}
async function boot() {
  buildNav();
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('#login-error').textContent = '';
    try {
      const r = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username: val('login-user'), password: $('#login-pass').value })
      });
      TOKEN = r.token; localStorage.setItem(TOKEN_KEY, TOKEN); ME = r.user;
      buildNav();
      $('#login-view').classList.add('hidden');
      $('#app-view').classList.remove('hidden');
      $('#user-name').textContent = ME.username + (ME.tenant_name ? ' · ' + ME.tenant_name : '');
      await route();
    } catch (err) { $('#login-error').textContent = err.message; }
  });
  $('#btn-logout').addEventListener('click', () => logout());
  $('#btn-refresh').addEventListener('click', () => route(true));
  $('#btn-checkall').addEventListener('click', async () => {
    try { const r = await api('/api/system/check-all', { method: 'POST' }); toast('已提交 ' + r.submitted + ' 个站点的检测任务', 'ok'); }
    catch (e) { toast(e.message, 'err'); }
  });
  window.addEventListener('hashchange', () => route());
  if (!TOKEN) { $('#login-view').classList.remove('hidden'); return; }
  try {
    ME = await api('/api/auth/me');
    buildNav();
    $('#login-view').classList.add('hidden');
    $('#app-view').classList.remove('hidden');
    $('#user-name').textContent = ME.username + (ME.tenant_name ? ' · ' + ME.tenant_name : '');
    await route();
  } catch (_) { $('#login-view').classList.remove('hidden'); }
  updateWorker(); setInterval(updateWorker, 30000);
}

async function updateWorker() {
  if (!TOKEN) return;
  try {
    const h = await api('/api/health');
    const hb = h.worker_heartbeat;
    const fresh = hb && (Date.now() - new Date(hb.replace(' ', 'T')).getTime()) < 120000;
    $('#worker-dot').className = 'worker-dot ' + (fresh ? 'on' : 'off');
    $('#worker-text').textContent = fresh ? '监测引擎运行中' : '监测引擎未就绪';
  } catch (_) { $('#worker-dot').className = 'worker-dot off'; }
}

async function route(force) {
  const k = currentPage();
  setActiveNav(k);
  const page = $('#page');
  if (!force) page.innerHTML = '<div class="loading"><span class="spin"></span>加载中…</div>';
  try { await RENDER[k](page, force); }
  catch (e) { page.innerHTML = '<div class="card"><div class="empty">加载失败：' + esc(e.message) + '</div></div>'; }
}

/* ---------------- 通用组件 ---------------- */
function badge(v, map) {
  const m = map || {};
  const cls = m[v] || 'gray';
  return '<span class="badge ' + cls + '">' + esc(v) + '</span>';
}
const STATUS_BADGE = { ok: 'ok', warning: 'warning', error: 'critical', down: 'critical', alert: 'warning', unknown: 'gray' };
const LEVEL_BADGE = { critical: 'critical', warning: 'warning', info: 'info', recovery: 'ok' };
const LEVEL_CN = { critical: '严重', warning: '警告', info: '提示', recovery: '恢复' };
const STATE_CN = { open: '待处理', acked: '已确认', resolved: '已关闭' };
const CHECK_CN = {
  availability: '可用性', content: '内容安全', tls: 'SSL 证书', dns: '域名解析',
  ports: '端口状态', headers: '安全基线', sensitive_paths: '敏感路径',
  crawl: '页面发现', vuln: '漏洞探测'
};
function table(headers, rows, emptyText) {
  if (!rows.length) return '<div class="empty">' + esc(emptyText || '暂无数据') + '</div>';
  return '<div class="table-wrap"><table><thead><tr>' +
    headers.map(h => '<th>' + h + '</th>').join('') + '</tr></thead><tbody>' +
    rows.join('') + '</tbody></table></div>';
}
function chart(items) {
  const W = 700, H = 190, pad = 34;
  if (!items.length) return '<div class="empty">暂无趋势数据</div>';
  const n = items.length;
  const x = i => pad + (n === 1 ? (W - pad * 2) / 2 : i * (W - pad * 2) / (n - 1));
  const yUp = v => H - pad - (v / 100) * (H - pad * 2);
  const maxLat = Math.max(100, ...items.map(i => i.latency || 0));
  const yLat = v => H - pad - (v / maxLat) * (H - pad * 2);
  const path = (fn) => items.map((it, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + fn(it).toFixed(1)).join(' ');
  const grid = [0, 25, 50, 75, 100].map(v =>
    '<line x1="' + pad + '" y1="' + yUp(v) + '" x2="' + (W - pad) + '" y2="' + yUp(v) + '" stroke="#edf1f7"/>' +
    '<text x="4" y="' + (yUp(v) + 4) + '" font-size="10" fill="#98a3b5">' + v + '%</text>').join('');
  const labels = items.map((it, i) =>
    '<text x="' + x(i) + '" y="' + (H - 8) + '" font-size="10" fill="#98a3b5" text-anchor="middle">' + esc(it.date.slice(5)) + '</text>').join('');
  return '<svg viewBox="0 0 ' + W + ' ' + H + '" style="width:100%;height:190px">' + grid +
    '<path d="' + path(i => yUp(i.uptime)) + '" fill="none" stroke="#2563eb" stroke-width="2.2" stroke-linejoin="round"/>' +
    '<path d="' + path(i => yLat(i.latency)) + '" fill="none" stroke="#d97706" stroke-width="2" stroke-dasharray="5 4" stroke-linejoin="round"/>' +
    items.map((it, i) => '<circle cx="' + x(i) + '" cy="' + yUp(it.uptime) + '" r="3" fill="#2563eb"><title>' +
      esc(it.date + ' 可用率 ' + it.uptime + '% / 平均响应 ' + it.latency + 'ms') + '</title></circle>').join('') +
    labels + '</svg><div class="chart-legend"><span>可用率</span><span class="lat">平均响应(ms)</span></div>';
}

/* ---------------- 页面：仪表盘 ---------------- */
async function renderDashboard(page) {
  const [d, t] = await Promise.all([api('/api/dashboard'), api('/api/dashboard/trend?days=7')]);
  const s = d.summary;
  const stat = (label, value, hint, cls) =>
    '<div class="stat ' + (cls || '') + '"><div class="label">' + label + '</div><div class="value">' + value +
    '</div><div class="hint">' + hint + '</div></div>';
  let html = '<div class="stat-grid">' +
    stat('监测站点', s.sites_total, '启用 ' + s.sites_enabled + ' 个 · 异常 ' + s.sites_down + ' 个', 'blue') +
    stat('今日可用率', num(s.uptime_today, 2) + '%', '基于当日全部可用性检查', s.uptime_today >= 99 ? 'good' : 'bad') +
    stat('平均响应', num(s.avg_latency, 0) + ' ms', '今日各站点均值') +
    stat('待处理告警', s.open_alerts, '严重 ' + s.level_counts.critical + ' · 警告 ' + s.level_counts.warning,
      s.open_alerts ? 'warn' : 'good') +
    stat('24h 检查次数', s.checks_24h, '含全部检查项', '') +
    stat('证书 30 天内到期', s.cert_expiring, '需及时续期', s.cert_expiring ? 'bad' : 'good') +
    '</div>';

  html += '<div class="grid-2" style="margin-top:16px"><div class="card"><div class="card-head"><h3>近 7 日可用率与响应趋势</h3>' +
    '<span class="muted" style="font-size:12px">每日聚合</span></div><div class="card-body">' + chart(t.items) + '</div></div>';
  html += '<div class="card"><div class="card-head"><h3>证书到期提醒</h3></div><div class="card-body">' +
    (d.expiring_certs.length ? d.expiring_certs.map(c =>
      '<div class="row" style="padding:8px 0;border-bottom:1px solid var(--line)">' +
      '<span>' + esc(c.site_name) + '</span><span class="spacer"></span>' + badge(c.days_left + ' 天', {}) +
      '</div>').join('') : '<div class="empty">无 30 天内到期证书</div>') + '</div></div></div>';

  html += '<div class="grid-2 equal" style="margin-top:16px"><div class="card"><div class="card-head"><h3>站点健康状态</h3>' +
    '<button class="btn small" data-act="goto" data-id="sites">管理站点</button></div>' +
    table(['站点', '状态', '今日可用率', '平均响应', '最近检测'],
      d.site_health.map(x => '<tr><td><div>' + esc(x.name) + '</div><div class="muted mono" style="font-size:11px">' + esc(x.url) + '</div></td>' +
        '<td><span class="dot ' + (x.enabled ? x.last_status : 'unknown') + '"></span> ' + esc(x.last_status) + '</td>' +
        '<td>' + num(x.uptime, 2) + '%</td><td>' + num(x.avg_latency, 0) + ' ms</td><td class="muted">' + dt(x.last_check_at) + '</td></tr>'),
      '尚未添加监测站点') + '</div>';

  html += '<div class="card"><div class="card-head"><h3>最近告警</h3>' +
    '<button class="btn small" data-act="goto" data-id="events">查看全部</button></div>' +
    table(['级别', '站点', '事件', '时间'],
      d.recent_events.map(e => '<tr><td>' + badge(LEVEL_CN[e.level] || e.level, {
        '严重': 'critical', '警告': 'warning', '提示': 'info', '恢复': 'ok' }) + '</td>' +
        '<td>' + esc(e.site_name) + '</td><td class="ellip" title="' + esc(e.title) + '">' + esc(e.title) + '</td>' +
        '<td class="muted">' + dt(e.created_at) + '</td></tr>'), '暂无告警事件') + '</div></div>';

  html += '<div class="hint-box" style="margin-top:16px">合规提示：本平台仅对你已确认授权的自有站点执行只读探测。' +
    '请勿添加未授权资产；页面篡改、暗链、挂马等检测结果仅供研判参考，处置前请人工复核。</div>';
  page.innerHTML = html;
}

/* ---------------- 页面：站点资产 ---------------- */
function siteForm(s) {
  s = s || {};
  const arr = (v) => Array.isArray(v) ? v.join(', ') : '';
  const f = (id, label, value, type = 'text', extra = '') =>
    '<label class="field">' + esc(label) + '<input id="' + id + '" type="' + type + '" value="' + esc(value) + '" ' + extra + '></label>';
  const c = (id, label, on) =>
    '<label class="check-item"><input type="checkbox" id="' + id + '" ' + (on ? 'checked' : '') + '>' + esc(label) + '</label>';
  return '<div class="hint-box warn">合规要求：仅可添加你拥有所有权或已获得书面授权的站点。' +
    '平台仅执行 GET/HEAD、DNS 查询、TLS 握手与 TCP 连通性检查，不进行漏洞利用或口令爆破。</div>' +
    '<div class="form-grid">' +
      f('s-name', '站点名称 *', s.name || '') +
      f('s-url', '站点 URL *', s.url || 'https://example.com', 'text', 'placeholder="https://www.example.com"') +
      f('s-group', '分组', s.group_name || '默认分组') +
      f('s-owner', '责任人', s.owner || '') +
      f('s-tags', '标签（逗号分隔）', arr(s.tags)) +
      f('s-interval', '监测周期（秒，≥30）', s.interval_sec || 300, 'number') +
      f('s-timeout', '超时（秒）', s.timeout_sec || 10, 'number') +
      f('s-status', '期望状态码', s.expected_status || 200, 'number') +
      f('s-keyword', '期望页面关键字（可选）', s.expected_keyword || '') +
      f('s-ports', '监测端口（逗号分隔）', arr(s.ports && s.ports.length ? s.ports : [80, 443])) +
      f('s-allowed', '外链白名单域名（逗号分隔）', arr(s.allowed_domains)) +
      f('s-words', '站点专属敏感词（逗号分隔）', arr(s.sensitive_words)) +
      f('s-paths', '入口路径（逗号分隔）', arr(s.monitor_paths && s.monitor_paths.length ? s.monitor_paths : ['/'])) +
      '<label class="field full">备注<textarea id="s-note">' + esc(s.note || '') + '</textarea></label>' +
    '</div>' +
    '<div class="section-title">受限站内爬虫（关闭时仅监测入口页）</div>' +
    '<div class="check-grid">' +
      c('c-crawl', '启用多级页面监测', !!s.crawl_enabled) +
      c('c-crawl-robots', '遵守 robots.txt', s.crawl_obey_robots !== false) +
    '</div><div class="form-grid">' +
      f('s-crawl-depth', '最大层级（0=仅入口页，最大 5）', s.crawl_depth == null ? 1 : s.crawl_depth, 'number') +
      f('s-crawl-pages', '最大页面数（受全局上限约束）', s.crawl_max_pages || 20, 'number') +
      f('s-crawl-delay', '页面请求间隔（毫秒）', s.crawl_delay_ms == null ? 300 : s.crawl_delay_ms, 'number') +
    '</div>' +
    '<div class="hint-box" style="margin-top:8px">只跟随同主域或白名单域名链接，跳过图片/脚本/下载文件；' +
    '每个页面单独建立内容基线并独立产生告警。请勿对未授权站点开启。</div>' +
    '<div class="section-title">监测项</div><div class="check-grid">' +
      c('c-availability', '可用性与响应时间', s.check_availability !== false) +
      c('c-content', '页面篡改/暗链/挂马/敏感词', s.check_content !== false) +
      c('c-tls', 'SSL 证书与协议', s.check_tls !== false) +
      c('c-dns', '域名解析与劫持', s.check_dns !== false) +
      c('c-headers', '安全基线响应头', s.check_headers !== false) +
      c('c-ports', '端口连通性变化', !!s.check_ports) +
      c('c-sensitive', '敏感文件暴露（需全局开关）', !!s.check_sensitive_paths) +
      c('c-vuln', 'Web 漏洞探测（需全局开关）', !!s.check_vuln) +
    '</div>' +
    '<div class="hint-box" style="margin-top:8px">漏洞探测仅做被动指纹识别与已知漏洞库匹配，' +
    '不发送攻击载荷、不做注入或爆破；结果需人工复核。</div>' +
    '<div class="section-title">授权与状态</div><div class="row">' +
      '<label class="check-item"><input type="checkbox" id="s-authorized" ' + (s.authorized ? 'checked' : '') + '>我确认已获得该站点的监测授权</label>' +
      '<label class="check-item"><input type="checkbox" id="s-enabled" ' + (s.enabled !== false ? 'checked' : '') + '>启用监测</label></div>';
}
function collectSite() {
  const nums = (id) => lines2arr(val(id)).map(Number).filter(n => !isNaN(n) && n > 0);
  return {
    name: val('s-name'), url: val('s-url'), group_name: val('s-group') || '默认分组',
    owner: val('s-owner'), note: val('s-note'), tags: lines2arr(val('s-tags')),
    interval_sec: Number(val('s-interval')) || 300, timeout_sec: Number(val('s-timeout')) || 10,
    expected_status: Number(val('s-status')) || 200, expected_keyword: val('s-keyword'),
    ports: nums('s-ports'), allowed_domains: lines2arr(val('s-allowed')),
    sensitive_words: lines2arr(val('s-words')),
    monitor_paths: lines2arr(val('s-paths')).length ? lines2arr(val('s-paths')) : ['/'],
    check_availability: chk('c-availability'), check_content: chk('c-content'),
    check_tls: chk('c-tls'), check_dns: chk('c-dns'), check_headers: chk('c-headers'),
    check_ports: chk('c-ports'), check_sensitive_paths: chk('c-sensitive'),
    check_vuln: chk('c-vuln'),
    crawl_enabled: chk('c-crawl'), crawl_obey_robots: chk('c-crawl-robots'),
    crawl_depth: Number(val('s-crawl-depth')) || 0,
    crawl_max_pages: Number(val('s-crawl-pages')) || 20,
    crawl_delay_ms: Number(val('s-crawl-delay')) || 0,
    authorized: chk('s-authorized'), enabled: chk('s-enabled'),
  };
}
async function renderSites(page) {
  const d = await api('/api/sites'); CACHE.sites = d.items;
  let html = '<div class="row" style="margin-bottom:14px"><div class="muted">共 ' + d.total +
    ' 个监测目标，均为已授权资产</div><div class="spacer"></div>' +
    '<button class="btn primary" data-act="new-site">+ 新增站点</button></div>';
  html += '<div class="card">' + table(
    ['站点', '状态', '今日可用率', '最近响应', '监测项', '最近检测', '操作'],
    d.items.map(s => {
      const on = [];
      if (s.check_availability) on.push('可用性'); if (s.check_content) on.push('内容');
      if (s.check_tls) on.push('证书'); if (s.check_dns) on.push('DNS');
      if (s.check_headers) on.push('基线'); if (s.check_ports) on.push('端口');
      if (s.crawl_enabled) on.push('爬虫 L' + s.crawl_depth + '/' + s.crawl_max_pages + '页');
      if (s.check_vuln) on.push('漏洞探测');
      return '<tr><td><div><strong>' + esc(s.name) + '</strong> ' +
        (s.enabled ? '' : badge('已停用', { '已停用': 'gray' })) + '</div>' +
        '<div class="muted mono" style="font-size:11px">' + esc(s.url) + '</div>' +
        '<div class="muted" style="font-size:11px">' + esc(s.group_name) + ' · ' + s.interval_sec + 's 周期</div></td>' +
        '<td>' + badge(s.last_status, STATUS_BADGE) + '</td>' +
        '<td>' + num(s.today.uptime, 2) + '%<div class="progress"><i class="' +
        (s.today.uptime < 95 ? 'low' : '') + '" style="width:' + Math.min(100, s.today.uptime) + '%"></i></div></td>' +
        '<td>' + (s.last_latency_ms != null ? s.last_latency_ms + ' ms' : '-') + '</td>' +
        '<td class="muted" style="font-size:11px">' + esc(on.join(' / ')) + '</td>' +
        '<td class="muted">' + dt(s.last_check_at) + '</td>' +
        '<td><div class="row" style="gap:4px;flex-wrap:nowrap">' +
        '<button class="btn small" data-act="site-detail" data-id="' + s.id + '">详情</button>' +
        '<button class="btn small" data-act="check-now" data-id="' + s.id + '">立即检测</button>' +
        '<button class="btn small" data-act="edit-site" data-id="' + s.id + '">编辑</button>' +
        '<button class="btn small" data-act="toggle-site" data-id="' + s.id + '">' + (s.enabled ? '停用' : '启用') + '</button>' +
        '<button class="btn small danger" data-act="del-site" data-id="' + s.id + '">删除</button>' +
        '</div></td></tr>';
    }), '还没有站点，点击右上角「新增站点」开始') + '</div>';
  page.innerHTML = html;
}

/* ---------------- 页面：检测记录 / 告警 ---------------- */
async function renderResults(page) {
  const q = new URLSearchParams(location.hash.split('?')[1] || '');
  const siteId = q.get('site_id') || (CACHE.resultFilter && CACHE.resultFilter.site) || '';
  const type = (CACHE.resultFilter && CACHE.resultFilter.type) || '';
  const pathFilter = (CACHE.resultFilter && CACHE.resultFilter.path) || '';
  const sites = CACHE.sites || (await api('/api/sites')).items;
  CACHE.sites = sites;
  const d = await api('/api/results?limit=200' + (siteId ? '&site_id=' + siteId : '') +
    (type ? '&check_type=' + type : '') + (pathFilter ? '&path=' + encodeURIComponent(pathFilter) : ''));
  let html = '<div class="filters">' +
    '<select id="f-site"><option value="">全部站点</option>' + sites.map(s =>
      '<option value="' + s.id + '" ' + (String(siteId) === String(s.id) ? 'selected' : '') + '>' + esc(s.name) + '</option>').join('') + '</select>' +
    '<select id="f-type"><option value="">全部检查项</option>' + Object.keys(CHECK_CN).map(k =>
      '<option value="' + k + '" ' + (type === k ? 'selected' : '') + '>' + esc(CHECK_CN[k]) + '</option>').join('') + '</select>' +
    '<input id="f-path" placeholder="页面路径筛选" value="' + esc(pathFilter) + '" style="max-width:190px">' +
    '<button class="btn small" data-act="filter-results">筛选</button>' +
    '<span class="muted" style="font-size:12px">显示最近 ' + d.total + ' 条</span></div>';
  html += '<div class="card">' + table(['时间', '站点', '页面 / 层级', '检查项', '结果', '响应', '标题 / 摘要', ''],
    d.items.map(r => '<tr><td class="muted">' + dt(r.created_at) + '</td><td>' + esc(r.site_name) + '</td>' +
      '<td class="mono" style="font-size:11px" title="' + esc(r.path) + '">' + esc(r.path) +
      (r.depth ? ' <span class="muted">L' + r.depth + '</span>' : '') + '</td>' +
      '<td>' + esc(CHECK_CN[r.check_type] || r.check_type) + '</td>' +
      '<td>' + badge(r.status, STATUS_BADGE) + '</td><td>' +
      (r.status_code ? r.status_code + ' / ' : '') + r.latency_ms + 'ms</td>' +
      '<td class="ellip" title="' + esc(r.message) + '">' + esc(r.title) + ' · ' + esc(r.message) + '</td>' +
      '<td><button class="btn small" data-act="result-detail" data-id="' + r.id + '">详情</button></td></tr>'),
    '暂无检测记录，添加站点并等待首个监测周期') + '</div>';
  page.innerHTML = html;
  CACHE.results = d.items;
}

async function renderEvents(page) {
  const f = CACHE.eventFilter || { state: '', level: '', site: '' };
  const siteId = f.site || '';
  const sites = CACHE.sites || (await api('/api/sites')).items;
  CACHE.sites = sites;
  const d = await api('/api/events?limit=300' +
    (f.state ? '&state=' + f.state : '') +
    (f.level ? '&level=' + f.level : '') +
    (siteId ? '&site_id=' + siteId : ''));
  CACHE.events = d.items;
  let html = '<div class="filters">' +
    '<select id="e-site"><option value="">全部站点</option>' + sites.map(s =>
      '<option value="' + s.id + '" ' + (String(siteId) === String(s.id) ? 'selected' : '') + '>' + esc(s.name) + '</option>').join('') + '</select>' +
    '<select id="e-state"><option value="">全部状态</option>' +
    [['open', '待处理'], ['acked', '已确认'], ['resolved', '已关闭']].map(x =>
      '<option value="' + x[0] + '" ' + (f.state === x[0] ? 'selected' : '') + '>' + x[1] + '</option>').join('') + '</select>' +
    '<select id="e-level"><option value="">全部级别</option>' +
    [['critical', '严重'], ['warning', '警告'], ['info', '提示'], ['recovery', '恢复']].map(x =>
      '<option value="' + x[0] + '" ' + (f.level === x[0] ? 'selected' : '') + '>' + x[1] + '</option>').join('') + '</select>' +
    '<button class="btn small" data-act="filter-events">筛选</button>' +
    '<span class="muted" style="font-size:12px">显示最近 ' + d.total + ' 条</span><div class="spacer"></div>' +
    '<button class="btn small" data-act="export-events">导出 CSV</button></div>';
  html += '<div class="row" style="gap:8px;margin:10px 0;flex-wrap:wrap">' +
    '<label class="row" style="gap:6px;font-size:12px;cursor:pointer">' +
    '<input type="checkbox" class="e-check-all" data-act="event-check-all"> 全选本页</label>' +
    '<span class="muted" id="e-sel-count" style="font-size:12px">已选 0 条</span>' +
    '<button class="btn small" data-act="bulk-ack">批量确认</button>' +
    '<button class="btn small" data-act="bulk-resolve">批量关闭</button>' +
    '<button class="btn small" data-act="bulk-notify">批量重发</button>' +
    '<button class="btn small" data-act="bulk-clear">取消选择</button>' +
    '<span class="muted" style="font-size:12px">仅处理有权限的告警，单次最多 200 条</span></div>';
  const rows = d.items.map(e => '<tr><td><input type="checkbox" class="e-check" data-act="event-check-one" data-id="' + e.id + '"></td>' +
    '<td class="muted">' + dt(e.created_at) + '</td>' +
    '<td>' + badge(LEVEL_CN[e.level] || e.level, { '严重': 'critical', '警告': 'warning', '提示': 'info', '恢复': 'ok' }) + '</td>' +
    '<td>' + esc(e.site_name) + '</td><td class="ellip" title="' + esc(e.title) + '">' + esc(e.title) + '</td>' +
    '<td class="ellip" title="' + esc(e.message) + '">' + esc(e.message) + '</td>' +
    '<td>' + badge(STATE_CN[e.state] || e.state, { '待处理': 'info', '已确认': 'warning', '已关闭': 'ok' }) + '</td>' +
    '<td class="muted">' + (e.notified ? '已推送' : '-') + '</td>' +
    '<td><div class="row" style="gap:4px;flex-wrap:nowrap">' +
    (e.state === 'open' ? '<button class="btn small" data-act="ack" data-id="' + e.id + '">确认</button>' : '') +
    (e.state !== 'resolved' ? '<button class="btn small" data-act="resolve" data-id="' + e.id + '">关闭</button>' : '') +
    '<button class="btn small" data-act="event-detail" data-id="' + e.id + '">详情</button>' +
    '<button class="btn small" data-act="resend" data-id="' + e.id + '">重发</button>' +
    '</div></td></tr>');
  html += '<div class="card">' + table(
    ['<input type="checkbox" class="e-check-all" data-act="event-check-all">',
     '时间', '级别', '站点', '事件', '详情', '状态', '通知', '操作'],
    rows, '暂无告警事件') + '</div>';
  page.innerHTML = html;
}

function bulkEventApi(path, ids) {
  return api(path, { method: 'POST', body: JSON.stringify({ ids }) });
}
function selectedEventIds() {
  return $$('.e-check').filter(c => c.checked).map(c => Number(c.dataset.id));
}
function updateEventSelection() {
  const box = $('#e-sel-count');
  if (box) box.textContent = '已选 ' + selectedEventIds().length + ' 条';
}

/* ---------------- 页面：报表 ---------------- */
const REPORT_PRESETS = [
  ['month', '月度'], ['last_month', '上月'], ['quarter', '季度'],
  ['last_quarter', '上季度'], ['year', '年度'], ['last_year', '上年'], ['custom', '自定义区间']
];
function reportQuery(f) {
  const qs = new URLSearchParams();
  qs.set('preset', f.preset || 'month');
  if (f.year) qs.set('year', f.year);
  if (f.month) qs.set('month', f.month);
  if (f.quarter) qs.set('quarter', f.quarter);
  if (f.preset === 'custom') {
    if (f.start) qs.set('start', f.start);
    if (f.end) qs.set('end', f.end);
  }
  return qs.toString();
}

async function renderReports(page) {
  const now = new Date();
  const f = CACHE.reportAnalysis || {
    preset: 'month', year: now.getFullYear(), month: now.getMonth() + 1,
    quarter: Math.floor(now.getMonth() / 3) + 1,
    start: now.toISOString().slice(0, 10), end: now.toISOString().slice(0, 10)
  };
  const rep = await api('/api/reports/analysis?' + reportQuery(f));
  const p = rep.period, o = rep.overall, ev = rep.event_summary;

  let html = '<div class="section-title">综合分析报告</div>';
  html += '<div class="filters">' +
    '<select id="a-preset"><option value="">全部周期</option>' + REPORT_PRESETS.map(x =>
      '<option value="' + x[0] + '" ' + (f.preset === x[0] ? 'selected' : '') + '>' + x[1] + '</option>').join('') + '</select>' +
    '<label class="row" style="gap:6px"><span class="muted">年份</span>' +
    '<input id="a-year" type="number" min="2000" max="2100" style="width:92px" value="' + esc(f.year || '') + '"></label>' +
    '<select id="a-month"><option value="">全年</option>' + Array.from({ length: 12 }, (_, i) => i + 1).map(m =>
      '<option value="' + m + '" ' + (String(f.month) === String(m) ? 'selected' : '') + '>' + m + ' 月</option>').join('') + '</select>' +
    '<select id="a-quarter"><option value="">全年</option>' + [1, 2, 3, 4].map(q =>
      '<option value="' + q + '" ' + (String(f.quarter) === String(q) ? 'selected' : '') + '>第 ' + q + ' 季度</option>').join('') + '</select>' +
    '<input type="date" id="a-start" value="' + esc(f.start || '') + '" style="max-width:150px">' +
    '<span class="muted">至</span>' +
    '<input type="date" id="a-end" value="' + esc(f.end || '') + '" style="max-width:150px">' +
    '<button class="btn small primary" data-act="analysis-report">生成报告</button>' +
    '<button class="btn small" data-act="export-analysis">导出 HTML 报告</button></div>';
  html += '<div class="meta muted" style="margin-bottom:10px">当前统计周期：' + esc(p.label) +
    '（' + esc(p.start) + ' ~ ' + esc(p.end) + '） · 生成于 ' + esc(rep.generated_at) + '</div>';
  html += '<div class="stat-grid">' +
    '<div class="stat blue"><div class="label">检查总次数</div><div class="value">' + o.checks + '</div></div>' +
    '<div class="stat good"><div class="label">整体通过率</div><div class="value">' + num(o.pass_rate, 1) + '%</div></div>' +
    '<div class="stat warn"><div class="label">告警事件</div><div class="value">' + ev.total + '</div></div>' +
    '<div class="stat"><div class="label">严重告警</div><div class="value">' + ev.critical + '</div></div>' +
    '<div class="stat"><div class="label">覆盖站点</div><div class="value">' + o.sites + '</div></div>' +
    '</div>';
  html += '<div class="card" style="border-left:3px solid #2563eb;background:#f8fbff">' +
    '<b>整体总结</b><div style="margin-top:4px">' + esc(o.summary) + '</div></div>';

  html += '<div class="section-title">各监测模块分析</div><div class="card">' +
    table(['监测模块', '检查次数', '正常', '异常', '通过率', '告警', '分析结论'],
      rep.modules.map(m => '<tr><td>' + esc(m.name) + '</td><td>' + m.total + '</td><td>' + m.ok + '</td>' +
        '<td>' + (m.warning + m.error) + '</td><td>' + num(m.pass_rate, 1) + '%</td><td>' + m.alerts + '</td>' +
        '<td class="ellip" title="' + esc(m.summary) + '">' + esc(m.summary) + '</td></tr>'),
      '暂无模块数据') + '</div>';
  html += '<div class="section-title">站点运行情况</div><div class="card">' +
    table(['站点', '检查次数', '正常', '通过率', '告警'],
      rep.sites.map(x => '<tr><td>' + esc(x.site_name) + '</td><td>' + x.checks + '</td><td>' + x.ok + '</td>' +
        '<td>' + num(x.pass_rate, 1) + '%</td><td>' + x.alerts + '</td></tr>'),
      '本期暂无站点数据') + '</div>';
  html += '<div class="section-title">重点告警</div><div class="card">' +
    table(['时间', '站点', '级别', '事件', '状态'],
      rep.recent_events.map(e => '<tr><td class="muted">' + esc(e.time) + '</td><td>' + esc(e.site) + '</td><td>' +
        badge(LEVEL_CN[e.level] || e.level, { '严重': 'critical', '警告': 'warning', '提示': 'info', '恢复': 'ok' }) +
        '</td><td class="ellip" title="' + esc(e.title) + '">' + esc(e.title) + '</td><td>' +
        esc(STATE_CN[e.state] || e.state) + '</td></tr>'), '本期无告警事件') + '</div>';

  const date = CACHE.reportDate || now.toISOString().slice(0, 10);
  const r = await api('/api/reports/daily?date=' + date);
  html += '<div class="section-title" style="margin-top:34px">单日明细</div>';
  html += '<div class="filters"><label class="row" style="gap:8px"><span class="muted">报表日期</span>' +
    '<input type="date" id="r-date" value="' + esc(date) + '"></label>' +
    '<button class="btn small" data-act="report-date">查询</button><div class="spacer"></div>' +
    '<button class="btn small" data-act="export-report">导出站点可用率 CSV</button>' +
    '<button class="btn small" data-act="export-events">导出告警 CSV</button></div>';
  html += '<div class="stat-grid">' +
    '<div class="stat blue"><div class="label">当日检查次数</div><div class="value">' + r.totals.checks + '</div></div>' +
    '<div class="stat good"><div class="label">整体可用率</div><div class="value">' + num(r.totals.uptime, 2) + '%</div></div>' +
    '<div class="stat warn"><div class="label">当日告警数</div><div class="value">' + r.totals.alerts + '</div></div>' +
    '</div>';
  html += '<div class="section-title">站点可用率明细</div><div class="card">' +
    table(['站点', '检查次数', '正常次数', '可用率', '平均响应(ms)'],
      r.sites.map(x => '<tr><td>' + esc(x.site_name) + '</td><td>' + x.total + '</td><td>' + x.ok + '</td>' +
        '<td>' + num(x.uptime, 2) + '%</td><td>' + num(x.avg_latency, 0) + '</td></tr>'),
      '该日期暂无检测数据') + '</div>';
  html += '<div class="section-title">当日告警</div><div class="card">' +
    table(['时间', '级别', '站点', '事件', '状态'],
      r.events.map(e => '<tr><td>' + dt(e.created_at) + '</td><td>' +
        badge(LEVEL_CN[e.level] || e.level, { '严重': 'critical', '警告': 'warning', '提示': 'info', '恢复': 'ok' }) +
        '</td><td>' + esc(e.site_name) + '</td><td>' + esc(e.title) + '</td><td>' +
        esc(STATE_CN[e.state] || e.state) + '</td></tr>'), '当日无告警') + '</div>';
  page.innerHTML = html;
}

/* ---------------- 页面：通知渠道 ---------------- */
const CHANNEL_TYPES = {
  email: '邮件 SMTP', wecom: '企业微信机器人', dingtalk: '钉钉机器人',
  feishu: '飞书机器人', generic: '通用 Webhook'
};
function channelFields(type, cfg) {
  cfg = cfg || {};
  const f = (k, label, ph, pw) => '<label class="field">' + esc(label) +
    '<input id="ch-' + k + '" type="' + (pw ? 'password' : 'text') + '" value="' + esc(cfg[k] || '') +
    '" placeholder="' + esc(ph || '') + '"></label>';
  if (type === 'email') return '<div class="form-grid">' +
    f('smtp_host', 'SMTP 主机', 'smtp.example.com') + f('smtp_port', '端口', '465') +
    f('username', '账号', 'user@example.com') + f('password', '密码 / 授权码', '留空保持不变', true) +
    f('from', '发件人', '') + f('recipients', '收件人（逗号分隔）', 'ops@example.com,admin@example.com') + '</div>';
  let h = '<div class="form-grid">' + f('webhook', 'Webhook 地址', 'https://...') +
    (type === 'dingtalk' || type === 'feishu' ? f('secret', '加签密钥（可选）', '留空保持不变', true) : '') + '</div>';
  if (type === 'generic') h += '<div class="hint-box" style="margin-top:12px">平台将 POST 一个 JSON：' +
    '<code class="mono">{"title": "...", "content": "...", "level": "alert", "source": "websentry"}</code></div>';
  return h;
}
function collectChannel(type) {
  const cfg = {};
  const box = $('#ch-fields');
  $$('[id^=ch-]', box || document).forEach(el => { cfg[el.id.slice(3)] = el.value.trim(); });
  if (type === 'email') cfg.smtp_port = Number(cfg.smtp_port) || 465;
  return cfg;
}
async function renderChannels(page) {
  const d = await api('/api/channels'); CACHE.channels = d;
  let html = '<div class="row" style="margin-bottom:14px"><div class="muted">告警按渠道的最低级别过滤后推送，恢复通知以「警告」级别发送</div>' +
    '<div class="spacer"></div><button class="btn primary" data-act="new-channel">+ 新增渠道</button></div>';
  html += '<div class="card">' + table(['渠道名称', '类型', '最低级别', '状态', '最近发送', '最近错误', '操作'],
    d.map(c => '<tr><td><strong>' + esc(c.name) + '</strong></td><td>' + esc(CHANNEL_TYPES[c.type] || c.type) + '</td>' +
      '<td>' + esc(LEVEL_CN[c.min_level] || c.min_level) + '</td><td>' + badge(c.enabled ? '启用' : '停用', { '启用': 'ok', '停用': 'gray' }) + '</td>' +
      '<td class="muted">' + dt(c.last_sent_at) + '</td><td class="muted ellip" title="' + esc(c.last_error) + '">' + fmt(c.last_error) + '</td>' +
      '<td><div class="row" style="gap:4px;flex-wrap:nowrap">' +
      '<button class="btn small" data-act="test-channel" data-id="' + c.id + '">测试</button>' +
      '<button class="btn small" data-act="edit-channel" data-id="' + c.id + '">编辑</button>' +
      '<button class="btn small danger" data-act="del-channel" data-id="' + c.id + '">删除</button></div></td></tr>'),
    '尚未配置通知渠道，告警将只记录在控制台') + '</div>';
  page.innerHTML = html;
}

/* ---------------- 页面：系统设置 ---------------- */
async function renderSettings(page) {
  const c = await api('/api/settings'); CACHE.settings = c;
  const f = (key, label, hint, type) => '<label class="field">' + esc(label) +
    '<input id="set-' + key + '" type="' + (type || 'text') + '" value="' + esc(c[key]) + '"></label>' +
    '<div class="muted" style="font-size:11px;margin-top:-2px">' + esc(hint) + '</div>';
  const t = (key, label, hint) => '<label class="field full">' + esc(label) +
    '<textarea id="set-' + key + '" style="min-height:90px">' + esc((c[key] || []).join('\n')) + '</textarea>' +
    '<span class="muted" style="font-size:11px">' + esc(hint) + '</span></label>';
  page.innerHTML =
    '<div class="hint-box">所有设置保存后立即生效，监测引擎最多 20 秒内对齐新的调度周期。' +
    '敏感路径探测为全局开关，且需在每个站点上单独勾选后才会执行。</div>' +
    '<div class="card"><div class="card-head"><h3>监测策略</h3></div><div class="card-body"><div class="form-grid">' +
      f('default_timeout_sec', '默认请求超时（秒）', '单个站点新增时的默认值') +
      f('failure_threshold', '连续失败告警阈值', '可用性连续失败 N 次才产生告警，抑制网络抖动') +
      f('content_similarity_threshold', '页面篡改相似度阈值', '低于该值判定疑似篡改，如 0.82') +
      f('tls_expire_warn_days', '证书到期预警天数', '剩余天数小于该值时告警') +
      f('max_workers', '并发检测线程数', '修改后需重启 worker 容器生效') +
      f('default_crawl_enabled', '新建站点默认启用爬虫（true/false）', '默认 false，仅授权站点可开启') +
      f('default_crawl_depth', '新建站点默认最大层级', '0=仅入口页，最大 5') +
      f('default_crawl_max_pages', '新建站点默认最大页面数', '新建站点预填值') +
      f('default_crawl_delay_ms', '新建站点默认请求间隔（ms）', '降低对被测站点的压力') +
      f('crawl_max_pages', '单站页面数硬上限', '站点配置超过该值时自动按此值执行') +
      f('user_agent', '探测 User-Agent', '便于被监测站点识别来源') +
      f('verify_tls', '校验 TLS 证书（true/false）', '自签名证书站点可设为 false') +
      f('check_sensitive_paths', '全局启用敏感路径探测（true/false）', '默认 false；开启前请确认授权范围') +
      f('vuln_scan_enabled', '全局启用漏洞探测（true/false）', '默认 false；站点还需单独勾选，仅被动指纹匹配') +
      f('vulnlib_auto_update', '漏洞库自动更新（true/false）', '由 worker 定时从官方 OSV 源更新') +
      f('vulnlib_update_hours', '漏洞库更新周期（小时）', '默认 24 小时') +
    '</div></div></div>' +
    '<div class="card" style="margin-top:16px"><div class="card-head"><h3>告警与数据</h3></div><div class="card-body"><div class="form-grid">' +
      f('dedup_minutes', '同类型告警去重窗口（分钟）', '窗口内相同告警不重复推送') +
      f('retention_days', '检测记录保留天数', '超期记录由引擎定期清理') +
      f('recovery_notify', '发送恢复通知（true/false）', '异常恢复后推送恢复消息') +
      f('base_url', '控制台访问地址', '用于告警消息中的跳转链接') +
    '</div></div></div>' +
    '<div class="card" style="margin-top:16px"><div class="card-head"><h3>内容安全词库与检查清单</h3></div>' +
    '<div class="card-body"><div class="form-grid">' +
      t('sensitive_words', '全局敏感词（每行一个）', '命中页面文本时产生警告') +
      t('blacklink_words', '暗链关键词（每行一个）', '锚文本命中时判定为疑似黑链') +
      t('dns_servers', '自定义 DNS 服务器（每行一个，可留空）', '留空使用容器系统 DNS') +
      t('security_headers', '要求的安全响应头（每行一个）', '缺失时产生基线告警') +
      t('sensitive_paths', '敏感路径清单（每行一个）', '仅在全局开关与站点开关同时开启时使用') +
    '</div></div></div>' +
    '<div class="row" style="margin-top:18px"><button class="btn primary" data-act="save-settings">保存全部设置</button>' +
    '<span class="muted" style="font-size:12px">修改会写入审计日志</span></div>';
}
function collectSettings() {
  const boolKeys = ['verify_tls', 'recovery_notify', 'check_sensitive_paths',
    'default_crawl_enabled', 'vuln_scan_enabled', 'vulnlib_auto_update'];
  const numKeys = ['default_timeout_sec', 'failure_threshold', 'tls_expire_warn_days',
    'max_workers', 'dedup_minutes', 'retention_days', 'default_crawl_depth',
    'default_crawl_max_pages', 'default_crawl_delay_ms', 'crawl_max_pages',
    'vulnlib_update_hours'];
  const arrKeys = ['sensitive_words', 'blacklink_words', 'dns_servers',
    'security_headers', 'sensitive_paths'];
  const out = {};
  Object.keys(CACHE.settings).forEach(k => {
    const el = $('#set-' + k);
    if (!el) return;
    let v = el.value;
    if (boolKeys.includes(k)) out[k] = /^(true|1|yes)$/i.test(v.trim());
    else if (numKeys.includes(k)) out[k] = Number(v) || 0;
    else if (arrKeys.includes(k)) out[k] = lines2arr(v);
    else out[k] = v.trim();
  });
  out.content_similarity_threshold = Number(val('set-content_similarity_threshold')) || 0.82;
  return out;
}

/* ---------------- 页面：账号与审计 ---------------- */
async function renderUsers(page) {
  // 直接改 hash 绕过导航时也要拦截
  if (!ME || !['admin', 'tenant_admin'].includes(ME.role)) {
    page.innerHTML = '<div class="card"><div class="empty">普通成员无权查看账号管理模块</div></div>';
    return;
  }
  // 审计日志仅平台管理员可读：租户账号连请求都不发，避免无谓 403
  const isAdmin = ME.role === 'admin';
  const [u, a] = await Promise.all([
    api('/api/auth/users'),
    isAdmin ? api('/api/audit?limit=100') : Promise.resolve({ items: [] })
  ]);
  CACHE.users = u;
  let html = '<div class="grid-2 equal"><div class="card"><div class="card-head"><h3>账号管理</h3>' +
    '<button class="btn small primary" data-act="new-user">+ 新增账号</button></div>' +
    table(['账号', '显示名', '角色', '状态', '最近登录', '操作'],
      u.map(x => '<tr><td><strong>' + esc(x.username) + '</strong></td><td>' + fmt(x.display_name) + '</td>' +
        '<td>' + esc(x.role) + '</td><td>' + badge(x.enabled ? '启用' : '停用', { '启用': 'ok', '停用': 'gray' }) + '</td>' +
        '<td class="muted">' + dt(x.last_login_at) + '</td><td>' +
        (x.username !== ME.username ? '<button class="btn small danger" data-act="del-user" data-id="' + x.id + '">删除</button>' : '<span class="muted">当前账号</span>') +
        '</td></tr>')) + '</div>';
  html += '<div class="card"><div class="card-head"><h3>修改当前账号密码</h3></div><div class="card-body">' +
    '<div class="form-grid">' +
    '<label class="field">原密码<input id="pw-old" type="password"></label>' +
    '<label class="field">新密码（至少 8 位）<input id="pw-new" type="password"></label></div>' +
    '<div class="row" style="margin-top:14px"><button class="btn primary" data-act="change-pw">更新密码</button></div>' +
    '</div></div></div>';
  if (isAdmin) {
    html += '<div class="section-title">操作审计日志（最近 100 条，仅平台管理员可见）</div><div class="card">' +
      table(['时间', '操作人', '动作', '对象', '来源 IP'],
        a.items.map(x => '<tr><td class="muted">' + dt(x.created_at) + '</td><td>' + esc(x.username) + '</td>' +
          '<td>' + esc(x.action) + '</td><td>' + fmt(x.target) + '</td><td class="mono">' + fmt(x.ip) + '</td></tr>'),
        '暂无审计记录') + '</div>';
  }
  html += '<div class="section-title">系统信息</div><div class="card"><div class="card-body" id="sys-info">' +
    '<span class="muted">加载中…</span></div></div>';
  page.innerHTML = html;
  try {
    const s = await api('/api/system');
    $('#sys-info').innerHTML = '<dl class="kv">' +
      '<dt>平台</dt><dd>' + esc(s.app) + ' v' + esc(s.version) + '</dd>' +
      '<dt>服务器时间</dt><dd>' + dt(s.server_time) + '</dd>' +
      '<dt>引擎心跳</dt><dd>' + dt(s.worker_heartbeat) + '</dd>' +
      '<dt>数据量</dt><dd>站点 ' + s.sites + ' · 检测记录 ' + s.results + ' · 事件 ' + s.events + ' · 启用渠道 ' + s.channels + '</dd>' +
      '<dt>数据库</dt><dd>' + (s.db_size_mb != null ? s.db_size_mb + ' MB' : '-') + '</dd>' +
      '<dt>检查能力</dt><dd>' + s.check_types.map(x => esc(x.name)).join('、') + '</dd></dl>';
  } catch (e) { $('#sys-info').textContent = e.message; }
}

/* ---------------- 页面：租户管理 ---------------- */
async function renderTenants(page) {
  if (!ME || ME.role !== 'admin') {
    page.innerHTML = '<div class="card"><div class="empty">只有平台管理员可以访问租户管理</div></div>';
    return;
  }
  const d = await api('/api/tenants');
  let html = '<div class="row" style="margin-bottom:14px"><div class="muted">共 ' + d.total +
    ' 个租户；租户之间站点、告警、通知渠道与报表完全隔离</div><div class="spacer"></div>' +
    '<button class="btn primary" data-act="new-tenant">+ 新建租户</button></div>';
  html += '<div class="card">' + table(
    ['ID', '租户名称', '标识', '联系人', '站点 / 账号', '站点上限', '状态', '操作'],
    d.items.map(t => '<tr><td class="muted">#' + t.id + '</td><td><strong>' + esc(t.name) + '</strong>' +
      '<div class="muted" style="font-size:11px">' + esc(t.note || '') + '</div></td>' +
      '<td class="mono">' + esc(t.slug) + '</td><td>' + fmt(t.contact) + '</td>' +
      '<td>' + t.site_count + ' / ' + t.user_count + '</td><td>' + t.max_sites + '</td>' +
      '<td>' + badge(t.enabled ? '启用' : '停用', { '启用': 'ok', '停用': 'gray' }) + '</td>' +
      '<td><div class="row" style="gap:4px;flex-wrap:nowrap">' +
      '<button class="btn small" data-act="tenant-users" data-id="' + t.id + '">账号</button>' +
      '<button class="btn small" data-act="edit-tenant" data-id="' + t.id + '">编辑</button>' +
      (t.id === 1 ? '' : '<button class="btn small" data-act="toggle-tenant" data-id="' + t.id + '">' +
        (t.enabled ? '停用' : '启用') + '</button>' +
        '<button class="btn small danger" data-act="del-tenant" data-id="' + t.id + '">删除</button>') +
      '</div></td></tr>'), '暂无租户') + '</div>';
  page.innerHTML = html;
}

/* ---------------- 页面：漏洞库 ---------------- */
async function renderVulns(page) {
  const [st, rules, findings] = await Promise.all([
    api('/api/vulns/status'), api('/api/vulns?limit=200'),
    api('/api/vulns/findings?limit=100'),
  ]);
  let html = '<div class="hint-box">合规说明：漏洞探测只对已授权站点做被动指纹识别（响应头 / meta / 脚本路径）' +
    '并与已知漏洞库比对，不发送攻击载荷、不做注入或口令爆破；结果需人工复核。</div>';
  html += '<div class="card"><div class="card-head"><h3>规则库状态</h3>' +
    (ME && ME.role === 'admin' ? '<button class="btn small" data-act="update-vulnlib">立即从官方源更新</button>' : '') +
    '</div><div class="card-body"><dl class="kv">' +
    '<dt>规则总数</dt><dd>' + st.total + '</dd>' +
    '<dt>来源分布</dt><dd>' + esc(JSON.stringify(st.by_source || {})) + '</dd>' +
    '<dt>跟踪组件</dt><dd>' + esc((st.components || []).join(', ') || '-') + '</dd>' +
    '<dt>最近更新</dt><dd>' + dt(st.last_update) + '</dd>' +
    '<dt>自动更新</dt><dd>' + (st.auto_update ? '每 ' + st.update_hours + ' 小时（OSV 官方 API）' : '已关闭') + '</dd>' +
    '</dl></div></div>';
  html += '<div class="card" style="margin-top:16px"><div class="card-head"><h3>最近探测结果</h3></div>' +
    table(['时间', '站点', '页面', '级别', '摘要'],
      findings.items.map(f => '<tr><td class="muted">' + dt(f.created_at) + '</td><td>' + esc(f.site_name) + '</td>' +
        '<td class="mono" style="font-size:11px">' + esc(f.path || '/') + '</td><td>' +
        badge(LEVEL_CN[f.level] || f.level, LEVEL_BADGE) + '</td><td class="ellip" title="' +
        esc(f.message) + '">' + esc(f.message) + '</td></tr>'), '暂无漏洞探测结果，需在站点中开启并全局启用') + '</div>';
  html += '<div class="card" style="margin-top:16px"><div class="card-head"><h3>规则样例（最近 ' +
    rules.total + ' 条）</h3></div>' + table(['组件', '编号', '级别', '标题', '来源'],
    rules.items.map(r => '<tr><td class="mono">' + esc(r.component) + '</td><td class="mono">' + esc(r.cve) + '</td>' +
      '<td>' + badge(LEVEL_CN[r.severity] || r.severity, LEVEL_BADGE) + '</td>' +
      '<td class="ellip" title="' + esc(r.title) + '">' + esc(r.title) + '</td><td>' + esc(r.source) + '</td></tr>'),
    '规则库为空') + '</div>';
  page.innerHTML = html;
}

const RENDER = {
  dashboard: renderDashboard, sites: renderSites, results: renderResults,
  events: renderEvents, reports: renderReports, channels: renderChannels,
  settings: renderSettings, users: renderUsers,
  tenants: renderTenants, vulns: renderVulns,
};

/* ---------------- 交互动作 ---------------- */
async function download(path, filename) {
  const res = await fetch(path, { headers: { Authorization: 'Bearer ' + TOKEN } });
  if (!res.ok) throw new Error('导出失败 HTTP ' + res.status);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

const ACTIONS = {
  'close-modal': () => closeModal(),
  'modal-ok': async () => {
    const fn = $('#modal-root')._onOk;
    if (!fn) { closeModal(); return; }
    const keep = await fn($('#modal-root'));
    if (keep !== false) closeModal();
  },
  'goto': (_el, k) => { location.hash = '#/' + k; },

  /* 站点 */
  'new-site': async () => {
    const cfg = CACHE.settings || await api('/api/settings');
    CACHE.settings = cfg;
    const defaults = {
      crawl_enabled: !!cfg.default_crawl_enabled,
      crawl_depth: cfg.default_crawl_depth == null ? 1 : cfg.default_crawl_depth,
      crawl_max_pages: cfg.default_crawl_max_pages || 20,
      crawl_delay_ms: cfg.default_crawl_delay_ms == null ? 300 : cfg.default_crawl_delay_ms,
      crawl_obey_robots: true,
    };
    openModal({
      title: '新增监测站点', wide: true, body: siteForm(defaults), okText: '创建站点',
      onOk: async () => {
        if (!chk('s-authorized')) { toast('请先确认已获得该站点的监测授权', 'err'); return false; }
        await api('/api/sites', { method: 'POST', body: JSON.stringify(collectSite()) });
        toast('站点已创建，监测引擎将在数秒内纳入调度', 'ok'); await route(true);
      }
    });
  },
  'edit-site': async (_el, id) => {
    const s = await api('/api/sites/' + id);
    openModal({ title: '编辑站点：' + s.name, wide: true, body: siteForm(s), okText: '保存修改',
      onOk: async () => {
        await api('/api/sites/' + id, { method: 'PUT', body: JSON.stringify(collectSite()) });
        toast('站点配置已更新', 'ok'); await route(true);
      } });
  },
  'del-site': (_el, id) => {
    const s = (CACHE.sites || []).find(x => x.id === id);
    openModal({ title: '删除站点', okText: '确认删除', okClass: 'danger',
      body: '<p>将删除站点 <strong>' + esc(s ? s.name : id) + '</strong> 及其全部检测记录、告警与统计数据，此操作不可恢复。</p>',
      onOk: async () => { await api('/api/sites/' + id, { method: 'DELETE' }); toast('站点已删除', 'ok'); await route(true); } });
  },
  'toggle-site': async (_el, id) => {
    await api('/api/sites/' + id + '/toggle', { method: 'PUT' }); toast('站点状态已切换', 'ok'); await route(true);
  },
  'check-now': async (_el, id) => {
    const r = await api('/api/sites/' + id + '/check', { method: 'POST' });
    toast(r.message, 'ok');
  },
  'site-detail': async (_el, id) => {
    const [s, r] = await Promise.all([api('/api/sites/' + id), api('/api/results?site_id=' + id + '&limit=30')]);
    const rows = r.items.map(x => '<tr><td class="muted">' + dt(x.created_at) + '</td><td>' +
      esc(CHECK_CN[x.check_type] || x.check_type) + '</td><td>' + badge(x.status, STATUS_BADGE) + '</td>' +
      '<td class="ellip" title="' + esc(x.message) + '">' + esc(x.title) + '</td></tr>');
    openModal({ title: '站点详情：' + s.name, wide: true,
      body: '<div class="hint-box">URL：' + esc(s.url) + '　分组：' + esc(s.group_name) +
        '　周期：' + s.interval_sec + 's　页面基线：' + (s.has_baseline ? '已建立 ' + dt(s.baseline_at) : '未建立') +
        '<br>页面监测：' + (s.crawl_enabled
          ? '受限爬虫（深度≤' + s.crawl_depth + '，上限 ' + s.crawl_max_pages + ' 页，间隔 ' + s.crawl_delay_ms + 'ms，robots ' +
            (s.crawl_obey_robots ? '遵守' : '忽略') + '）'
          : '单页模式') + '</div>' +
        '<div class="row" style="margin-bottom:14px"><button class="btn small" data-act="reset-baseline" data-id="' + id + '">重置全部基线</button>' +
        '<button class="btn small" data-act="reset-dns-baseline" data-id="' + id + '">仅重置 DNS 基线</button>' +
        (s.crawl_enabled ? '<button class="btn small" data-act="site-pages" data-id="' + id + '">查看逐页基线</button>' : '') +
        '<span class="muted" style="font-size:12px">CDN 节点调整后只用「仅重置 DNS 基线」，不会清掉内容基线</span></div>' +
        '<div class="section-title">最近 30 条检查项</div>' +
        table(['时间', '检查项', '结果', '摘要'], rows, '暂无检测记录') });
  },
  'site-pages': async (_el, id) => {
    const d = await api('/api/sites/' + id + '/pages');
    openModal({ title: '逐页内容基线（' + d.total + ' 页）', wide: true,
      body: table(['页面路径', '内容摘要', '更新时间'],
        d.items.map(p => '<tr><td class="mono" style="font-size:11px">' + esc(p.path) + '</td>' +
          '<td class="ellip" title="' + esc(p.preview) + '">' + esc(p.preview) + '</td>' +
          '<td class="muted">' + dt(p.updated_at) + '</td></tr>'),
        '尚未建立逐页基线，请先执行一次检测') });
  },
  'reset-baseline': async (_el, id) => {
    await api('/api/sites/' + id + '/baseline', { method: 'POST' });
    toast('全部基线已清除，下次检测将重新建立', 'ok'); closeModal();
  },
  'reset-dns-baseline': async (_el, id) => {
    await api('/api/sites/' + id + '/dns-baseline', { method: 'POST' });
    toast('DNS 基线已清除，内容基线保持不变', 'ok'); closeModal();
  },

  /* 记录与告警 */
  'filter-results': () => { CACHE.resultFilter = { site: val('f-site'), type: val('f-type'), path: val('f-path') }; route(true); },
  'filter-events': () => { CACHE.eventFilter = { site: val('e-site'), state: val('e-state'), level: val('e-level') }; route(true); },
  'result-detail': async (_el, id) => {
    let r = (CACHE.results || []).find(x => x.id === id);
    if (!r) {
      const d = await api('/api/results?limit=1000');
      r = (d.items || []).find(x => x.id === id);
    }
    if (!r) { toast('未找到该检测记录', 'err'); return; }
    openModal({ title: r.title, wide: true, body:
      '<dl class="kv"><dt>站点</dt><dd>' + esc(r.site_name) + '</dd><dt>检查项</dt><dd>' +
      esc(CHECK_CN[r.check_type] || r.check_type) + '</dd><dt>页面</dt><dd class="mono">' +
      esc(r.path || '/') + (r.depth ? '（第 ' + r.depth + ' 层）' : '') +
      '</dd><dt>结果</dt><dd>' + badge(r.status, STATUS_BADGE) +
      '</dd><dt>时间</dt><dd>' + dt(r.created_at) + '</dd><dt>耗时</dt><dd>' + r.latency_ms + ' ms</dd>' +
      '<dt>摘要</dt><dd>' + esc(r.message) + '</dd></dl><div class="section-title">原始明细</div>' +
      '<pre class="detail">' + esc(JSON.stringify(r.detail, null, 2)) + '</pre>' });
  },
  'event-detail': async (_el, id) => {
    let e = (CACHE.events || []).find(x => x.id === id);
    if (!e) {
      const d = await api('/api/events?limit=1000');
      e = (d.items || []).find(x => x.id === id);
    }
    if (!e) { toast('未找到该告警事件', 'err'); return; }
    openModal({ title: e.title, wide: true, body:
      '<dl class="kv"><dt>站点</dt><dd>' + esc(e.site_name) + '</dd><dt>级别</dt><dd>' +
      esc(LEVEL_CN[e.level] || e.level) + '</dd><dt>状态</dt><dd>' + esc(STATE_CN[e.state] || e.state) +
      '</dd><dt>时间</dt><dd>' + dt(e.created_at) + '</dd><dt>详情</dt><dd>' + esc(e.message) + '</dd></dl>' +
      '<div class="section-title">原始明细</div><pre class="detail">' + esc(JSON.stringify(e.detail, null, 2)) + '</pre>' });
  },
  'ack': async (_el, id) => { await api('/api/events/' + id + '/ack', { method: 'PUT' }); toast('告警已确认', 'ok'); route(true); },
  'resolve': async (_el, id) => { await api('/api/events/' + id + '/resolve', { method: 'PUT' }); toast('告警已关闭', 'ok'); route(true); },
  'resend': async (_el, id) => {
    const r = await api('/api/events/' + id + '/notify', { method: 'POST' });
    const ch = Object.keys(r.channels || {});
    toast(ch.length ? '已向 ' + ch.length + ' 个渠道重发' : '没有启用的通知渠道', ch.length ? 'ok' : 'err');
  },
  /* 告警批量操作 */
  'event-check-one': () => updateEventSelection(),
  'event-check-all': (el) => {
    $$('.e-check').forEach(c => { c.checked = el.checked; });
    $$('.e-check-all').forEach(c => { c.checked = el.checked; });
    updateEventSelection();
  },
  'bulk-clear': () => {
    $$('.e-check, .e-check-all').forEach(c => { c.checked = false; });
    updateEventSelection();
  },
  'bulk-ack': async () => {
    const ids = selectedEventIds();
    if (!ids.length) { toast('请先勾选告警', 'err'); return; }
    const r = await bulkEventApi('/api/events/bulk/ack', ids);
    toast(`已确认 ${r.changed} 条（选中 ${ids.length} 条）`, 'ok');
    route(true);
  },
  'bulk-resolve': async () => {
    const ids = selectedEventIds();
    if (!ids.length) { toast('请先勾选告警', 'err'); return; }
    if (!confirm(`确定关闭选中的 ${ids.length} 条告警吗？`)) return;
    const r = await bulkEventApi('/api/events/bulk/resolve', ids);
    toast(`已关闭 ${r.changed} 条（选中 ${ids.length} 条）`, 'ok');
    route(true);
  },
  'bulk-notify': async () => {
    const ids = selectedEventIds();
    if (!ids.length) { toast('请先勾选告警', 'err'); return; }
    const r = await bulkEventApi('/api/events/bulk/notify', ids);
    toast(`已对 ${r.total} 条告警重发通知（推送 ${r.pushed} 次）`, r.total ? 'ok' : 'err');
  },
  'export-events': () => {
    const f = CACHE.eventFilter || {};
    const q = new URLSearchParams();
    if (f.site) q.set('site_id', f.site);
    if (f.state) q.set('state', f.state);
    if (f.level) q.set('level', f.level);
    const suffix = q.toString();
    download('/api/events/export.csv' + (suffix ? '?' + suffix : ''), 'websentry_events.csv');
  },
  'export-report': () => download('/api/reports/export.csv?date=' + (CACHE.reportDate || new Date().toISOString().slice(0, 10)), 'websentry_report.csv'),
  'report-date': () => { CACHE.reportDate = val('r-date'); route(true); },
  'analysis-report': () => {
    CACHE.reportAnalysis = {
      preset: val('a-preset') || 'month', year: val('a-year'), month: val('a-month'),
      quarter: val('a-quarter'), start: val('a-start'), end: val('a-end')
    };
    route(true);
  },
  'export-analysis': () => {
    CACHE.reportAnalysis = {
      preset: val('a-preset') || 'month', year: val('a-year'), month: val('a-month'),
      quarter: val('a-quarter'), start: val('a-start'), end: val('a-end')
    };
    download('/api/reports/analysis.html?' + reportQuery(CACHE.reportAnalysis), 'websentry-report.html');
  },

  /* 渠道 */
  'new-channel': () => {
    const body = '<div class="form-grid">' +
      '<label class="field">渠道名称<input id="ch-name" value="运维告警群"></label>' +
      '<label class="field">类型<select id="ch-type">' + Object.keys(CHANNEL_TYPES).map(k =>
        '<option value="' + k + '">' + esc(CHANNEL_TYPES[k]) + '</option>').join('') + '</select></label>' +
      '<label class="field">最低推送级别<select id="ch-level"><option value="warning">警告及以上</option>' +
      '<option value="critical">仅严重</option><option value="info">全部（含提示）</option></select></label>' +
      '<label class="field">状态<select id="ch-enabled"><option value="1">启用</option><option value="0">停用</option></select></label></div>' +
      '<div class="section-title">渠道配置</div><div id="ch-fields"></div>';
    openModal({ title: '新增通知渠道', wide: true, body, okText: '创建渠道',
      onOk: async () => {
        const payload = { name: val('ch-name'), type: val('ch-type'),
          config: collectChannel(val('ch-type')), enabled: val('ch-enabled') === '1',
          min_level: val('ch-level') };
        await api('/api/channels', { method: 'POST', body: JSON.stringify(payload) });
        toast('渠道已创建，建议先点击「测试」验证', 'ok'); await route(true);
      } });
    const refresh = () => { $('#ch-fields').innerHTML = channelFields(val('ch-type'), {}); };
    $('#ch-type').addEventListener('change', refresh); refresh();
  },
  'edit-channel': async (_el, id) => {
    const c = (CACHE.channels || []).find(x => x.id === id) || await api('/api/channels').then(a => a.find(x => x.id === id));
    const body = '<div class="form-grid">' +
      '<label class="field">渠道名称<input id="ch-name" value="' + esc(c.name) + '"></label>' +
      '<label class="field">类型<select id="ch-type">' + Object.keys(CHANNEL_TYPES).map(k =>
        '<option value="' + k + '" ' + (c.type === k ? 'selected' : '') + '>' + esc(CHANNEL_TYPES[k]) + '</option>').join('') + '</select></label>' +
      '<label class="field">最低推送级别<select id="ch-level">' +
      [['warning', '警告及以上'], ['critical', '仅严重'], ['info', '全部（含提示）']].map(x =>
        '<option value="' + x[0] + '" ' + (c.min_level === x[0] ? 'selected' : '') + '>' + x[1] + '</option>').join('') + '</select></label>' +
      '<label class="field">状态<select id="ch-enabled"><option value="1" ' + (c.enabled ? 'selected' : '') + '>启用</option>' +
      '<option value="0" ' + (!c.enabled ? 'selected' : '') + '>停用</option></select></label></div>' +
      '<div class="section-title">渠道配置</div><div id="ch-fields"></div>' +
      '<div class="hint-box" style="margin-top:12px">密码 / 加签密钥显示为 ****** 时表示保持不变。</div>';
    openModal({ title: '编辑通知渠道：' + c.name, wide: true, body, okText: '保存修改',
      onOk: async () => {
        const payload = { name: val('ch-name'), type: val('ch-type'),
          config: collectChannel(val('ch-type')), enabled: val('ch-enabled') === '1',
          min_level: val('ch-level') };
        await api('/api/channels/' + id, { method: 'PUT', body: JSON.stringify(payload) });
        toast('渠道配置已保存', 'ok'); await route(true);
      } });
    const refresh = () => { $('#ch-fields').innerHTML = channelFields(val('ch-type'), c.config || {}); };
    $('#ch-type').addEventListener('change', refresh); refresh();
  },
  'test-channel': async (_el, id) => {
    const r = await api('/api/channels/' + id + '/test', { method: 'POST' });
    toast(r.ok ? '测试消息发送成功' : '发送失败：' + r.message, r.ok ? 'ok' : 'err');
    route(true);
  },
  'del-channel': async (_el, id) => {
    await api('/api/channels/' + id, { method: 'DELETE' }); toast('渠道已删除', 'ok'); route(true);
  },

  /* 租户与漏洞库 */
  'new-tenant': () => {
    openModal({ title: '新建租户', wide: true, body: '<div class="form-grid">' +
      '<label class="field">租户名称<input id="t-name"></label>' +
      '<label class="field">租户标识（英文/数字）<input id="t-slug" placeholder="acme"></label>' +
      '<label class="field">联系人<input id="t-contact"></label>' +
      '<label class="field">站点数量上限<input id="t-max" type="number" value="50"></label>' +
      '<label class="field full">备注<textarea id="t-note"></textarea></label></div>' +
      '<div class="hint-box" style="margin-top:10px">租户创建后需到「租户管理 → 账号」为其创建租户管理员；' +
      '租户之间站点、告警与通知渠道完全隔离。</div>', okText: '创建租户',
      onOk: async () => {
        await api('/api/tenants', { method: 'POST', body: JSON.stringify({
          name: val('t-name'), slug: val('t-slug'), contact: val('t-contact'),
          max_sites: Number(val('t-max')) || 50, note: val('t-note'), enabled: true,
        }) });
        toast('租户已创建', 'ok'); await route(true);
      } });
  },
  'edit-tenant': async (_el, id) => {
    const d = await api('/api/tenants');
    const t = d.items.find(x => x.id === id);
    if (!t) return;
    openModal({ title: '编辑租户：' + t.name, wide: true, body: '<div class="form-grid">' +
      '<label class="field">租户名称<input id="t-name" value="' + esc(t.name) + '"></label>' +
      '<label class="field">租户标识<input id="t-slug" value="' + esc(t.slug) + '" disabled></label>' +
      '<label class="field">联系人<input id="t-contact" value="' + esc(t.contact) + '"></label>' +
      '<label class="field">站点数量上限<input id="t-max" type="number" value="' + t.max_sites + '"></label>' +
      '<label class="field full">备注<textarea id="t-note">' + esc(t.note || '') + '</textarea></label></div>',
      okText: '保存', onOk: async () => {
        await api('/api/tenants/' + id, { method: 'PUT', body: JSON.stringify({
          name: val('t-name'), slug: t.slug, contact: val('t-contact'),
          max_sites: Number(val('t-max')) || 50, note: val('t-note'), enabled: t.enabled,
        }) });
        toast('租户已更新', 'ok'); await route(true);
      } });
  },
  'toggle-tenant': async (_el, id) => {
    await api('/api/tenants/' + id + '/toggle', { method: 'PUT' });
    toast('租户状态已切换', 'ok'); route(true);
  },
  'del-tenant': (_el, id) => openModal({ title: '删除租户', okText: '确认删除', okClass: 'danger',
    body: '<p>将删除租户 #' + id + ' 的残留数据。必须先删除该租户下所有站点与账号。</p>',
    onOk: async () => { await api('/api/tenants/' + id, { method: 'DELETE' });
      toast('租户已删除', 'ok'); await route(true); } }),
  'tenant-users': async (_el, id) => {
    const [d, tenants] = await Promise.all([api('/api/tenants/' + id + '/users'),
      api('/api/tenants')]);
    const t = tenants.items.find(x => x.id === id) || { name: '#' + id };
    const body = '<div class="hint-box">租户 <strong>' + esc(t.name) + '</strong> 的账号（总共 ' +
      d.items.length + ' 个）。租户管理员可创建本租户账号。</div>' +
      table(['账号', '显示名', '角色', '状态', '最近登录'], d.items.map(u =>
        '<tr><td class="mono">' + esc(u.username) + '</td><td>' + esc(u.display_name || '-') + '</td>' +
        '<td>' + esc(u.role) + '</td><td>' + (u.enabled ? '启用' : '停用') + '</td><td class="muted">' +
        dt(u.last_login_at) + '</td></tr>'), '该租户暂无账号') +
      '<div class="section-title">新增租户账号</div><div class="form-grid">' +
      '<label class="field">账号<input id="tu-name"></label>' +
      '<label class="field">显示名<input id="tu-display"></label>' +
      '<label class="field">初始密码（至少 8 位）<input id="tu-pass" type="password"></label>' +
      '<label class="field">角色<select id="tu-role"><option value="tenant_admin">租户管理员</option>' +
      '<option value="member">普通成员</option></select></label></div>';
    openModal({ title: '租户账号：' + t.name, wide: true, body, okText: '创建账号',
      onOk: async () => {
        await api('/api/tenants/' + id + '/users', { method: 'POST', body: JSON.stringify({
          username: val('tu-name'), display_name: val('tu-display'),
          password: $('#tu-pass').value, role: val('tu-role'),
        }) });
        toast('租户账号已创建', 'ok'); await route(true);
      } });
  },
  'update-vulnlib': async () => {
    const r = await api('/api/vulns/update', { method: 'POST' });
    const added = (r.results || []).reduce((a, x) => a + (x.added || 0), 0);
    const updated = (r.results || []).reduce((a, x) => a + (x.updated || 0), 0);
    toast('漏洞库已更新：新增 ' + added + ' 条，更新 ' + updated + ' 条', 'ok'); route(true);
  },

  /* 设置 / 账号 */
  'save-settings': async () => {
    await api('/api/settings', { method: 'PUT', body: JSON.stringify(collectSettings()) });
    toast('设置已保存', 'ok'); route(true);
  },
  'new-user': () => openModal({ title: '新增账号', body:
    '<div class="form-grid">' +
    '<label class="field">账号<input id="u-name"></label>' +
    '<label class="field">显示名<input id="u-display"></label>' +
    '<label class="field full">初始密码（至少 8 位）<input id="u-pass" type="password"></label></div>',
    okText: '创建账号', onOk: async () => {
      await api('/api/auth/users', { method: 'POST', body: JSON.stringify({
        username: val('u-name'), display_name: val('u-display'),
        password: val('u-pass'), role: 'admin' }) });
      toast('账号已创建', 'ok'); await route(true);
    } }),
  'del-user': async (_el, id) => {
    await api('/api/auth/users/' + id, { method: 'DELETE' }); toast('账号已删除', 'ok'); route(true);
  },
  'change-pw': async () => {
    await api('/api/auth/password', { method: 'PUT', body: JSON.stringify({
      old_password: $('#pw-old').value, new_password: $('#pw-new').value }) });
    toast('密码已更新，下次登录请使用新密码', 'ok');
    $('#pw-old').value = ''; $('#pw-new').value = '';
  },
};

document.addEventListener('click', async (e) => {
  const el = e.target.closest('[data-act]');
  if (!el) return;
  if (el.tagName === 'A' || el.tagName === 'BUTTON') e.preventDefault();
  const fn = ACTIONS[el.dataset.act];
  if (!fn) return;
  // data-* 属性取出来是字符串；缓存中的 id 是数字。
  // 这里统一把纯数字的 id 转成数字，否则严格相等比较会匹配失败，
  // 详情类按钮会静默 return（看起来像"点击无反应"）。
  const raw = el.dataset.id;
  const id = (raw !== undefined && /^\d+$/.test(raw)) ? Number(raw) : raw;
  try { await fn(el, id); }
  catch (err) { toast(err.message, 'err'); }
});
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });

boot();
