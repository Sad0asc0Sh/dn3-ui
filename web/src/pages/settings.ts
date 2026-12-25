import { $, ApiError, ago, bytes, closeModals, confirmBox, dateOnly, del, esc, fail, get, icon, openModal, post, put, refreshStatus, start, toast } from '../common';
import { bindSvc, refresh as refreshDns } from '../svc';

interface Listener { proto: string; ip: string; port: number; path?: string; enabled: boolean }
interface CDNProfile {
  name: string; network_profile: string; rollout_mode: string; domains?: string[];
  max_ttl: number; evidence_ttl: number; min_throughput_mbps: number; max_stall_pct: number;
  max_answers: number; suppress_aaaa: boolean; suppress_https_svcb: boolean;
}
interface CDNHealthEntry {
  network_profile: string; domain: string; ip: string; vantage: string; port: number; proto: string;
  state: string; connect_ok: boolean; connect_ms: number; throughput_mbps: number; stall_pct: number;
  sample_bytes: number; err_reason?: string; observed_at: number; expires_at: number;
}
interface CDNHealthStats {
  active_served: number; shadow_evaluated: number; fallback_direct: number;
  dnssec_passthrough: number; unhealthy_avoided: number; probes_ingested: number; probes_rejected: number;
}
interface CDNHealthResp { stats?: CDNHealthStats; profiles?: Record<string, CDNProfile>; health?: CDNHealthEntry[] }
interface CDNSaveResp { ok: boolean; cdn?: { profiles: Record<string, CDNProfile> } }
interface Settings {
  general: { listen_ip: string; port: number; path: string; domain: string; whitelist: boolean; public_limit_gb: number; public_speed_mbps: number; retention: boolean };
  ssl: { method: string; email: string; http_port: number; cf_token: string; cert_path: string; key_path: string; auto_renew: boolean };
  cert: { domain: string; issuer: string; expires: number; days: number; valid: boolean; short: boolean };
  dns: { listeners: Listener[]; upstreams: string[]; cache: boolean; ttl: number };
  cdn: { profiles: Record<string, CDNProfile> };
  geo: { interval_h: number };
  telegram: { enabled: boolean; token: string; chat_id: string; via: number; notify: { login: boolean; failed_login: boolean; node_down: boolean; cert_expiry: boolean }; backup: boolean; backup_interval_h: number; backup_password: string };
  api: { enabled: boolean };
  update: { nodes_too: boolean; check_daily: boolean; last_check: number; latest: string; latest_date: string; notes: string[] };
  account: { username: string; totp: boolean };
  base_url: string; server_ip: string; version: string; built: string;
}

const inp = (id: string) => $<HTMLInputElement>(id);
const sel = (id: string) => $<HTMLSelectElement>(id);
const NAMES: Record<string, [string, string]> = { udp: ['UDP', 'Plain DNS'], tcp: ['TCP', 'Plain DNS'], dot: ['DoT', 'DNS over TLS'], doh: ['DoH', 'DNS over HTTPS'], doq: ['DoQ', 'DNS over QUIC'] };

start(async () => {
  // tabs
  const tabs = document.querySelectorAll<HTMLElement>('.vtab'), panes = document.querySelectorAll<HTMLElement>('.spane');
  let onTab: ((t: string) => void) | null = null;
  function go(t: string) {
    if (!document.querySelector('.spane[data-pane="' + t + '"]')) t = 'general';
    tabs.forEach(b => b.classList.toggle('on', b.getAttribute('data-tab') === t));
    panes.forEach(p => p.classList.toggle('on', p.getAttribute('data-pane') === t));
    if (location.hash !== '#' + t) history.replaceState(null, '', '#' + t);
    if (onTab) onTab(t);
  }
  tabs.forEach(b => b.addEventListener('click', () => go(b.getAttribute('data-tab')!)));
  window.addEventListener('hashchange', () => go(location.hash.slice(1)));
  go(location.hash.slice(1) || 'general');

  let S: Settings = await get<Settings>('settings');
  let logInfo: { retention: boolean; size: number; free: number; per_month: number } | null = null;

  // ---- general ----
  // the mode is switched from the top bar; here only the rows for the current one show
  function pub() {
    const wl = S.general.whitelist;
    document.querySelectorAll<HTMLElement>('[data-public]').forEach(r => { r.hidden = wl; });
    document.querySelectorAll<HTMLElement>('[data-wl]').forEach(r => { r.hidden = !wl; });
  }
  function fillGeneral() {
    const g = S.general;
    inp('g-ip').value = g.listen_ip; inp('g-port').value = String(g.port); inp('g-path').value = g.path; inp('g-domain').value = g.domain;
    inp('g-plimit').value = String(g.public_limit_gb); inp('g-pspeed').value = String(g.public_speed_mbps);
    inp('ret').checked = g.retention; retDraw(); pub();
  }
  function retDraw() {
    const on = inp('ret').checked, n = $('ret-note');
    n.textContent = on ? 'Keeps the database small. Turn off to keep every log forever.' : 'Off: every log is kept forever.' + (logInfo ? ' The database grows about ' + bytes(logInfo.per_month) + ' a month.' : '');
    n.style.color = on ? '' : 'var(--warn)';
  }
  async function saveGeneral(extra: Record<string, unknown> = {}) {
    const g = Object.assign({}, S.general, {
      listen_ip: inp('g-ip').value.trim(), port: +inp('g-port').value, path: inp('g-path').value.trim(), domain: inp('g-domain').value.trim(),
      public_limit_gb: +inp('g-plimit').value || 0, public_speed_mbps: +inp('g-pspeed').value || 0, retention: inp('ret').checked,
    }, extra);
    const r = await put<{ redirect?: string }>('settings/general', g);
    S.general = g;
    if (r.redirect) { toast('Saved. Moving to the new address…'); setTimeout(() => { location.href = r.redirect!; }, 1500); return; }
    toast('Saved');
    refreshStatus();
  }
  fillGeneral();
  get('logs/info').then(i => { logInfo = i; $('ret-size').textContent = bytes(i.size); retDraw(); }).catch(() => { /* ignore */ });
  inp('ret').addEventListener('change', () => {
    if (inp('ret').checked) { saveGeneral({ retention: true }).catch(fail); retDraw(); return; }
    inp('ret').checked = true;
    if (logInfo) {
      $('keep-grow').textContent = bytes(logInfo.per_month);
      $('keep-free').textContent = bytes(logInfo.free);
      $('keep-months').textContent = logInfo.per_month > 0 ? ', enough for about ' + Math.max(1, Math.floor(logInfo.free / logInfo.per_month)) + ' months' : '';
    }
    openModal('m-keep');
  });
  document.addEventListener('click', e => {
    if ((e.target as HTMLElement).closest('[data-keep-ok]')) { inp('ret').checked = false; retDraw(); saveGeneral({ retention: false }).catch(fail); }
  });

  // ---- SSL ----
  function sslFields() {
    const m = sel('ssl-m').value;
    document.querySelectorAll<HTMLElement>('[data-ssl]').forEach(r => { r.hidden = r.getAttribute('data-ssl')!.split(' ').indexOf(m) < 0; });
    $('ssl-go').textContent = m === 'custom' ? 'Load certificate' : 'Get certificate';
    $('ssl-go').hidden = m === 'none';
  }
  function fillSSL() {
    const s = S.ssl, c = S.cert;
    sel('ssl-m').value = s.method; inp('ssl-email').value = s.email; inp('ssl-port').value = String(s.http_port);
    inp('ssl-cf').value = s.cf_token; inp('ssl-cert').value = s.cert_path; inp('ssl-key').value = s.key_path; inp('ssl-renew').checked = s.auto_renew;
    if (c && c.domain) {
      $('cert-name').textContent = c.domain;
      $('cert-sub').textContent = c.issuer + ' · expires ' + dateOnly(c.expires) + (c.short ? ' · short-lived, renews every few days' : '');
      $('cert-pill').className = 'pill ' + (!c.valid ? 'pill--error' : c.days < (c.short ? 1 : 14) ? 'pill--warn' : 'pill--ok');
      $('cert-pill').textContent = c.valid ? 'Valid · ' + (c.days < 1 ? 'under a day' : c.days + (c.days === 1 ? ' day' : ' days')) : 'Expired';
    }
    const ip = S.server_ip;
    $('use-ip').hidden = !ip;
    $('use-ip').textContent = 'Use this server\'s IP (' + ip + ')';
    sslFields();
  }
  $('use-ip').addEventListener('click', () => { inp('g-domain').value = S.server_ip; inp('g-domain').focus(); });
  // the address lives in the general settings; it is saved with the SSL ones
  async function saveAddress() {
    const d = inp('g-domain').value.trim().toLowerCase();
    if (d === S.general.domain) return;
    await put('settings/general', { domain: d });
    S.general.domain = d;
  }
  fillSSL();
  sel('ssl-m').addEventListener('change', sslFields);
  const sslBody = () => ({ method: sel('ssl-m').value, email: inp('ssl-email').value.trim(), http_port: +inp('ssl-port').value || 80, cf_token: inp('ssl-cf').value, cert_path: inp('ssl-cert').value.trim(), key_path: inp('ssl-key').value.trim(), auto_renew: inp('ssl-renew').checked });
  $('ssl-go').addEventListener('click', async () => {
    const b = $('ssl-go'); b.classList.add('busy'); const old = b.textContent; b.textContent = sel('ssl-m').value === 'custom' ? 'Loading…' : 'Asking Let\'s Encrypt…';
    try {
      await saveAddress();
      await put('settings/ssl', sslBody());
      const r = await post<{ cert: Settings['cert']; reload: boolean }>('ssl/obtain');
      S.cert = r.cert; fillSSL();
      toast('Certificate ready for ' + r.cert.domain);
      if (r.reload) setTimeout(() => { location.href = location.href.replace(/^http:/, 'https:'); }, 1500);
    } catch (e) { fail(e); } finally { b.classList.remove('busy'); b.textContent = old; }
  });

  // ---- DNS server ----
  bindSvc();
  function fillDNS() {
    $('lsn').innerHTML = S.dns.listeners.map((l, i) => '<tr><td><b>' + NAMES[l.proto][0] + '</b><small>' + NAMES[l.proto][1] + '</small></td>'
      + '<td><input class="input mono" data-l="' + i + '" data-k="ip" value="' + esc(l.ip) + '"></td>'
      + '<td><input class="input mono" data-l="' + i + '" data-k="port" value="' + l.port + '"></td>'
      + '<td>' + (l.proto === 'doh' ? '<input class="input mono" data-l="' + i + '" data-k="path" value="' + esc(l.path || '/dns-query') + '" aria-label="DoH path">' : '') + '</td>'
      + '<td class="r"><label class="switch"><input type="checkbox" data-l="' + i + '" data-k="enabled"' + (l.enabled ? ' checked' : '') + (l.proto === 'doq' ? ' disabled title="Not available in this version"' : '') + ' aria-label="' + NAMES[l.proto][0] + '"><i></i></label></td></tr>').join('');
    $<HTMLTextAreaElement>('d-ups').value = S.dns.upstreams.join('\n');
    inp('d-cache').checked = S.dns.cache; inp('d-ttl').value = String(S.dns.ttl);
  }
  fillDNS();
  refreshDns();

  // ---- Direct CDN ----
  let cdnHealth: CDNHealthResp | null = null;
  let cdnBusy = false;
  let cdnEditKey = '';
  let cdnModalMode = 'off';
  const cdnMap = (): Record<string, CDNProfile> => (S.cdn && S.cdn.profiles) || {};
  function cloneCDNProfiles(): Record<string, CDNProfile> {
    const src = cdnMap();
    const out: Record<string, CDNProfile> = {};
    for (const k of Object.keys(src)) out[k] = Object.assign({}, src[k], src[k].domains ? { domains: src[k].domains!.slice() } : {});
    return out;
  }
  function cdnBadgeDraw(list: CDNProfile[]) {
    const badge = $('cdn-badge');
    const hasActive = list.some(p => p.rollout_mode === 'active');
    const hasShadow = list.some(p => p.rollout_mode === 'shadow');
    if (hasActive) {
      badge.hidden = false;
      badge.textContent = 'active';
      badge.className = 'badge ok';
    } else if (hasShadow) {
      badge.hidden = false;
      badge.textContent = 'shadow';
      badge.className = 'badge warn';
    } else {
      badge.hidden = true;
    }
  }
  function cdnEvidenceSummary(net: string): string {
    const entries = (cdnHealth && cdnHealth.health) || [];
    const mine = entries.filter(e => e.network_profile === net);
    if (!mine.length) return '<span class="muted">No fresh probes</span>';
    const h = mine.filter(e => e.state === 'healthy').length;
    const d = mine.filter(e => e.state === 'degraded').length;
    const u = mine.filter(e => e.state === 'unhealthy').length;
    const parts: string[] = [];
    if (h) parts.push('<span class="pill pill--ok">' + h + ' healthy</span>');
    if (d) parts.push('<span class="pill pill--warn">' + d + ' degraded</span>');
    if (u) parts.push('<span class="pill pill--error">' + u + ' unhealthy</span>');
    return '<span style="display:inline-flex;gap:4px;flex-wrap:wrap">' + (parts.join('') || '<span class="muted">' + mine.length + ' entries</span>') + '</span>';
  }
  function drawCDN() {
    const list = Object.values(cdnMap()).sort((a, b) => a.name.localeCompare(b.name));
    cdnBadgeDraw(list);
    $('cdn-rows').innerHTML = list.length ? list.map(p => {
      const m = p.rollout_mode || 'off';
      const modes = ['off', 'shadow', 'active'].map(v => '<button type="button" data-cdn-quick="' + esc(p.name) + '" data-mode="' + v + '"' + (m === v ? ' class="on"' : '') + (cdnBusy ? ' disabled' : '') + '>' + (v === 'off' ? 'Off' : v === 'shadow' ? 'Shadow' : 'Active') + '</button>').join('');
      const meta = esc(p.network_profile) + ' · max ' + p.max_ttl + 's TTL · ≥' + p.min_throughput_mbps + ' Mbps · ≤' + p.max_stall_pct + '% stall';
      return '<tr><td><b class="mono" style="font-weight:600">' + esc(p.name) + '</b><span class="cdn-sub">' + meta + '</span></td>'
        + '<td><div class="radios cdn-modes">' + modes + '</div></td>'
        + '<td>' + cdnEvidenceSummary(p.network_profile) + '</td>'
        + '<td class="r" style="white-space:nowrap"><button class="icon-btn" data-cdn-edit="' + esc(p.name) + '" aria-label="Edit ' + esc(p.name) + '">' + icon('i-edit', 'icon-16') + '</button>'
        + '<button class="icon-btn danger" data-cdn-del="' + esc(p.name) + '" aria-label="Delete ' + esc(p.name) + '">' + icon('i-trash', 'icon-16') + '</button></td></tr>';
    }).join('') : '<tr><td colspan="4" class="empty">No Direct CDN profiles yet.</td></tr>';
  }
  function drawCDNHealth() {
    const st = cdnHealth && cdnHealth.stats;
    const stats: [string, string][] = st ? [
      ['Active served', st.active_served.toLocaleString('en-US')],
      ['Shadow evaluated', st.shadow_evaluated.toLocaleString('en-US')],
      ['Fallback direct', st.fallback_direct.toLocaleString('en-US')],
      ['Unhealthy avoided', st.unhealthy_avoided.toLocaleString('en-US')],
      ['Probes ingested', st.probes_ingested.toLocaleString('en-US')],
      ['Probes rejected', st.probes_rejected.toLocaleString('en-US')],
    ] : [];
    $('cdn-stats').innerHTML = stats.map(x => '<div><small>' + esc(x[0]) + '</small><b>' + esc(x[1]) + '</b></div>').join('');
    const entries = (cdnHealth && cdnHealth.health) || [];
    $('cdn-health-rows').innerHTML = entries.length ? entries.map(e => {
      const cls = e.state === 'healthy' ? 'pill--ok' : e.state === 'degraded' ? 'pill--warn' : e.state === 'unhealthy' ? 'pill--error' : 'pill--off';
      const spd = e.sample_bytes > 0 ? e.throughput_mbps.toFixed(1) + ' Mbps' : '-';
      const stl = e.sample_bytes > 0 ? Math.round(e.stall_pct) + '%' : '-';
      return '<tr><td class="mono">' + esc(e.domain) + '</td><td class="mono">' + esc(e.ip) + '</td><td class="mono muted">' + esc(e.network_profile) + '</td>'
        + '<td><span class="pill ' + cls + '">' + esc(e.state) + '</span></td>'
        + '<td class="r mono">' + esc(spd) + '</td><td class="r mono">' + esc(stl) + '</td><td class="r mono muted">' + ago(e.observed_at) + '</td></tr>';
    }).join('') : '<tr><td colspan="7" class="empty">No fresh probe evidence yet</td></tr>';
  }
  async function refreshCDNHealth() {
    cdnHealth = await get<CDNHealthResp>('cdn/health');
    if (cdnHealth && cdnHealth.profiles) {
      S.cdn = { profiles: cdnHealth.profiles };
    }
    drawCDN();
    drawCDNHealth();
  }
  async function saveCDN(profiles: Record<string, CDNProfile>, msg: string) {
    if (cdnBusy) return;
    cdnBusy = true;
    drawCDN();
    try {
      const r = await put<CDNSaveResp>('settings/cdn', { profiles });
      S.cdn = r.cdn || { profiles };
      toast(msg);
      refreshCDNHealth().catch(() => { /* ignore */ });
    } finally {
      cdnBusy = false;
      drawCDN();
    }
  }
  function setCDNModalMode(m: string) {
    cdnModalMode = m;
    $('cdn-mode').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-mode') === m));
  }
  function openCDNModal(p: CDNProfile | null) {
    cdnEditKey = p ? p.name : '';
    $('cdn-m-title').textContent = p ? 'Edit profile · ' + p.name : 'New Direct CDN profile';
    inp('cdn-name').value = p ? p.name : '';
    inp('cdn-name').disabled = !!p;
    inp('cdn-net').value = p ? p.network_profile : 'pilot-ir';
    setCDNModalMode(p ? (p.rollout_mode || 'off') : 'off');
    inp('cdn-ttl').value = String(p ? p.max_ttl : 60);
    inp('cdn-evttl').value = String(p ? p.evidence_ttl : 600);
    inp('cdn-tp').value = String(p ? p.min_throughput_mbps : 2);
    inp('cdn-stall').value = String(p ? p.max_stall_pct : 20);
    inp('cdn-ans').value = String(p ? p.max_answers : 1);
    inp('cdn-no4').checked = !!(p && p.suppress_aaaa);
    inp('cdn-nosvcb').checked = !!(p && p.suppress_https_svcb);
    openModal('m-cdn');
  }
  $('cdn-new').addEventListener('click', () => openCDNModal(null));
  $('cdn-mode').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-mode]');
    if (b) setCDNModalMode(b.getAttribute('data-mode')!);
  });
  $('cdn-save').addEventListener('click', async () => {
    const name = inp('cdn-name').value.trim().toLowerCase();
    const net = inp('cdn-net').value.trim().toLowerCase();
    const maxTTL = +inp('cdn-ttl').value;
    const evTTL = +inp('cdn-evttl').value;
    const minTP = +inp('cdn-tp').value;
    const maxStall = +inp('cdn-stall').value;
    const maxAns = +inp('cdn-ans').value;
    if (!name || /\s/.test(name)) { toast('Enter a profile name without spaces', 'err'); return; }
    if (!net) { toast('Enter a network profile', 'err'); return; }
    if (!(maxTTL >= 1 && maxTTL <= 300)) { toast('Max TTL must be between 1 and 300 seconds', 'err'); return; }
    if (!(evTTL >= 1 && evTTL <= 3600)) { toast('Evidence TTL must be between 1 and 3600 seconds', 'err'); return; }
    if (!(minTP > 0)) { toast('Min speed must be greater than 0 Mbps', 'err'); return; }
    if (!(maxStall >= 1 && maxStall <= 100)) { toast('Max stall must be between 1 and 100%', 'err'); return; }
    if (!(maxAns >= 1 && maxAns <= 4)) { toast('Max answers must be between 1 and 4', 'err'); return; }
    const next = cloneCDNProfiles();
    if (!cdnEditKey && next[name]) { toast('Profile "' + name + '" already exists', 'err'); return; }
    const existing = cdnEditKey ? next[cdnEditKey] : undefined;
    const prof: CDNProfile = {
      name,
      network_profile: net,
      rollout_mode: cdnModalMode,
      max_ttl: Math.round(maxTTL),
      evidence_ttl: Math.round(evTTL),
      min_throughput_mbps: minTP,
      max_stall_pct: maxStall,
      max_answers: Math.round(maxAns),
      suppress_aaaa: inp('cdn-no4').checked,
      suppress_https_svcb: inp('cdn-nosvcb').checked,
    };
    if (existing && existing.domains && existing.domains.length) prof.domains = existing.domains.slice();
    next[name] = prof;
    const btn = $('cdn-save'); btn.classList.add('busy');
    try {
      await saveCDN(next, name + ' saved (' + cdnModalMode + ')');
      closeModals();
    } catch (e) { fail(e); } finally { btn.classList.remove('busy'); }
  });
  $('cdn-rows').addEventListener('click', async e => {
    const t = e.target as HTMLElement;
    const qb = t.closest<HTMLElement>('[data-cdn-quick]');
    if (qb) {
      const name = qb.getAttribute('data-cdn-quick')!;
      const mode = qb.getAttribute('data-mode')!;
      const cur = cdnMap()[name];
      if (!cur || cur.rollout_mode === mode || cdnBusy) return;
      const next = cloneCDNProfiles();
      next[name].rollout_mode = mode;
      try { await saveCDN(next, name + ' switched to ' + mode); } catch (er) { fail(er); }
      return;
    }
    const eb = t.closest<HTMLElement>('[data-cdn-edit]');
    if (eb) {
      const p = cdnMap()[eb.getAttribute('data-cdn-edit')!];
      if (p) openCDNModal(p);
      return;
    }
    const db = t.closest<HTMLElement>('[data-cdn-del]');
    if (db) {
      const name = db.getAttribute('data-cdn-del')!;
      if (await confirmBox('Delete ' + name + '?', 'Profiles currently used by a Direct CDN DNS group cannot be deleted.', 'Delete')) {
        const next = cloneCDNProfiles();
        delete next[name];
        try { await saveCDN(next, name + ' deleted'); } catch (er) { fail(er); }
      }
    }
  });
  $('cdn-refresh').addEventListener('click', async () => {
    const b = $('cdn-refresh'); b.classList.add('spin');
    try { await refreshCDNHealth(); } catch (e) { fail(e); } finally { b.classList.remove('spin'); }
  });
  $('cdn-flush').addEventListener('click', async () => {
    const b = $('cdn-flush'); b.classList.add('busy');
    try {
      await post('dns/cache/flush', { partition: 'direct_cdn' });
      toast('Direct CDN cache flushed');
      refreshCDNHealth().catch(() => { /* ignore */ });
    } catch (e) { fail(e); } finally { b.classList.remove('busy'); }
  });
  drawCDN();
  drawCDNHealth();
  refreshCDNHealth().catch(() => { /* optional */ });
  onTab = (t: string) => { if (t === 'cdn') refreshCDNHealth().catch(() => { /* ignore */ }); };

  // ---- geo ----
  async function fillGeo() {
    const g = await get('geo');
    $('geo-ver').textContent = g.version || '-'; $('geo-bundled').textContent = g.bundled || 'none';
    $('geo-site').textContent = g.sites.toLocaleString('en-US') + ' categories · ' + bytes(g.site_size) + ' · used by DNS groups';
    $('geo-ip').textContent = g.ip_codes.toLocaleString('en-US') + ' codes · ' + bytes(g.ip_size) + ' · used for the client country and flag';
    sel('geo-int').value = String(g.settings.interval_h);
  }
  fillGeo().catch(fail);
  $('geo-now').addEventListener('click', async () => {
    const b = $('geo-now'); b.classList.add('spin');
    try { const r = await post<{ version: string; changed: boolean }>('geo/update'); toast(r.changed ? 'Geo files updated to ' + r.version + ', loaded live' : 'Already the newest files (' + r.version + ')'); fillGeo(); }
    catch (e) { fail(e); } finally { b.classList.remove('spin'); }
  });

  // ---- backup ----
  $('rs-pick').addEventListener('click', () => $('rs-file').click());
  $('rs-file').addEventListener('change', () => {
    const f = inp('rs-file').files; if (!f || !f.length) return;
    $('rs-names').innerHTML = Array.from(f).map(x => esc(x.name) + ' · ' + bytes(x.size)).join('<br>');
    inp('rs-pw').value = '';
    openModal('m-restore');
  });
  $('rs-go').addEventListener('click', async () => {
    const f = inp('rs-file').files; if (!f) return;
    const fd = new FormData();
    Array.from(f).forEach(x => fd.append('file', x));
    fd.append('password', inp('rs-pw').value);
    const b = $('rs-go'); b.classList.add('busy'); b.textContent = 'Restoring…';
    try {
      await post('restore', fd);
      closeModals(); toast('Restored. The panel restarts now…');
      setTimeout(() => location.reload(), 5000);
    } catch (e) { fail(e); } finally { b.classList.remove('busy'); b.textContent = 'Restore'; inp('rs-file').value = ''; }
  });

  // ---- telegram ----
  async function fillTelegram() {
    const t = S.telegram;
    inp('tg-on').checked = t.enabled; inp('tg-token').value = t.token; inp('tg-chat').value = t.chat_id;
    const nodes = await get<{ id: number; name: string; local: boolean; l7: boolean; joined: boolean }[]>('nodes');
    sel('tg-via').innerHTML = '<option value="0">Direct</option>' + nodes.filter(n => !n.local && n.l7 && n.joined).map(n => '<option value="' + n.id + '">Node ' + esc(n.name) + '</option>').join('');
    sel('tg-via').value = String(t.via || 0);
    inp('tg-n-login').checked = t.notify.login; inp('tg-n-fail').checked = t.notify.failed_login; inp('tg-n-node').checked = t.notify.node_down; inp('tg-n-cert').checked = t.notify.cert_expiry;
    inp('tg-bk').checked = t.backup; sel('tg-int').value = String(t.backup_interval_h); inp('tg-pw').value = t.backup_password;
  }
  fillTelegram().catch(fail);
  const tgBody = () => ({
    enabled: inp('tg-on').checked, token: inp('tg-token').value, chat_id: inp('tg-chat').value, via: +sel('tg-via').value,
    notify: { login: inp('tg-n-login').checked, failed_login: inp('tg-n-fail').checked, node_down: inp('tg-n-node').checked, cert_expiry: inp('tg-n-cert').checked },
    backup: inp('tg-bk').checked, backup_interval_h: +sel('tg-int').value, backup_password: inp('tg-pw').value,
  });
  $('tg-test').addEventListener('click', async () => {
    const b = $('tg-test'); b.classList.add('busy');
    try { await put('settings/telegram', tgBody()); await post('telegram/test'); toast('Sent. Check the admin chat.'); }
    catch (e) { fail(e); } finally { b.classList.remove('busy'); }
  });

  // ---- API tokens ----
  inp('api-on').checked = S.api.enabled;
  inp('api-url').value = S.base_url + 'api/v1';
  inp('api-on').addEventListener('change', () => put('settings/api', { enabled: inp('api-on').checked }).then(() => toast(inp('api-on').checked ? 'API on' : 'API off')).catch(fail));
  $('api-copy').addEventListener('click', () => navigator.clipboard.writeText(inp('api-url').value).then(() => toast('Copied')));
  async function fillTokens() {
    const ts = await get<{ id: number; name: string; last4: string; created: number; last_used: number; expires: number }[]>('tokens');
    $('toks').innerHTML = ts.length ? ts.map(t => '<tr><td>' + esc(t.name) + '</td><td class="tok">dns-ui_••••••' + esc(t.last4) + '</td><td class="mono muted">' + dateOnly(t.created) + '</td><td class="mono muted">' + ago(t.last_used) + '</td><td class="mono muted">' + (t.expires ? dateOnly(t.expires) : 'never') + '</td>'
      + '<td class="r"><button class="icon-btn danger" data-revoke="' + t.id + '" data-name="' + esc(t.name) + '" aria-label="Revoke">' + icon('i-trash', 'icon-16') + '</button></td></tr>').join('')
      : '<tr><td colspan="6" class="empty">No tokens yet</td></tr>';
  }
  fillTokens().catch(fail);
  $('tok-new').addEventListener('click', () => {
    inp('t-name').value = ''; sel('t-exp').value = '0'; $('t-out-row').hidden = true; $('t-create').hidden = false; $('t-cancel').textContent = 'Cancel';
    openModal('m-token');
  });
  $('t-create').addEventListener('click', async () => {
    try {
      const r = await post<{ secret: string }>('tokens', { name: inp('t-name').value, days: +sel('t-exp').value });
      $('t-out').textContent = r.secret; $('t-out-row').hidden = false; $('t-create').hidden = true; $('t-cancel').textContent = 'Done';
      fillTokens();
    } catch (e) { fail(e); }
  });
  $('t-copy').addEventListener('click', () => navigator.clipboard.writeText($('t-out').textContent || '').then(() => toast('Token copied')));
  document.addEventListener('click', async e => {
    const b = (e.target as HTMLElement).closest('[data-revoke]'); if (!b) return;
    if (await confirmBox('Revoke ' + b.getAttribute('data-name') + '?', 'Programs using this token lose access at once.', 'Revoke')) {
      try { await del('tokens/' + b.getAttribute('data-revoke')); toast('Token revoked'); fillTokens(); } catch (er) { fail(er); }
    }
  });

  // ---- update ----
  interface UpdateJob { running: boolean; step?: string; target?: string; error?: string; started_at?: number }
  interface UpdateResp { current: string; built?: string; settings: Settings['update']; available: boolean; docker?: boolean; error?: string; job?: UpdateJob }
  let docker = false;
  let currentVersion = '';
  const UPDATE_STEPS = ['backup', 'download', 'verify', 'restart'];
  const isTransientStatus = (s: number) => s === 502 || s === 503 || s === 504 || (s >= 520 && s <= 526);
  const isTransientErr = (e: unknown) => !(e instanceof ApiError) || isTransientStatus(e.status);
  function renderUpdateSteps(step: string) {
    const steps = document.querySelectorAll('#upd-steps li');
    if (step === 'done') { steps.forEach(s => { s.className = 'done'; }); return; }
    const idx = UPDATE_STEPS.indexOf(step);
    steps.forEach((s, i) => {
      s.className = idx < 0 ? '' : i < idx ? 'done' : i === idx ? 'now' : '';
    });
  }
  function waitForRestart(initialVersion: string) {
    renderUpdateSteps('restart');
    const b = $<HTMLButtonElement>('upd-go');
    b.disabled = true; b.classList.add('spin'); b.textContent = 'Restarting…';
    let sawDown = false;
    const poll = async () => {
      try {
        const s = await get<{ version: string }>('status');
        if ((s && s.version && s.version !== initialVersion) || sawDown) {
          renderUpdateSteps('done');
          location.reload();
          return;
        }
      } catch {
        sawDown = true;
      }
      setTimeout(poll, 2000);
    };
    setTimeout(poll, 2000);
  }
  function fillUpdate(u: Settings['update'], available: boolean, current: string, built?: string) {
    currentVersion = current;
    $('up-cur').textContent = current; $('up-built').textContent = built ? 'built ' + built.slice(0, 10) : '';
    $('up-arrow').hidden = $('up-av').hidden = !available;
    $('up-go').hidden = !available || docker; // a container is updated by pulling the image
    $('up-docker').hidden = !docker;
    $('up-badge').hidden = !available;
    $('up-new').textContent = u.latest; $('up-date').textContent = u.latest_date ? 'released ' + u.latest_date : '';
    $('up-notes-box').hidden = !available || !u.notes || !u.notes.length;
    $('up-notes-t').textContent = "What's new in " + u.latest;
    $('up-notes').innerHTML = (u.notes || []).map(n => '<li>' + esc(n) + '</li>').join('');
    $('upd-t').textContent = 'Update to ' + u.latest;
    $('up-last').textContent = u.last_check ? 'Last checked ' + ago(u.last_check) + '.' + (available ? '' : ' ' + current + ' is the newest.') : 'Not checked yet.';
    inp('up-nodes').checked = u.nodes_too; inp('up-daily').checked = u.check_daily;
  }
  get<UpdateResp>('update').then(r => { docker = !!r.docker; fillUpdate(r.settings, r.available, r.current, r.built); }).catch(fail);
  const saveUpd = () => put('settings/update', { nodes_too: inp('up-nodes').checked, check_daily: inp('up-daily').checked }).catch(fail);
  inp('up-nodes').addEventListener('change', saveUpd); inp('up-daily').addEventListener('change', saveUpd);
  $('upd-check').addEventListener('click', async () => {
    const b = $('upd-check'); b.classList.add('spin');
    try { const r = await post<UpdateResp>('update/check'); fillUpdate(r.settings, r.available, r.current); if (r.error) toast(r.error, 'err'); refreshStatus(); }
    catch (e) { fail(e); } finally { b.classList.remove('spin'); }
  });
  $('up-go').addEventListener('click', () => { $('upd-ask').hidden = false; $('upd-steps').hidden = true; openModal('m-update'); });
  $('upd-go').addEventListener('click', async () => {
    const b = $<HTMLButtonElement>('upd-go');
    const initialVersion = currentVersion;
    const resetBtn = () => { b.disabled = false; b.classList.remove('spin'); b.textContent = 'Update now'; renderUpdateSteps(''); };
    $('upd-ask').hidden = true; $('upd-steps').hidden = false; b.disabled = true; b.classList.add('spin'); b.textContent = 'Updating…';
    renderUpdateSteps('backup');
    try {
      await post('update/apply');
    } catch (e) {
      fail(e); resetBtn(); return;
    }
    let lastStep = 'backup';
    let transientFails = 0;
    const pollJob = async () => {
      try {
        const r = await get<UpdateResp>('update');
        transientFails = 0;
        const job = r.job;
        if (job && job.step && job.step !== 'error') {
          lastStep = job.step;
          renderUpdateSteps(job.step);
        }
        if (job && job.step === 'restart') {
          waitForRestart(initialVersion);
          return;
        }
        if (job && !job.running && job.error) {
          toast(job.error, 'err');
          resetBtn();
          return;
        }
        if ((!job || !job.running) && r.current && r.current !== initialVersion) {
          renderUpdateSteps('done');
          location.reload();
          return;
        }
        if (!job || !job.running) {
          waitForRestart(initialVersion);
          return;
        }
        setTimeout(pollJob, 1200);
      } catch (e) {
        if (isTransientErr(e)) {
          if (lastStep === 'verify' || lastStep === 'restart') {
            waitForRestart(initialVersion);
            return;
          }
          if (++transientFails <= 30) {
            setTimeout(pollJob, 1200);
            return;
          }
        }
        fail(e);
        resetBtn();
      }
    };
    setTimeout(pollJob, 1200);
  });

  // ---- account ----
  let secret = '';
  inp('ac-user').value = S.account.username; inp('ac-2fa').checked = S.account.totp;
  inp('ac-2fa').addEventListener('change', async () => {
    if (inp('ac-2fa').checked && !S.account.totp) {
      try { const r = await post<{ secret: string; url: string }>('account/totp'); secret = r.secret; $('ac-secret').textContent = r.secret; $('ac-2fa-setup').hidden = false; inp('ac-code').focus(); }
      catch (e) { fail(e); inp('ac-2fa').checked = false; }
    } else $('ac-2fa-setup').hidden = true;
  });
  $('ac-save').addEventListener('click', async () => {
    const body: Record<string, unknown> = { username: inp('ac-user').value, current: inp('ac-cur').value, password: inp('ac-new').value, totp: inp('ac-2fa').checked };
    if (inp('ac-2fa').checked && !S.account.totp) { body.secret = secret; body.code = inp('ac-code').value; }
    try {
      await put('account', body);
      S.account.totp = inp('ac-2fa').checked; S.account.username = inp('ac-user').value;
      inp('ac-cur').value = ''; inp('ac-new').value = ''; $('ac-2fa-setup').hidden = true;
      toast('Account saved');
    } catch (e) { fail(e); }
  });

  // ---- save buttons ----
  document.addEventListener('click', async e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-save]'); if (!b) return;
    const sec = b.getAttribute('data-save')!;
    b.classList.add('busy');
    try {
      if (sec === 'general') await saveGeneral();
      else if (sec === 'ssl') { await saveAddress(); const r = await put<{ reload?: boolean }>('settings/ssl', sslBody()); toast('Saved'); if (r.reload) setTimeout(() => location.reload(), 1500); }
      else if (sec === 'dns') {
        const ls = S.dns.listeners.map((l, i) => {
          const q = (k: string) => document.querySelector<HTMLInputElement>('[data-l="' + i + '"][data-k="' + k + '"]');
          return { proto: l.proto, ip: q('ip')!.value.trim(), port: +q('port')!.value, path: q('path') ? q('path')!.value.trim() : '', enabled: q('enabled')!.checked };
        });
        const body = { listeners: ls, upstreams: $<HTMLTextAreaElement>('d-ups').value.split('\n').map(x => x.trim()).filter(Boolean), cache: inp('d-cache').checked, ttl: +inp('d-ttl').value || 60 };
        const r = await put<{ warning?: string }>('settings/dns', body);
        S.dns = Object.assign(S.dns, body);
        if (r.warning) toast(r.warning, 'err'); else toast('Saved, listeners restarted');
        setTimeout(refreshDns, 800);
      } else if (sec === 'geo') { await put('settings/geo', { interval_h: +sel('geo-int').value }); toast('Saved'); }
      else if (sec === 'telegram') { await put('settings/telegram', tgBody()); toast('Saved'); }
    } catch (er) { fail(er); } finally { b.classList.remove('busy'); }
  });
});
