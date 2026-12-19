'use strict';

(() => {
  const $ = (id) => document.getElementById(id);

  const loginView = $('login-view');
  const appView = $('app-view');
  const loginForm = $('login-form');
  const secretInput = $('secret');
  const loginError = $('login-error');

  const statsEls = {
    total: $('stat-total'),
    active: $('stat-active'),
    bound: $('stat-bound'),
    expiring: $('stat-expiring'),
    revoked: $('stat-revoked'),
    expired: $('stat-expired'),
  };

  const generateForm = $('generate-form');
  const genCount = $('gen-count');
  const genDays = $('gen-days');
  const genNote = $('gen-note');
  const generatedWrap = $('generated-wrap');
  const generatedList = $('generated-list');
  const copyGeneratedBtn = $('copy-generated');

  const searchInput = $('search');
  const filterSelect = $('filter');
  const refreshBtn = $('refresh-btn');
  const keysBody = $('keys-body');
  const keysCount = $('keys-count');
  const emptyState = $('empty-state');
  const toastRoot = $('toast-root');
  const dayChips = Array.from(document.querySelectorAll('.chip[data-days]'));

  let generatedKeys = [];
  let searchTimer = null;

  // ---------- helpers ----------

  function toast(message, kind = '') {
    const el = document.createElement('div');
    el.className = `toast${kind ? ` toast-${kind}` : ''}`;
    el.textContent = message;
    toastRoot.appendChild(el);
    window.setTimeout(() => el.remove(), 3600);
  }

  function formatDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }

  function formatExpiry(iso) {
    if (!iso) return { text: 'Forever', lifetime: true };
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return { text: String(iso), lifetime: false };
    const diffMs = d.getTime() - Date.now();
    const days = Math.ceil(diffMs / 86_400_000);
    let suffix = '';
    if (diffMs <= 0) suffix = ' (expired)';
    else if (days <= 1) suffix = ' (today)';
    else if (days <= 30) suffix = ` (in ${days}d)`;
    return {
      text: `${d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })}${suffix}`,
      lifetime: false,
    };
  }

  // API status "revoked" is shown to the user as "suspended".
  function displayStatus(status) {
    return status === 'revoked' ? 'suspended' : status;
  }

  async function api(path, options = {}) {
    const init = {
      method: options.method || 'GET',
      credentials: 'same-origin',
      headers: {},
    };
    if (options.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }
    const res = await fetch(path, init);
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (res.status === 401 && path !== '/admin/api/login') {
      showLogin();
      throw new Error('Session expired. Sign in again.');
    }
    if (!res.ok) {
      throw new Error((data && (data.error || data.message)) || `Request failed (${res.status})`);
    }
    return data;
  }

  async function copyText(text, okMessage) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.className = 'offscreen-textarea';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      if (okMessage) toast(okMessage, 'ok');
    } catch {
      toast('Could not copy to clipboard.', 'err');
    }
  }

  function makeButton(label, action, key, extraClass = '') {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `btn btn-ghost btn-sm${extraClass ? ` ${extraClass}` : ''}`;
    btn.textContent = label;
    if (action) {
      btn.dataset.action = action;
      btn.dataset.key = key;
    }
    return btn;
  }

  function syncDayChips() {
    const current = String(Number(genDays.value));
    for (const chip of dayChips) {
      chip.classList.toggle('active', chip.dataset.days === current);
    }
  }

  // ---------- views ----------

  function showLogin() {
    appView.hidden = true;
    loginView.hidden = false;
    loginError.textContent = '';
    window.setTimeout(() => secretInput.focus(), 0);
  }

  function showApp() {
    loginView.hidden = true;
    appView.hidden = false;
    loadAll().catch((err) => toast(err.message, 'err'));
  }

  // ---------- data loading ----------

  function keysQuery() {
    const params = new URLSearchParams();
    params.set('search', searchInput.value.trim());
    params.set('filter', filterSelect.value);
    return `/admin/api/keys?${params.toString()}`;
  }

  async function loadKeys() {
    const data = await api(keysQuery());
    renderKeys(data.keys || []);
  }

  async function loadAll() {
    const [statsData, keysData] = await Promise.all([api('/admin/api/stats'), api(keysQuery())]);
    renderStats(statsData.stats || {});
    renderKeys(keysData.keys || []);
  }

  function renderStats(stats) {
    statsEls.total.textContent = stats.total ?? 0;
    statsEls.active.textContent = stats.active ?? 0;
    statsEls.bound.textContent = stats.bound ?? 0;
    statsEls.expiring.textContent = stats.expiringSoon ?? 0;
    statsEls.revoked.textContent = stats.revoked ?? 0;
    statsEls.expired.textContent = stats.expired ?? 0;
  }

  function renderKeys(keys) {
    keysBody.replaceChildren();
    keysCount.textContent = String(keys.length);
    emptyState.hidden = keys.length > 0;
    if (!keys.length) return;

    for (const row of keys) {
      const status = row.effective_status || 'active';
      const shownStatus = displayStatus(status);
      const tr = document.createElement('tr');
      if (status === 'revoked') tr.className = 'row-suspended';

      // Key + copy
      const keyTd = document.createElement('td');
      const keySpan = document.createElement('span');
      keySpan.className = 'key-mono';
      keySpan.textContent = row.key;
      const copyBtn = makeButton('Copy', null, row.key);
      copyBtn.addEventListener('click', () => copyText(row.key, 'Key copied.'));
      keyTd.append(keySpan, document.createTextNode(' '), copyBtn);
      tr.appendChild(keyTd);

      // Status
      const statusTd = document.createElement('td');
      const badge = document.createElement('span');
      badge.className = `badge badge-${shownStatus}`;
      badge.textContent = shownStatus;
      statusTd.appendChild(badge);
      tr.appendChild(statusTd);

      // Expiry
      const expiryTd = document.createElement('td');
      const expiry = formatExpiry(row.expires_at);
      if (expiry.lifetime) {
        const span = document.createElement('span');
        span.className = 'lifetime';
        span.textContent = 'Forever';
        expiryTd.appendChild(span);
      } else {
        expiryTd.textContent = expiry.text;
        if (row.expires_at) expiryTd.title = formatDate(row.expires_at);
      }
      tr.appendChild(expiryTd);

      // Device
      const deviceTd = document.createElement('td');
      const device = document.createElement('span');
      device.className = `device-id${row.hwid ? ' bound' : ''}`;
      device.textContent = row.hwid ? `${row.hwid.slice(0, 12)}…` : 'Unlinked';
      if (row.hwid) device.title = row.hwid;
      deviceTd.appendChild(device);
      if (row.hwid) {
        const copyHwid = makeButton('Copy', null, row.key);
        copyHwid.addEventListener('click', () => copyText(row.hwid, 'Device ID copied.'));
        deviceTd.append(' ', copyHwid);
      }
      tr.appendChild(deviceTd);

      // Note
      const noteTd = document.createElement('td');
      noteTd.className = 'note-cell';
      noteTd.textContent = row.note || '—';
      if (row.note) noteTd.title = row.note;
      tr.appendChild(noteTd);

      // Created / last used
      for (const value of [formatDate(row.created_at), formatDate(row.last_used_at)]) {
        const td = document.createElement('td');
        td.textContent = value;
        tr.appendChild(td);
      }

      // Actions
      const actionsTd = document.createElement('td');
      const actions = document.createElement('div');
      actions.className = 'row-actions';
      if (row.hwid) {
        actions.appendChild(makeButton('Reset HWID', 'reset', row.key));
      }
      if (status === 'revoked') {
        actions.appendChild(makeButton('Unsuspend', 'unsuspend', row.key, 'btn-ok'));
      } else {
        actions.appendChild(makeButton('Suspend', 'suspend', row.key, 'btn-suspend'));
      }
      actions.appendChild(makeButton('Delete', 'delete', row.key, 'btn-danger'));
      actionsTd.appendChild(actions);
      tr.appendChild(actionsTd);

      keysBody.appendChild(tr);
    }
  }

  function renderGenerated(keys) {
    generatedKeys = keys.map((k) => k.key);
    generatedList.replaceChildren();
    if (!keys.length) {
      generatedWrap.hidden = true;
      return;
    }
    generatedWrap.hidden = false;
    for (const row of keys) {
      const li = document.createElement('li');
      const span = document.createElement('span');
      span.textContent = row.key;
      const btn = makeButton('Copy', null, row.key);
      btn.addEventListener('click', () => copyText(row.key, 'Key copied.'));
      li.append(span, btn);
      generatedList.appendChild(li);
    }
  }

  // ---------- actions ----------

  async function handleTableAction(action, key) {
    const encoded = encodeURIComponent(key);
    try {
      if (action === 'reset') {
        if (!window.confirm(`Reset HWID for ${key}?\n\nThe current device will be unlinked and the next device that verifies the key will get bound.`)) return;
        await api(`/admin/api/keys/${encoded}/reset`, { method: 'POST' });
        toast('HWID reset — key is now unlinked.', 'ok');
      } else if (action === 'suspend') {
        await api(`/admin/api/keys/${encoded}/suspend`, { method: 'POST' });
        toast('Key suspended.', 'ok');
      } else if (action === 'unsuspend') {
        await api(`/admin/api/keys/${encoded}/unsuspend`, { method: 'POST' });
        toast('Key unsuspended.', 'ok');
      } else if (action === 'delete') {
        if (!window.confirm(`Delete ${key}?\n\nThis cannot be undone.`)) return;
        await api(`/admin/api/keys/${encoded}`, { method: 'DELETE' });
        toast('Key deleted.', 'ok');
      } else {
        return;
      }
      await loadAll();
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  // ---------- event wiring ----------

  loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    loginError.textContent = '';
    const secret = secretInput.value;
    if (!secret) {
      loginError.textContent = 'Enter the admin secret.';
      return;
    }
    const submitBtn = loginForm.querySelector('button[type="submit"]');
    submitBtn.disabled = true;
    try {
      await api('/admin/api/login', { method: 'POST', body: { secret } });
      secretInput.value = '';
      showApp();
    } catch (err) {
      loginError.textContent = err.message;
    } finally {
      submitBtn.disabled = false;
    }
  });

  $('logout-btn').addEventListener('click', async () => {
    try {
      await api('/admin/api/logout', { method: 'POST' });
    } catch {
      // ignore, still show login
    }
    showLogin();
  });

  generateForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const submitBtn = generateForm.querySelector('button[type="submit"]');
    submitBtn.disabled = true;
    try {
      const data = await api('/admin/api/keys', {
        method: 'POST',
        body: {
          count: Number(genCount.value),
          days: Number(genDays.value),
          note: genNote.value.trim(),
        },
      });
      renderGenerated(data.keys || []);
      toast(`Created ${data.count || 0} key(s).`, 'ok');
      genNote.value = '';
      await loadAll();
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      submitBtn.disabled = false;
    }
  });

  for (const chip of dayChips) {
    chip.addEventListener('click', () => {
      genDays.value = chip.dataset.days;
      syncDayChips();
    });
  }
  genDays.addEventListener('input', syncDayChips);

  copyGeneratedBtn.addEventListener('click', () => {
    if (generatedKeys.length) copyText(generatedKeys.join('\n'), 'All new keys copied.');
  });

  keysBody.addEventListener('click', (event) => {
    const btn = event.target.closest('button[data-action]');
    if (!btn) return;
    handleTableAction(btn.dataset.action, btn.dataset.key);
  });

  searchInput.addEventListener('input', () => {
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
      loadKeys().catch((err) => toast(err.message, 'err'));
    }, 200);
  });

  filterSelect.addEventListener('change', () => {
    loadKeys().catch((err) => toast(err.message, 'err'));
  });

  refreshBtn.addEventListener('click', () => {
    loadAll()
      .then(() => toast('Refreshed.', 'ok'))
      .catch((err) => toast(err.message, 'err'));
  });

  // ---------- boot ----------

  async function init() {
    syncDayChips();
    try {
      const data = await api('/admin/api/session');
      if (data && data.authenticated) showApp();
      else showLogin();
    } catch {
      showLogin();
    }
  }

  init();
})();
