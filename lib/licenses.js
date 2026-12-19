'use strict';

// License business operations shared by the HTTP server and the CLI.

const { generateKey, normalizeKey } = require('./keys');

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_BATCH = 100;
const MAX_DAYS = 3650;
const EXPIRING_SOON_MS = 7 * DAY_MS;

/** Effective status derived from the stored row and current time. */
function effectiveStatus(row, nowMs = Date.now()) {
  if (!row) return 'missing';
  if (row.status === 'revoked') return 'revoked';
  if (row.status === 'expired') return 'expired';
  // Fail closed on any unexpected status value.
  if (row.status && row.status !== 'active') return 'revoked';
  if (row.expires_at) {
    const expiresMs = Date.parse(row.expires_at);
    // Fail closed if an expiry value is present but unparseable.
    if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) return 'expired';
  }
  return 'active';
}

function withEffectiveStatus(row, nowMs = Date.now()) {
  return { ...row, effective_status: effectiveStatus(row, nowMs) };
}

function computeStats(rows, nowMs = Date.now()) {
  const stats = {
    total: rows.length,
    active: 0,
    revoked: 0,
    expired: 0,
    bound: 0,
    unbound: 0,
    lifetime: 0,
    expiringSoon: 0,
  };
  for (const row of rows) {
    const status = effectiveStatus(row, nowMs);
    if (status === 'active') stats.active++;
    else if (status === 'revoked') stats.revoked++;
    else if (status === 'expired') stats.expired++;
    if (row.hwid) stats.bound++;
    else stats.unbound++;
    if (!row.expires_at) {
      stats.lifetime++;
    } else if (status === 'active') {
      const expiresMs = Date.parse(row.expires_at);
      if (Number.isFinite(expiresMs) && expiresMs - nowMs <= EXPIRING_SOON_MS) stats.expiringSoon++;
    }
  }
  return stats;
}

function parseCreateOptions(input = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { error: 'Invalid request body.' };
  }
  const count = input.count === undefined || input.count === '' ? 1 : Number(input.count);
  const days = input.days === undefined || input.days === '' ? 30 : Number(input.days);
  if (!Number.isInteger(count) || count < 1 || count > MAX_BATCH) {
    return { error: `Count must be an integer between 1 and ${MAX_BATCH}.` };
  }
  if (!Number.isInteger(days) || days < 0 || days > MAX_DAYS) {
    return { error: `Validity must be an integer between 0 and ${MAX_DAYS} days (0 = lifetime).` };
  }
  const rawNote = typeof input.note === 'string' ? input.note : '';
  // Strip control characters and cap length so notes stay safe in the dashboard.
  const note = rawNote.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, 200);
  return { count, days, note };
}

async function createLicenses(store, { count, days, note }, nowMs = Date.now()) {
  const created = [];
  const expiresAt = days === 0 ? null : new Date(nowMs + days * DAY_MS).toISOString();

  for (let i = 0; i < count; i++) {
    let row = null;
    let lastErr = null;
    for (let attempt = 0; attempt < 6 && !row; attempt++) {
      const key = generateKey();
      try {
        row = await store.insertKey({
          key,
          hwid: null,
          status: 'active',
          expires_at: expiresAt,
          last_used_at: null,
          note: note || null,
        });
      } catch (err) {
        lastErr = err;
        // 409 = duplicate key; retry with a fresh random key.
        if (err && err.status === 409) continue;
        throw err;
      }
    }
    if (!row) throw lastErr || new Error('Could not generate a unique key.');
    created.push(row);
  }
  return created;
}

function parseDays(raw) {
  const days = Number(raw);
  return Number.isInteger(days) && days >= 1 && days <= MAX_DAYS ? days : null;
}

async function resetHwid(store, rawKey) {
  const key = normalizeKey(rawKey);
  if (!key) return { http: 400, error: 'Invalid key format.' };
  const rows = await store.patchByKey(key, { hwid: null });
  if (!rows.length) return { http: 404, error: 'Key not found.' };
  return { row: rows[0] };
}

async function setStatus(store, rawKey, status) {
  const key = normalizeKey(rawKey);
  if (!key) return { http: 400, error: 'Invalid key format.' };
  const rows = await store.patchByKey(key, { status });
  if (!rows.length) return { http: 404, error: 'Key not found.' };
  return { row: rows[0] };
}

async function extendLicense(store, rawKey, rawDays, nowMs = Date.now()) {
  const key = normalizeKey(rawKey);
  if (!key) return { http: 400, error: 'Invalid key format.' };
  const days = parseDays(rawDays);
  if (days === null) return { http: 400, error: `Days must be an integer between 1 and ${MAX_DAYS}.` };

  const row = await store.findByKey(key);
  if (!row) return { http: 404, error: 'Key not found.' };

  const currentMs = row.expires_at ? Date.parse(row.expires_at) : NaN;
  const baseMs = Number.isFinite(currentMs) ? Math.max(nowMs, currentMs) : nowMs;
  const expiresAt = new Date(baseMs + days * DAY_MS).toISOString();

  const fields = { expires_at: expiresAt };
  // Re-activate keys that were explicitly marked expired so the new expiry takes effect.
  if (row.status === 'expired') fields.status = 'active';

  const rows = await store.patchByKey(key, fields);
  if (!rows.length) return { http: 404, error: 'Key not found.' };
  return { row: rows[0] };
}

async function deleteLicense(store, rawKey) {
  const key = normalizeKey(rawKey);
  if (!key) return { http: 400, error: 'Invalid key format.' };
  const rows = await store.deleteByKey(key);
  if (!rows.length) {
    // Some setups do not return deleted rows; confirm via a follow-up lookup.
    const existing = await store.findByKey(key);
    if (existing) return { http: 502, error: 'Delete failed.' };
    return { http: 404, error: 'Key not found.' };
  }
  return { row: rows[0] };
}

const FILTERS = new Set(['all', 'active', 'revoked', 'expired', 'bound', 'unbound', 'expiring']);

function filterRows(rows, { search = '', filter = 'all' } = {}, nowMs = Date.now()) {
  const q = String(search || '').trim().slice(0, 100).toLowerCase();
  const f = FILTERS.has(String(filter || '').toLowerCase()) ? String(filter).toLowerCase() : 'all';

  return rows
    .filter((row) => {
      if (f === 'bound' && !row.hwid) return false;
      if (f === 'unbound' && row.hwid) return false;
      if (f === 'expiring') {
        if (effectiveStatus(row, nowMs) !== 'active' || !row.expires_at) return false;
        const expiresMs = Date.parse(row.expires_at);
        if (!Number.isFinite(expiresMs) || expiresMs - nowMs > EXPIRING_SOON_MS) return false;
      } else if (f !== 'all' && f !== 'bound' && f !== 'unbound' && effectiveStatus(row, nowMs) !== f) {
        return false;
      }
      if (!q) return true;
      return [row.key, row.note, row.hwid].some(
        (value) => typeof value === 'string' && value.toLowerCase().includes(q),
      );
    })
    .map((row) => withEffectiveStatus(row, nowMs));
}

module.exports = {
  DAY_MS,
  MAX_BATCH,
  MAX_DAYS,
  effectiveStatus,
  withEffectiveStatus,
  computeStats,
  parseCreateOptions,
  createLicenses,
  resetHwid,
  setStatus,
  extendLicense,
  deleteLicense,
  filterRows,
};
