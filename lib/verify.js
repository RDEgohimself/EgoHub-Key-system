'use strict';

// License verification: format checks, expiry/revocation checks and HWID binding.

const { normalizeKey, normalizeHwid } = require('./keys');
const { effectiveStatus } = require('./licenses');

function createVerifier({ store, now = () => Date.now() }) {
  async function verify(rawKey, rawHwid) {
    const key = normalizeKey(rawKey);
    if (!key) {
      return { ok: false, http: 400, code: 'INVALID_FORMAT', message: 'That is not a valid EgoHub key.' };
    }
    const hwid = normalizeHwid(rawHwid);
    if (!hwid) {
      return { ok: false, http: 400, code: 'INVALID_DEVICE', message: 'Device id missing or invalid.' };
    }

    const nowMs = now();
    let row;
    try {
      row = await store.findByKey(key);
    } catch {
      return { ok: false, http: 503, code: 'UNAVAILABLE', message: 'Verification service unavailable.' };
    }
    if (!row) {
      return { ok: false, http: 403, code: 'INVALID_KEY', message: 'Invalid key.' };
    }

    const status = effectiveStatus(row, nowMs);
    if (status === 'revoked') {
      return { ok: false, http: 403, code: 'REVOKED', message: 'This key has been revoked.' };
    }
    if (status === 'expired') {
      return { ok: false, http: 403, code: 'EXPIRED', message: 'This key has expired.' };
    }

    const nowIso = new Date(nowMs).toISOString();

    if (row.hwid) {
      if (String(row.hwid).toLowerCase() !== hwid) {
        return { ok: false, http: 403, code: 'DEVICE_MISMATCH', message: 'Key is locked to another device.' };
      }
      try {
        await store.patchByKey(key, { last_used_at: nowIso });
      } catch {
        // A failed telemetry update should not lock out a valid license.
      }
      return {
        ok: true,
        http: 200,
        code: 'SUCCESS',
        message: 'License verified.',
        expiresAt: row.expires_at ?? null,
      };
    }

    // First activation: bind atomically so two devices racing cannot both win.
    let bound;
    try {
      bound = await store.bindIfUnbound(key, hwid, nowIso);
    } catch {
      return { ok: false, http: 503, code: 'UNAVAILABLE', message: 'Verification service unavailable.' };
    }
    if (bound.length === 1) {
      return {
        ok: true,
        http: 200,
        code: 'SUCCESS',
        message: 'Activated on this device.',
        expiresAt: row.expires_at ?? null,
      };
    }

    // Someone else bound it between our lookup and update, or it changed concurrently.
    let fresh = null;
    try {
      fresh = await store.findByKey(key);
    } catch {
      fresh = null;
    }
    if (fresh && fresh.hwid && String(fresh.hwid).toLowerCase() === hwid) {
      return {
        ok: true,
        http: 200,
        code: 'SUCCESS',
        message: 'License verified.',
        expiresAt: fresh.expires_at ?? null,
      };
    }
    return { ok: false, http: 403, code: 'DEVICE_MISMATCH', message: 'Key is locked to another device.' };
  }

  return { verify };
}

module.exports = { createVerifier };
