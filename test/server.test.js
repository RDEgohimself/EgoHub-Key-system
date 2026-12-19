'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { createServer } = require('../server');
const { StoreError } = require('../lib/store');

class MemoryStore {
  constructor(now) {
    this.now = now;
    this.rows = new Map();
    this.seq = 0;
  }
  async findByKey(key) {
    const row = this.rows.get(key);
    return row ? { ...row } : null;
  }
  async listKeys() {
    return [...this.rows.values()]
      .map((row) => ({ ...row }))
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  }
  async insertKey(fields) {
    if (this.rows.has(fields.key)) {
      const err = new Error('duplicate key value violates unique constraint');
      err.status = 409;
      throw err;
    }
    const row = {
      id: `id-${++this.seq}`,
      created_at: new Date(this.now()).toISOString(),
      ...fields,
    };
    this.rows.set(row.key, row);
    return { ...row };
  }
  async patchByKey(key, fields) {
    const row = this.rows.get(key);
    if (!row) return [];
    Object.assign(row, fields);
    return [{ ...row }];
  }
  async bindIfUnbound(key, hwid, nowIso) {
    const row = this.rows.get(key);
    if (!row || row.hwid) return [];
    row.hwid = hwid;
    row.last_used_at = nowIso;
    return [{ ...row }];
  }
  async deleteByKey(key) {
    const row = this.rows.get(key);
    if (!row) return [];
    this.rows.delete(key);
    return [{ ...row }];
  }
}

const ADMIN_SECRET = 'test-admin-secret-123456';
const HWID_A = 'a'.repeat(64);
const HWID_B = 'b'.repeat(64);

function makeHarness(overrides = {}) {
  let current = Date.parse('2026-06-01T12:00:00Z');
  const clock = {
    now: () => current,
    advance: (ms) => {
      current += ms;
    },
  };
  const store = new MemoryStore(clock.now);
  const config = {
    supabaseUrl: 'http://supabase.invalid',
    serviceKey: 'service-key',
    adminSecret: ADMIN_SECRET,
    table: 'licenses',
    port: 0,
    verifyLimitPerMin: 100,
    adminLimitPerMin: 100,
    adminApiLimitPerMin: 1000,
    sessionTtlMs: 60 * 60 * 1000,
    ...overrides,
  };
  const server = createServer({ config, store, now: clock.now });
  return { server, store, clock };
}

async function start(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return `http://127.0.0.1:${port}`;
}

async function stop(server) {
  await new Promise((resolve) => server.close(resolve));
}

async function call(url, { method = 'GET', body, headers = {} } = {}) {
  const init = { method, headers: { ...headers } };
  if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(url, init);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { res, text, json };
}

async function adminLogin(base) {
  const { res } = await call(`${base}/admin/api/login`, {
    method: 'POST',
    body: { secret: ADMIN_SECRET },
  });
  assert.equal(res.status, 200);
  const setCookie = res.headers.getSetCookie()[0];
  assert.ok(setCookie.startsWith('egohub_admin='));
  assert.match(setCookie, /HttpOnly/);
  return setCookie.split(';')[0];
}

test('health, info and dashboard static files', async () => {
  const { server } = makeHarness();
  const base = await start(server);
  try {
    const health = await call(`${base}/health`);
    assert.equal(health.res.status, 200);
    assert.equal(health.json.status, 'ok');

    const info = await call(`${base}/`);
    assert.equal(info.res.status, 200);
    assert.match(info.json.name, /EgoHub/);

    const headHealth = await fetch(`${base}/health`, { method: 'HEAD' });
    assert.equal(headHealth.status, 200);
    assert.equal(await headHealth.text(), '');

    const headInfo = await fetch(`${base}/`, { method: 'HEAD' });
    assert.equal(headInfo.status, 200);
    assert.equal(await headInfo.text(), '');

    const page = await call(`${base}/admin`);
    assert.equal(page.res.status, 200);
    assert.match(page.text, /Key Dashboard/);
    assert.match(page.res.headers.get('content-security-policy') || '', /default-src 'self'/);

    const js = await call(`${base}/admin/admin.js`);
    assert.equal(js.res.status, 200);

    const missing = await call(`${base}/nope`);
    assert.equal(missing.res.status, 404);
  } finally {
    await stop(server);
  }
});

test('verify: missing/invalid input is rejected without touching admin', async () => {
  const { server } = makeHarness();
  const base = await start(server);
  try {
    const noKey = await call(`${base}/verify`, { method: 'POST', body: { hwid: HWID_A } });
    assert.equal(noKey.res.status, 400);
    assert.equal(noKey.json.code, 'BAD_REQUEST');

    const badJson = await fetch(`${base}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{not json',
    });
    assert.equal(badJson.status, 400);

    const badKey = await call(`${base}/verify`, { method: 'POST', body: { key: 'nope', hwid: HWID_A } });
    assert.equal(badKey.res.status, 400);
    assert.equal(badKey.json.code, 'INVALID_FORMAT');

    const unknown = await call(`${base}/verify`, {
      method: 'POST',
      body: { key: 'EGOHUB-ABCD-EFGH-JKMN', hwid: HWID_A },
    });
    assert.equal(unknown.res.status, 403);
    assert.equal(unknown.json.code, 'INVALID_KEY');

    const options = await call(`${base}/verify`, { method: 'OPTIONS' });
    assert.equal(options.res.status, 204);
    assert.equal(options.res.headers.get('access-control-allow-origin'), '*');
  } finally {
    await stop(server);
  }
});

test('admin auth: endpoints require session cookie or x-admin-secret', async () => {
  const { server } = makeHarness();
  const base = await start(server);
  try {
    const noAuth = await call(`${base}/admin/api/keys`);
    assert.equal(noAuth.res.status, 401);

    const sessionBefore = await call(`${base}/admin/api/session`);
    assert.equal(sessionBefore.json.authenticated, false);

    const badLogin = await call(`${base}/admin/api/login`, {
      method: 'POST',
      body: { secret: 'wrong-secret' },
    });
    assert.equal(badLogin.res.status, 401);

    const cookie = await adminLogin(base);
    const sessionAfter = await call(`${base}/admin/api/session`, { headers: { Cookie: cookie } });
    assert.equal(sessionAfter.json.authenticated, true);

    const withCookie = await call(`${base}/admin/api/keys`, { headers: { Cookie: cookie } });
    assert.equal(withCookie.res.status, 200);

    const withHeader = await call(`${base}/admin/api/keys`, { headers: { 'x-admin-secret': ADMIN_SECRET } });
    assert.equal(withHeader.res.status, 200);

    const wrongHeader = await call(`${base}/admin/api/keys`, { headers: { 'x-admin-secret': 'nope' } });
    assert.equal(wrongHeader.res.status, 401);

    const logout = await call(`${base}/admin/api/logout`, { method: 'POST', headers: { Cookie: cookie } });
    assert.equal(logout.res.status, 200);
    const afterLogout = await call(`${base}/admin/api/keys`, { headers: { Cookie: cookie } });
    assert.equal(afterLogout.res.status, 401);
  } finally {
    await stop(server);
  }
});

test('full key lifecycle: create, verify, bind, reset, extend, revoke, delete', async () => {
  const { server, clock } = makeHarness();
  const base = await start(server);
  try {
    const cookie = await adminLogin(base);
    let auth = { Cookie: cookie };

    // Create 2 keys, 30 days, with a note.
    const created = await call(`${base}/admin/api/keys`, {
      method: 'POST',
      headers: auth,
      body: { count: 2, days: 30, note: 'integration test' },
    });
    assert.equal(created.res.status, 201);
    assert.equal(created.json.count, 2);
    assert.equal(created.json.keys.length, 2);
    for (const row of created.json.keys) {
      assert.match(row.key, /^EGOHUB-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
      assert.equal(row.effective_status, 'active');
      assert.equal(row.note, 'integration test');
      assert.ok(row.expires_at);
    }
    const key = created.json.keys[0].key;

    // Stats & list reflect the new keys.
    const stats = await call(`${base}/admin/api/stats`, { headers: auth });
    assert.equal(stats.json.stats.total, 2);
    assert.equal(stats.json.stats.active, 2);
    assert.equal(stats.json.stats.unbound, 2);

    const filtered = await call(`${base}/admin/api/keys?search=${encodeURIComponent(key)}&filter=unbound`, { headers: auth });
    assert.equal(filtered.json.keys.length, 1);
    assert.equal(filtered.json.keys[0].key, key);

    // First verify binds the device.
    const first = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_A } });
    assert.equal(first.res.status, 200);
    assert.equal(first.json.status, 'SUCCESS');
    assert.equal(first.json.message, 'Activated on this device.');

    // Same device works; other device is rejected.
    const again = await call(`${base}/api/verify`, { method: 'POST', body: { key, hwid: HWID_A } });
    assert.equal(again.res.status, 200);
    assert.equal(again.json.message, 'License verified.');

    const other = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_B } });
    assert.equal(other.res.status, 403);
    assert.equal(other.json.code, 'DEVICE_MISMATCH');

    // Reset HWID from dashboard, then the other device can activate.
    const reset = await call(`${base}/admin/api/keys/${encodeURIComponent(key)}/reset`, {
      method: 'POST',
      headers: auth,
    });
    assert.equal(reset.res.status, 200);
    assert.equal(reset.json.key.hwid, null);

    const rebound = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_B } });
    assert.equal(rebound.res.status, 200);
    assert.equal(rebound.json.message, 'Activated on this device.');

    // Extend pushes expiry forward by 30 more days from the existing expiry.
    const beforeExtend = Date.parse(created.json.keys[0].expires_at);
    const extended = await call(`${base}/admin/api/keys/${encodeURIComponent(key)}/extend`, {
      method: 'POST',
      headers: auth,
      body: { days: 30 },
    });
    assert.equal(extended.res.status, 200);
    assert.equal(Date.parse(extended.json.key.expires_at), beforeExtend + 30 * 86_400_000);

    // Revoke blocks verification; activate restores it.
    const revoked = await call(`${base}/admin/api/keys/${encodeURIComponent(key)}/revoke`, {
      method: 'POST',
      headers: auth,
    });
    assert.equal(revoked.res.status, 200);
    const afterRevoke = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_B } });
    assert.equal(afterRevoke.res.status, 403);
    assert.equal(afterRevoke.json.code, 'REVOKED');

    const activated = await call(`${base}/admin/api/keys/${encodeURIComponent(key)}/activate`, {
      method: 'POST',
      headers: auth,
    });
    assert.equal(activated.res.status, 200);
    const afterActivate = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_B } });
    assert.equal(afterActivate.res.status, 200);

    // Advancing the clock past expiry blocks the key; extending revives it.
    clock.advance(61 * 86_400_000);
    const expired = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_B } });
    assert.equal(expired.res.status, 403);
    assert.equal(expired.json.code, 'EXPIRED');

    // The admin session also expired with the clock; sign in again.
    auth = { Cookie: await adminLogin(base) };

    const revive = await call(`${base}/admin/api/keys/${encodeURIComponent(key)}/extend`, {
      method: 'POST',
      headers: auth,
      body: { days: 10 },
    });
    assert.equal(revive.res.status, 200);
    const afterRevive = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_B } });
    assert.equal(afterRevive.res.status, 200);

    // Delete removes the key; verification now says invalid.
    const deleted = await call(`${base}/admin/api/keys/${encodeURIComponent(key)}`, {
      method: 'DELETE',
      headers: auth,
    });
    assert.equal(deleted.res.status, 200);
    const afterDelete = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_B } });
    assert.equal(afterDelete.res.status, 403);
    assert.equal(afterDelete.json.code, 'INVALID_KEY');

    // Missing key actions return 404; bad input returns 400.
    const missingReset = await call(`${base}/admin/api/keys/${encodeURIComponent(key)}/reset`, {
      method: 'POST',
      headers: auth,
    });
    assert.equal(missingReset.res.status, 404);

    const badCreate = await call(`${base}/admin/api/keys`, {
      method: 'POST',
      headers: auth,
      body: { count: 0, days: 30 },
    });
    assert.equal(badCreate.res.status, 400);

    const badExtend = await call(`${base}/admin/api/keys/${encodeURIComponent(created.json.keys[1].key)}/extend`, {
      method: 'POST',
      headers: auth,
      body: { days: 0 },
    });
    assert.equal(badExtend.res.status, 400);
  } finally {
    await stop(server);
  }
});

test('suspend and unsuspend aliases work like revoke and activate', async () => {
  const { server } = makeHarness();
  const base = await start(server);
  try {
    const cookie = await adminLogin(base);
    const auth = { Cookie: cookie };
    const created = await call(`${base}/admin/api/keys`, {
      method: 'POST',
      headers: auth,
      body: { count: 1, days: 0 },
    });
    const key = created.json.keys[0].key;
    assert.equal(created.json.keys[0].expires_at, null);

    const suspended = await call(`${base}/admin/api/keys/${encodeURIComponent(key)}/suspend`, {
      method: 'POST',
      headers: auth,
    });
    assert.equal(suspended.res.status, 200);
    const blocked = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_A } });
    assert.equal(blocked.res.status, 403);
    assert.equal(blocked.json.code, 'REVOKED');

    const unsuspended = await call(`${base}/admin/api/keys/${encodeURIComponent(key)}/unsuspend`, {
      method: 'POST',
      headers: auth,
    });
    assert.equal(unsuspended.res.status, 200);
    const ok = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_A } });
    assert.equal(ok.res.status, 200);
  } finally {
    await stop(server);
  }
});

test('lifetime keys (days = 0) never expire', async () => {
  const { server, clock } = makeHarness();
  const base = await start(server);
  try {
    const cookie = await adminLogin(base);
    const created = await call(`${base}/admin/api/keys`, {
      method: 'POST',
      headers: { Cookie: cookie },
      body: { count: 1, days: 0, note: 'lifetime' },
    });
    assert.equal(created.res.status, 201);
    assert.equal(created.json.keys[0].expires_at, null);

    const key = created.json.keys[0].key;
    clock.advance(3650 * 86_400_000);
    const ok = await call(`${base}/verify`, { method: 'POST', body: { key, hwid: HWID_A } });
    assert.equal(ok.res.status, 200);
  } finally {
    await stop(server);
  }
});

test('verification is rate limited per IP', async () => {
  const { server } = makeHarness({ verifyLimitPerMin: 2 });
  const base = await start(server);
  try {
    const payload = { key: 'EGOHUB-ABCD-EFGH-JKMN', hwid: HWID_A };
    const first = await call(`${base}/verify`, { method: 'POST', body: payload });
    const second = await call(`${base}/verify`, { method: 'POST', body: payload });
    const third = await call(`${base}/verify`, { method: 'POST', body: payload });
    assert.equal(first.res.status, 403);
    assert.equal(second.res.status, 403);
    assert.equal(third.res.status, 429);
    assert.equal(third.json.code, 'RATE_LIMITED');
    assert.ok(third.res.headers.get('retry-after'));
  } finally {
    await stop(server);
  }
});

test('security headers are set and admin API sends no CORS headers', async () => {
  const { server } = makeHarness();
  const base = await start(server);
  try {
    const page = await call(`${base}/admin`);
    assert.equal(page.res.status, 200);
    assert.equal(page.res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(page.res.headers.get('x-frame-options'), 'DENY');
    assert.equal(page.res.headers.get('referrer-policy'), 'no-referrer');
    assert.match(page.res.headers.get('strict-transport-security') || '', /max-age=/);
    assert.equal(page.res.headers.get('cache-control'), 'no-store');
    const csp = page.res.headers.get('content-security-policy') || '';
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /object-src 'none'/);
    assert.ok(!csp.includes('unsafe-inline'));

    const verify = await call(`${base}/verify`, { method: 'POST', body: { key: 'x', hwid: HWID_A } });
    assert.equal(verify.res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(verify.res.headers.get('x-frame-options'), 'DENY');
    assert.equal(verify.res.headers.get('access-control-allow-origin'), '*');

    const admin = await call(`${base}/admin/api/session`);
    assert.equal(admin.res.status, 200);
    assert.equal(admin.res.headers.get('access-control-allow-origin'), null);
    assert.equal(admin.res.headers.get('x-frame-options'), 'DENY');
  } finally {
    await stop(server);
  }
});

test('sensitive files and traversal paths are not served', async () => {
  const { server } = makeHarness();
  const base = await start(server);
  try {
    for (const pathName of [
      '/.env',
      '/license-server/.env',
      '/admin/.env',
      '/admin/../.env',
      '/admin/admin.html',
      '/admin/server.js',
      '/package.json',
      '/supabase/schema.sql',
    ]) {
      const res = await fetch(`${base}${pathName}`);
      const body = await res.text();
      assert.ok(!body.includes('SUPABASE_SERVICE_ROLE_KEY'), `leaked env via ${pathName}`);
      assert.equal(res.status, 404, `${pathName}`);
    }
    const css = await call(`${base}/admin/admin.css`);
    assert.equal(css.res.status, 200);
  } finally {
    await stop(server);
  }
});

test('login requires JSON, sets hardened cookie over HTTPS, rejects non-object bodies', async () => {
  const { server } = makeHarness();
  const base = await start(server);
  try {
    const notJson = await fetch(`${base}/admin/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: JSON.stringify({ secret: ADMIN_SECRET }),
    });
    assert.equal(notJson.status, 415);

    const res = await fetch(`${base}/admin/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-proto': 'https' },
      body: JSON.stringify({ secret: ADMIN_SECRET }),
    });
    assert.equal(res.status, 200);
    const cookie = res.headers.getSetCookie()[0];
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Strict/);
    assert.match(cookie, /Secure/);
    assert.match(cookie, /Path=\//);

    for (const endpoint of ['/verify', '/admin/api/login']) {
      const r = await fetch(`${base}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '[]',
      });
      assert.equal(r.status, 400, `${endpoint} accepted non-object JSON`);
    }
  } finally {
    await stop(server);
  }
});

test('cross-origin admin API requests are blocked', async () => {
  const { server } = makeHarness();
  const base = await start(server);
  try {
    const cookie = await adminLogin(base);
    const evilGet = await call(`${base}/admin/api/keys`, {
      headers: { Cookie: cookie, Origin: 'https://evil.example' },
    });
    assert.equal(evilGet.res.status, 403);

    const evilPost = await call(
      `${base}/admin/api/keys/${encodeURIComponent('EGOHUB-ABCD-EFGH-JKMN')}/suspend`,
      { method: 'POST', headers: { Cookie: cookie, Origin: 'https://evil.example' } },
    );
    assert.equal(evilPost.res.status, 403);

    const evilLogin = await call(`${base}/admin/api/login`, {
      method: 'POST',
      body: { secret: ADMIN_SECRET },
      headers: { Origin: 'https://evil.example' },
    });
    assert.equal(evilLogin.res.status, 403);

    const sameOrigin = await call(`${base}/admin/api/keys`, {
      headers: { Cookie: cookie, Origin: base },
    });
    assert.equal(sameOrigin.res.status, 200);
  } finally {
    await stop(server);
  }
});

test('notes are sanitized and oversized/malformed bodies are rejected', async () => {
  const { server } = makeHarness();
  const base = await start(server);
  try {
    const cookie = await adminLogin(base);
    const created = await call(`${base}/admin/api/keys`, {
      method: 'POST',
      headers: { Cookie: cookie },
      body: { count: 1, days: 30, note: '  hello\u0000\u001b world  ' },
    });
    assert.equal(created.res.status, 201);
    assert.equal(created.json.keys[0].note, 'hello world');
    const key = created.json.keys[0].key;

    const noType = await fetch(`${base}/admin/api/keys`, {
      method: 'POST',
      headers: { Cookie: cookie },
      body: JSON.stringify({ count: 1, days: 30 }),
    });
    assert.equal(noType.status, 415);

    const badJson = await fetch(`${base}/admin/api/keys`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: '{oops',
    });
    assert.equal(badJson.status, 400);

    const huge = await fetch(`${base}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key, hwid: HWID_A, pad: 'x'.repeat(70 * 1024) }),
    });
    assert.equal(huge.status, 413);
  } finally {
    await stop(server);
  }
});

test('spoofed left-most X-Forwarded-For cannot bypass verification rate limit', async () => {
  const { server } = makeHarness({ verifyLimitPerMin: 2 });
  const base = await start(server);
  try {
    const payload = { key: 'EGOHUB-ABCD-EFGH-JKMN', hwid: HWID_A };
    const results = [];
    for (let i = 0; i < 3; i++) {
      results.push(
        await call(`${base}/verify`, {
          method: 'POST',
          body: payload,
          headers: { 'x-forwarded-for': `10.0.0.${i + 1}, 203.0.113.9` },
        }),
      );
    }
    assert.equal(results[0].res.status, 403);
    assert.equal(results[1].res.status, 403);
    assert.equal(results[2].res.status, 429);
  } finally {
    await stop(server);
  }
});

test('admin API is rate limited per IP', async () => {
  const { server } = makeHarness({ adminApiLimitPerMin: 2 });
  const base = await start(server);
  try {
    const first = await call(`${base}/admin/api/session`);
    const second = await call(`${base}/admin/api/session`);
    const third = await call(`${base}/admin/api/session`);
    assert.equal(first.res.status, 200);
    assert.equal(second.res.status, 200);
    assert.equal(third.res.status, 429);
    assert.ok(third.res.headers.get('retry-after'));
  } finally {
    await stop(server);
  }
});

test('store errors are returned as generic messages without internals', async () => {
  const { server, store } = makeHarness();
  const base = await start(server);
  try {
    const cookie = await adminLogin(base);
    const originalList = store.listKeys.bind(store);
    store.listKeys = async () => {
      throw new StoreError('relation "licenses" permission denied for secret-table', 500);
    };
    const originalError = console.error;
    console.error = () => {};
    try {
      const res = await call(`${base}/admin/api/stats`, { headers: { Cookie: cookie } });
      assert.equal(res.res.status, 502);
      assert.equal(res.json.error, 'Database unavailable.');
      assert.ok(!res.text.includes('permission denied'));
      assert.ok(!res.text.includes('licenses'));
    } finally {
      console.error = originalError;
      store.listKeys = originalList;
    }
  } finally {
    await stop(server);
  }
});
