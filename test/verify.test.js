'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { createVerifier } = require('../lib/verify');

const HWID_A = 'a'.repeat(64);
const HWID_B = 'b'.repeat(64);

class FakeStore {
  constructor(rows = []) {
    this.rows = new Map(rows.map((row) => [row.key, { ...row }]));
    this.failNext = null;
  }

  async findByKey(key) {
    if (this.failNext === 'findByKey') throw new Error('boom');
    const row = this.rows.get(key);
    return row ? { ...row } : null;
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
}

const NOW = Date.parse('2026-06-01T12:00:00Z');
const now = () => NOW;
const KEY = 'EGOHUB-ABCD-EFGH-JKMN';

function verifierWith(rows) {
  const store = new FakeStore(rows);
  return { store, verifier: createVerifier({ store, now }) };
}

test('rejects malformed key and hwid', async () => {
  const { verifier } = verifierWith([]);
  const badKey = await verifier.verify('nope', HWID_A);
  assert.equal(badKey.ok, false);
  assert.equal(badKey.code, 'INVALID_FORMAT');
  assert.equal(badKey.http, 400);

  const badHwid = await verifier.verify(KEY, 'xyz');
  assert.equal(badHwid.ok, false);
  assert.equal(badHwid.code, 'INVALID_DEVICE');
  assert.equal(badHwid.http, 400);
});

test('unknown key is invalid', async () => {
  const { verifier } = verifierWith([]);
  const res = await verifier.verify(KEY, HWID_A);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'INVALID_KEY');
  assert.equal(res.http, 403);
});

test('first activation binds the key to the device and later calls succeed', async () => {
  const { store, verifier } = verifierWith([
    { key: KEY, hwid: null, status: 'active', expires_at: null },
  ]);

  const first = await verifier.verify(KEY.toLowerCase(), HWID_A);
  assert.equal(first.ok, true);
  assert.equal(first.code, 'SUCCESS');
  assert.equal(first.message, 'Activated on this device.');
  assert.equal(store.rows.get(KEY).hwid, HWID_A);
  assert.equal(store.rows.get(KEY).last_used_at, new Date(NOW).toISOString());

  const second = await verifier.verify(KEY, HWID_A);
  assert.equal(second.ok, true);
  assert.equal(second.message, 'License verified.');
});

test('a key bound to another device is rejected', async () => {
  const { verifier } = verifierWith([
    { key: KEY, hwid: HWID_A, status: 'active', expires_at: null },
  ]);
  const res = await verifier.verify(KEY, HWID_B);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'DEVICE_MISMATCH');
  assert.equal(res.http, 403);
});

test('revoked keys are rejected', async () => {
  const { verifier } = verifierWith([
    { key: KEY, hwid: null, status: 'revoked', expires_at: null },
  ]);
  const res = await verifier.verify(KEY, HWID_A);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'REVOKED');
});

test('expired keys are rejected when expires_at is in the past', async () => {
  const { verifier } = verifierWith([
    { key: KEY, hwid: null, status: 'active', expires_at: new Date(NOW - 1000).toISOString() },
  ]);
  const res = await verifier.verify(KEY, HWID_A);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'EXPIRED');
});

test('expired status is rejected even without expires_at', async () => {
  const { verifier } = verifierWith([
    { key: KEY, hwid: null, status: 'expired', expires_at: null },
  ]);
  const res = await verifier.verify(KEY, HWID_A);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'EXPIRED');
});

test('future expiry is accepted', async () => {
  const { verifier } = verifierWith([
    { key: KEY, hwid: HWID_A, status: 'active', expires_at: new Date(NOW + 86_400_000).toISOString() },
  ]);
  const res = await verifier.verify(KEY, HWID_A);
  assert.equal(res.ok, true);
});

test('concurrent first activation: loser sees DEVICE_MISMATCH', async () => {
  const { store, verifier } = verifierWith([
    { key: KEY, hwid: null, status: 'active', expires_at: null },
  ]);
  // Simulate another device binding between lookup and bindIfUnbound.
  const originalFind = store.findByKey.bind(store);
  let calls = 0;
  store.findByKey = async (key) => {
    calls += 1;
    const row = await originalFind(key);
    if (calls === 1 && row) {
      // Another device wins the race right after the initial lookup.
      store.rows.get(key).hwid = HWID_B;
    }
    return row;
  };
  const res = await verifier.verify(KEY, HWID_A);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'DEVICE_MISMATCH');
});

test('backend failures return 503 UNAVAILABLE', async () => {
  const { store, verifier } = verifierWith([
    { key: KEY, hwid: null, status: 'active', expires_at: null },
  ]);
  store.failNext = 'findByKey';
  const res = await verifier.verify(KEY, HWID_A);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'UNAVAILABLE');
  assert.equal(res.http, 503);
});

test('fails closed on unparseable expiry and unknown status values', async () => {
  const badExpiry = verifierWith([
    { key: KEY, hwid: null, status: 'active', expires_at: 'not-a-date' },
  ]).verifier;
  const expiryRes = await badExpiry.verify(KEY, HWID_A);
  assert.equal(expiryRes.ok, false);
  assert.equal(expiryRes.code, 'EXPIRED');

  const badStatus = verifierWith([
    { key: KEY, hwid: null, status: 'paused', expires_at: null },
  ]).verifier;
  const statusRes = await badStatus.verify(KEY, HWID_A);
  assert.equal(statusRes.ok, false);
  assert.equal(statusRes.code, 'REVOKED');
});

test('overlong key input is rejected as invalid format', async () => {
  const { verifier } = verifierWith([]);
  const res = await verifier.verify('A'.repeat(5000), HWID_A);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'INVALID_FORMAT');
  assert.equal(res.http, 400);
});
