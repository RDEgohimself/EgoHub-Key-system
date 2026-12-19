'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  parseEnvText,
  getConfig,
  supabaseConfigError,
  adminSecretError,
} = require('../lib/config');

test('parseEnvText handles comments, quotes and export prefix', () => {
  const parsed = parseEnvText(
    [
      '# comment',
      '',
      'A=one',
      'export B="two words"',
      "C='three'",
      'D=',
    ].join('\n'),
  );
  assert.deepEqual(parsed, { A: 'one', B: 'two words', C: 'three', D: '' });
});

test('getConfig applies defaults and env overrides', () => {
  const defaults = getConfig({});
  assert.equal(defaults.port, 3000);
  assert.equal(defaults.table, 'licenses');
  assert.equal(defaults.verifyLimitPerMin, 15);
  assert.equal(defaults.adminLimitPerMin, 10);
  assert.equal(defaults.adminApiLimitPerMin, 300);
  assert.equal(defaults.sessionTtlMs, 12 * 60 * 60 * 1000);

  const custom = getConfig({
    SUPABASE_URL: 'https://example.supabase.co/',
    SUPABASE_SERVICE_ROLE_KEY: 'key',
    ADMIN_SECRET: 'a'.repeat(24),
    LICENSES_TABLE: 'keys',
    PORT: '8080',
    VERIFY_RATE_LIMIT: '5',
    ADMIN_RATE_LIMIT: '4',
    ADMIN_API_RATE_LIMIT: '50',
    ADMIN_SESSION_TTL_SEC: '600',
  });
  assert.equal(custom.supabaseUrl, 'https://example.supabase.co');
  assert.equal(custom.port, 8080);
  assert.equal(custom.table, 'keys');
  assert.equal(custom.verifyLimitPerMin, 5);
  assert.equal(custom.adminLimitPerMin, 4);
  assert.equal(custom.adminApiLimitPerMin, 50);
  assert.equal(custom.sessionTtlMs, 600_000);
});

test('supabaseConfigError validates presence and URL format', () => {
  assert.match(supabaseConfigError({ supabaseUrl: '', serviceKey: '' }), /must be set/);
  assert.match(
    supabaseConfigError({ supabaseUrl: 'not a url', serviceKey: 'key' }),
    /valid http/,
  );
  assert.match(
    supabaseConfigError({ supabaseUrl: 'ftp://example.com', serviceKey: 'key' }),
    /http or https/,
  );
  assert.equal(
    supabaseConfigError({ supabaseUrl: 'https://example.supabase.co', serviceKey: 'key' }),
    null,
  );
});

test('adminSecretError enforces presence, length and rejects placeholders', () => {
  assert.match(adminSecretError({ adminSecret: '' }), /must be set/);
  assert.match(adminSecretError({ adminSecret: 'short' }), /at least 16/);
  assert.match(
    adminSecretError({ adminSecret: 'change-me-to-a-long-random-secret' }),
    /placeholder/,
  );
  assert.equal(adminSecretError({ adminSecret: 'a'.repeat(32) }), null);
});
