'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { RateLimiter } = require('../lib/ratelimit');

test('allowed up to limit, then denied until window resets', () => {
  let now = 1_000_000;
  const limiter = new RateLimiter({ limit: 2, windowMs: 60_000, now: () => now });
  assert.equal(limiter.check('ip').allowed, true);
  assert.equal(limiter.check('ip').allowed, true);
  const denied = limiter.check('ip');
  assert.equal(denied.allowed, false);
  assert.ok(denied.retryAfterSec > 0);
  now += 60_001;
  assert.equal(limiter.check('ip').allowed, true);
});

test('separate identifiers have separate buckets', () => {
  const limiter = new RateLimiter({ limit: 1, now: () => 1000 });
  assert.equal(limiter.check('a').allowed, true);
  assert.equal(limiter.check('a').allowed, false);
  assert.equal(limiter.check('b').allowed, true);
});

test('internal map stays bounded by maxEntries', () => {
  const limiter = new RateLimiter({ limit: 5, maxEntries: 3, now: () => 1000 });
  for (let i = 0; i < 20; i++) limiter.check(`ip-${i}`);
  assert.ok(limiter.hits.size <= 3, `size=${limiter.hits.size}`);
});
