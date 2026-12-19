'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { generateKey, normalizeKey, normalizeHwid, isValidKey, ALPHABET } = require('../lib/keys');

test('generateKey produces valid EGOHUB keys from the safe alphabet', () => {
  const seen = new Set();
  for (let i = 0; i < 200; i++) {
    const key = generateKey();
    assert.match(key, /^EGOHUB-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    assert.equal(normalizeKey(key), key);
    const body = key.replace(/^EGOHUB-/, '').replace(/-/g, '');
    assert.equal(body.length, 12);
    for (const ch of body) assert.ok(ALPHABET.includes(ch), `unexpected char ${ch}`);
    seen.add(key);
  }
  assert.ok(seen.size > 190, 'keys should be unique');
});

test('normalizeKey accepts flexible user input', () => {
  assert.equal(normalizeKey('egohub-abcd-efgh-jkmn'), 'EGOHUB-ABCD-EFGH-JKMN');
  assert.equal(normalizeKey('  EGOHUB-abcd-efgh-jkmn  '), 'EGOHUB-ABCD-EFGH-JKMN');
  assert.equal(normalizeKey('ABCD-EFGH-JKMN'), 'EGOHUB-ABCD-EFGH-JKMN');
  assert.equal(normalizeKey('abcdefghjkmn'), 'EGOHUB-ABCD-EFGH-JKMN');
  assert.equal(normalizeKey('EGOHUB ABCD EFGH JKMN'), 'EGOHUB-ABCD-EFGH-JKMN');
  assert.equal(normalizeKey('EGOHUB_ABCD_EFGH_JKMN'), 'EGOHUB-ABCD-EFGH-JKMN');
});

test('normalizeKey accepts legacy-format keys for dashboard/CLI management', () => {
  assert.equal(normalizeKey('3ms8-2l7v-abcd-efgh'), '3MS8-2L7V-ABCD-EFGH');
  assert.equal(normalizeKey('3MS82L7VABCDEFGH'), '3MS8-2L7V-ABCD-EFGH');
});

test('normalizeKey rejects invalid keys', () => {
  for (const bad of [
    '',
    '   ',
    null,
    undefined,
    42,
    'EGOHUB-ABCD-EFGH-JKM',   // too short
    'EGOHUB-ABCD-EFGH-JKMNX', // too long
    'EGOHUB-ABCD-EFGH-JKM0',  // ambiguous character 0
    'EGOHUB-ABCD-EFGH-JKMI',  // ambiguous character I
    'EGOHUB-ABCD-EFGH-JKMO',  // ambiguous character O
    'EGOHUB-ABCD-EFGH-JKML',  // ambiguous character L
    'EGOHUB-ABCD-EFGH-JKM1',  // ambiguous character 1
    'not-a-key-at-all',
  ]) {
    assert.equal(normalizeKey(bad), null, `expected reject: ${String(bad)}`);
    assert.equal(isValidKey(bad), false);
  }
});

test('normalizeHwid validates lowercase hex of the right length', () => {
  const hex64 = 'a'.repeat(64);
  assert.equal(normalizeHwid(hex64), hex64);
  assert.equal(normalizeHwid(`  ${'A'.repeat(64)}  `), hex64);
  assert.equal(normalizeHwid('0123456789abcdef'), '0123456789abcdef');
  assert.equal(normalizeHwid('short'), null);
  assert.equal(normalizeHwid('z'.repeat(64)), null);
  assert.equal(normalizeHwid('a'.repeat(129)), null);
  assert.equal(normalizeHwid(''), null);
  assert.equal(normalizeHwid(null), null);
});
