'use strict';

// Key and HWID format helpers.
//
// New keys look like EGOHUB-XXXX-XXXX-XXXX where X is from a 32-character
// unambiguous alphabet (no I, L, O, 0, 1). That is 12 random characters
// (60 bits), generated with a cryptographically secure RNG.
//
// Legacy keys (XXXX-XXXX-XXXX-XXXX, 16 chars) are still normalized so existing
// rows in the database remain manageable from the dashboard and CLI.

const crypto = require('node:crypto');

const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const PREFIX = 'EGOHUB';
const GROUP_SIZE = 4;
const GROUP_COUNT = 3;

const BODY_PATTERN = '[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{4}';
const KEY_RE = new RegExp(`^${PREFIX}-${BODY_PATTERN}-${BODY_PATTERN}-${BODY_PATTERN}$`);
const LEGACY_KEY_RE = /^[A-Z0-9]{4}(?:-[A-Z0-9]{4}){3}$/;
const HWID_RE = /^[a-f0-9]{16,128}$/;

function randomChar() {
  return ALPHABET[crypto.randomInt(ALPHABET.length)];
}

function generateKey() {
  const groups = [];
  for (let g = 0; g < GROUP_COUNT; g++) {
    let group = '';
    for (let i = 0; i < GROUP_SIZE; i++) group += randomChar();
    groups.push(group);
  }
  return `${PREFIX}-${groups.join('-')}`;
}

function group4(compact) {
  return compact.replace(/(.{4})(?=.)/g, '$1-');
}

/**
 * Normalize user-entered keys: trim, uppercase, tolerate spaces/underscores,
 * and allow entering only the body without separators or prefix.
 * Returns null when the input cannot be a valid key.
 */
function normalizeKey(raw) {
  if (typeof raw !== 'string' || raw.length > 200) return null;
  const value = raw.trim().toUpperCase().replace(/[\s_]+/g, '-').replace(/-+/g, '-');
  if (!value) return null;

  // Already formatted new or legacy key.
  if (KEY_RE.test(value) || LEGACY_KEY_RE.test(value)) return value;

  const compact = value.replace(/-/g, '');
  if (new RegExp(`^[${ALPHABET}]{${GROUP_SIZE * GROUP_COUNT}}$`).test(compact)) {
    return `${PREFIX}-${group4(compact)}`;
  }
  if (new RegExp(`^[${ALPHABET}]{16}$`).test(compact)) {
    return group4(compact);
  }
  if (/^[A-Z0-9]{16}$/.test(compact)) {
    return group4(compact);
  }
  return null;
}

/** Normalize and validate a device HWID (lowercase hex, 16-128 chars). */
function normalizeHwid(raw) {
  if (typeof raw !== 'string' || raw.length > 300) return null;
  const value = raw.trim().toLowerCase();
  return HWID_RE.test(value) ? value : null;
}

function isValidKey(raw) {
  return normalizeKey(raw) !== null;
}

module.exports = {
  ALPHABET,
  PREFIX,
  KEY_RE,
  LEGACY_KEY_RE,
  HWID_RE,
  generateKey,
  normalizeKey,
  normalizeHwid,
  isValidKey,
};
