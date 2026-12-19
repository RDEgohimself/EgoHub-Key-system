'use strict';

// Constant-time secret comparison and in-memory admin sessions.

const crypto = require('node:crypto');

const SESSION_COOKIE = 'egohub_admin';

/** Compare two strings without leaking length/content through timing. */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ha = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hb = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(ha, hb);
}

class SessionStore {
  constructor({ ttlMs, now = () => Date.now() }) {
    this.ttlMs = ttlMs;
    this.now = now;
    this.sessions = new Map();
  }

  pruned() {
    const nowMs = this.now();
    for (const [token, session] of this.sessions) {
      if (session.expiresAt <= nowMs) this.sessions.delete(token);
    }
  }

  create() {
    this.pruned();
    const token = crypto.randomBytes(32).toString('hex');
    this.sessions.set(token, { expiresAt: this.now() + this.ttlMs });
    return token;
  }

  isValid(token) {
    if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) return false;
    const session = this.sessions.get(token);
    if (!session) return false;
    if (session.expiresAt <= this.now()) {
      this.sessions.delete(token);
      return false;
    }
    return true;
  }

  destroy(token) {
    if (typeof token === 'string') this.sessions.delete(token);
  }
}

function parseCookies(header) {
  const out = {};
  if (typeof header !== 'string' || !header) return out;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    try {
      out[name] = decodeURIComponent(value);
    } catch {
      out[name] = value;
    }
  }
  return out;
}

function getSessionToken(req) {
  return parseCookies(req.headers.cookie)[SESSION_COOKIE] || '';
}

module.exports = {
  SESSION_COOKIE,
  safeEqual,
  SessionStore,
  parseCookies,
  getSessionToken,
};
