'use strict';

// Minimal .env loader (no external dependencies) and configuration helpers.

const fs = require('node:fs');
const path = require('node:path');

/**
 * Parse a simple KEY=VALUE .env file into an object.
 * Supports comments, blank lines, optional `export ` prefix and quoted values.
 */
function parseEnvText(text) {
  const out = {};
  for (const rawLine of String(text).split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('export ')) line = line.slice(7).trim();
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    if (key) out[key] = value;
  }
  return out;
}

/** Load a .env file into process.env without overwriting existing variables. */
function loadEnv(envPath) {
  if (!envPath || !fs.existsSync(envPath)) return;
  const parsed = parseEnvText(fs.readFileSync(envPath, 'utf8'));
  for (const [key, value] of Object.entries(parsed)) {
    if (process.env[key] === undefined) process.env[key] = value;
  }
}

function parsePositiveInt(value, fallback) {
  const n = Number.parseInt(String(value ?? ''), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/** Build a normalized config object from an env-like record. */
function getConfig(env = process.env) {
  return {
    supabaseUrl: String(env.SUPABASE_URL || '').trim().replace(/\/+$/, ''),
    serviceKey: String(env.SUPABASE_SERVICE_ROLE_KEY || '').trim(),
    adminSecret: String(env.ADMIN_SECRET || '').trim(),
    table: String(env.LICENSES_TABLE || 'licenses').trim(),
    port: parsePositiveInt(env.PORT, 3000),
    verifyLimitPerMin: parsePositiveInt(env.VERIFY_RATE_LIMIT, 15),
    adminLimitPerMin: parsePositiveInt(env.ADMIN_RATE_LIMIT, 10),
    adminApiLimitPerMin: parsePositiveInt(env.ADMIN_API_RATE_LIMIT, 300),
    sessionTtlMs: parsePositiveInt(env.ADMIN_SESSION_TTL_SEC, 12 * 60 * 60) * 1000,
  };
}

const MIN_ADMIN_SECRET_LEN = 16;
const PLACEHOLDER_ADMIN_SECRETS = new Set(['change-me-to-a-long-random-secret', 'change-me', 'admin']);

function supabaseConfigError(config) {
  if (!config.supabaseUrl || !config.serviceKey) {
    return 'SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set in the environment or license-server/.env';
  }
  let parsed;
  try {
    parsed = new URL(config.supabaseUrl);
  } catch {
    return 'SUPABASE_URL must be a valid http(s) URL.';
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return 'SUPABASE_URL must use http or https.';
  }
  return null;
}

function adminSecretError(config) {
  if (!config.adminSecret) {
    return 'ADMIN_SECRET must be set to enable the admin dashboard and API.';
  }
  if (config.adminSecret.length < MIN_ADMIN_SECRET_LEN) {
    return `ADMIN_SECRET must be at least ${MIN_ADMIN_SECRET_LEN} characters.`;
  }
  if (PLACEHOLDER_ADMIN_SECRETS.has(config.adminSecret)) {
    return 'ADMIN_SECRET must not use the placeholder value.';
  }
  return null;
}

module.exports = {
  parseEnvText,
  loadEnv,
  getConfig,
  supabaseConfigError,
  adminSecretError,
  MIN_ADMIN_SECRET_LEN,
  DEFAULT_ENV_PATH: path.join(__dirname, '..', '.env'),
};
