'use strict';

// EgoHub license server:
//   POST /verify (alias /api/verify)  -> validate a key + bind HWID
//   /admin                            -> web dashboard (password protected via ADMIN_SECRET)
//   /admin/api/*                      -> dashboard JSON API (cookie or x-admin-secret header)
//   GET /health, GET /                -> service info
//
// Zero runtime dependencies; uses Supabase's REST API with the service role key.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');

const { loadEnv, getConfig, supabaseConfigError, adminSecretError, DEFAULT_ENV_PATH } = require('./lib/config');
const { SupabaseStore, StoreError } = require('./lib/store');
const { createVerifier } = require('./lib/verify');
const { RateLimiter } = require('./lib/ratelimit');
const { SessionStore, safeEqual, getSessionToken, SESSION_COOKIE } = require('./lib/auth');
const {
  computeStats,
  parseCreateOptions,
  createLicenses,
  resetHwid,
  setStatus,
  extendLicense,
  deleteLicense,
  filterRows,
  withEffectiveStatus,
} = require('./lib/licenses');

const VERSION = '3.1.0';
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=31536000',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
};
const ADMIN_CSP =
  "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; manifest-src 'none'; worker-src 'none'";
// The public /verify API carries no cookies or session credentials, so a wildcard
// origin is safe there. Admin routes intentionally send no CORS headers at all.
const VERIFY_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

function sendJson(res, status, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(payload);
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasJsonContentType(req) {
  const header = req.headers['content-type'];
  if (typeof header !== 'string') return false;
  return header.split(';')[0].trim().toLowerCase() === 'application/json';
}

function readJson(req, limitBytes = 64 * 1024) {
  return new Promise((resolve) => {
    let size = 0;
    let settled = false;
    const chunks = [];
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > limitBytes) {
      req.resume();
      finish({ error: 'Request body too large.', status: 413 });
      return;
    }

    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > limitBytes) {
        chunks.length = 0;
        req.resume();
        finish({ error: 'Request body too large.', status: 413 });
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      if (!chunks.length) return finish({ value: {} });
      try {
        finish({ value: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
      } catch {
        finish({ error: 'Malformed JSON body.', status: 400 });
      }
    });
    req.on('error', () => finish({ error: 'Malformed JSON body.', status: 400 }));
    req.on('aborted', () => finish({ error: 'Request aborted.', status: 400 }));
  });
}

function normalizeIp(raw) {
  let value = String(raw || '').trim();
  if (!value) return null;
  if (value.startsWith('[')) {
    const end = value.indexOf(']');
    if (end > 0) value = value.slice(1, end);
  } else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(value)) {
    value = value.slice(0, value.lastIndexOf(':'));
  }
  if (value.startsWith('::ffff:') && net.isIP(value.slice(7)) === 4) {
    value = value.slice(7);
  }
  return net.isIP(value) ? value : null;
}

function clientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    // Use the right-most valid address (appended by the platform proxy) so a
    // client-supplied left-most X-Forwarded-For value cannot bypass rate limits.
    const parts = forwarded.split(',');
    for (let i = parts.length - 1; i >= 0; i--) {
      const ip = normalizeIp(parts[i]);
      if (ip) return ip;
    }
  }
  return normalizeIp(req.socket && req.socket.remoteAddress) || 'unknown';
}

function isSameOrigin(req) {
  const origin = req.headers.origin;
  if (typeof origin !== 'string' || !origin) return true;
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const host = String(req.headers.host || '').toLowerCase();
    return Boolean(host) && originHost === host;
  } catch {
    return false;
  }
}

function isHttps(req) {
  return req.headers['x-forwarded-proto'] === 'https' || Boolean(req.socket && req.socket.encrypted);
}

function decodeSegment(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return '';
  }
}

function loadPublicFiles() {
  const dir = path.join(__dirname, 'public');
  const files = {
    '/admin': 'admin.html',
    '/admin/admin.css': 'admin.css',
    '/admin/admin.js': 'admin.js',
  };
  const loaded = {};
  for (const [route, name] of Object.entries(files)) {
    const filePath = path.join(dir, name);
    try {
      loaded[route] = {
        body: fs.readFileSync(filePath),
        contentType: name.endsWith('.html')
          ? 'text/html; charset=utf-8'
          : name.endsWith('.css')
            ? 'text/css; charset=utf-8'
            : 'application/javascript; charset=utf-8',
      };
    } catch {
      loaded[route] = null;
    }
  }
  return loaded;
}

/**
 * Build the HTTP server with injectable config/store/clock for tests.
 */
function createServer({ config, store, now = () => Date.now() } = {}) {
  config = config || getConfig(process.env);
  store = store || new SupabaseStore({ url: config.supabaseUrl, serviceKey: config.serviceKey, table: config.table });

  const verifier = createVerifier({ store, now });
  const verifyLimiter = new RateLimiter({ limit: config.verifyLimitPerMin || 15, now });
  const adminLoginLimiter = new RateLimiter({ limit: config.adminLimitPerMin || 10, now });
  const adminApiLimiter = new RateLimiter({ limit: config.adminApiLimitPerMin || 300, now });
  const sessions = new SessionStore({ ttlMs: config.sessionTtlMs || 12 * 60 * 60 * 1000, now });
  const publicFiles = loadPublicFiles();

  function isAdminAuthed(req) {
    const header = req.headers['x-admin-secret'];
    if (typeof header === 'string' && header && config.adminSecret && safeEqual(header, config.adminSecret)) {
      return true;
    }
    return sessions.isValid(getSessionToken(req));
  }

  function handleVerify(req, res) {
    const limit = verifyLimiter.check(clientIp(req));
    if (!limit.allowed) {
      return sendJson(
        res,
        429,
        { status: 'ERROR', code: 'RATE_LIMITED', message: 'Too many attempts. Try again in a minute.' },
        { ...VERIFY_HEADERS, 'Retry-After': String(limit.retryAfterSec) },
      );
    }

    return readJson(req)
      .then(async ({ value, error, status }) => {
        if (error) {
          return sendJson(
            res,
            status || 400,
            {
              status: 'ERROR',
              code: 'BAD_REQUEST',
              message: status === 413 ? 'Request body too large.' : 'Malformed request.',
            },
            VERIFY_HEADERS,
          );
        }
        if (!isPlainObject(value)) {
          return sendJson(
            res,
            400,
            { status: 'ERROR', code: 'BAD_REQUEST', message: 'Invalid request body.' },
            VERIFY_HEADERS,
          );
        }
        const key = typeof value.key === 'string' ? value.key : '';
        if (!key.trim()) {
          return sendJson(
            res,
            400,
            { status: 'ERROR', code: 'BAD_REQUEST', message: 'Key field cannot be blank.' },
            VERIFY_HEADERS,
          );
        }
        const result = await verifier.verify(key, value.hwid);
        if (result.ok) {
          return sendJson(
            res,
            200,
            { status: 'SUCCESS', message: result.message, expires_at: result.expiresAt },
            VERIFY_HEADERS,
          );
        }
        return sendJson(
          res,
          result.http || 403,
          { status: 'ERROR', code: result.code || 'DENIED', message: result.message || 'Access denied.' },
          VERIFY_HEADERS,
        );
      })
      .catch(() => {
        console.error('[verify] unexpected error');
        if (!res.headersSent) {
          sendJson(
            res,
            503,
            { status: 'ERROR', code: 'UNAVAILABLE', message: 'Verification service unavailable.' },
            VERIFY_HEADERS,
          );
        }
      });
  }

  async function handleAdminApi(req, res, method, pathname) {
    // Reject cross-origin browser requests to the admin API (defense-in-depth
    // alongside SameSite=Strict cookies and the absence of CORS headers).
    if (!isSameOrigin(req)) {
      return sendJson(res, 403, { error: 'Cross-origin request blocked.' });
    }

    const apiLimit = adminApiLimiter.check(clientIp(req));
    if (!apiLimit.allowed) {
      return sendJson(
        res,
        429,
        { error: 'Too many requests. Try again shortly.' },
        { 'Retry-After': String(apiLimit.retryAfterSec) },
      );
    }

    const parts = pathname.split('/').filter(Boolean); // ['admin','api', ...]

    // --- Session endpoints ---
    if (parts.length === 3 && parts[2] === 'login') {
      if (method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' });
      if (!config.adminSecret) return sendJson(res, 503, { error: 'Admin is not configured.' });
      const limit = adminLoginLimiter.check(clientIp(req));
      if (!limit.allowed) {
        return sendJson(
          res,
          429,
          { error: 'Too many login attempts. Try again shortly.' },
          { 'Retry-After': String(limit.retryAfterSec) },
        );
      }
      if (!hasJsonContentType(req)) {
        return sendJson(res, 415, { error: 'Content-Type must be application/json.' });
      }
      const { value, error, status } = await readJson(req);
      if (error) return sendJson(res, status || 400, { error });
      if (!isPlainObject(value)) return sendJson(res, 400, { error: 'Invalid request body.' });
      const secret = typeof value.secret === 'string' ? value.secret : '';
      if (!safeEqual(secret, config.adminSecret)) {
        return sendJson(res, 401, { error: 'Invalid admin secret.' });
      }
      const token = sessions.create();
      const maxAge = Math.floor((config.sessionTtlMs || 12 * 60 * 60 * 1000) / 1000);
      return sendJson(
        res,
        200,
        { ok: true },
        {
          'Set-Cookie': `${SESSION_COOKIE}=${token}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${maxAge}${isHttps(req) ? '; Secure' : ''}`,
        },
      );
    }

    if (parts.length === 3 && parts[2] === 'logout') {
      if (method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' });
      const token = getSessionToken(req);
      sessions.destroy(token);
      return sendJson(
        res,
        200,
        { ok: true },
        {
          'Set-Cookie': `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0${isHttps(req) ? '; Secure' : ''}`,
        },
      );
    }

    if (parts.length === 3 && parts[2] === 'session') {
      if (method !== 'GET') return sendJson(res, 405, { error: 'Method not allowed.' });
      return sendJson(res, 200, { authenticated: isAdminAuthed(req) });
    }

    // --- Everything below requires admin auth ---
    if (!isAdminAuthed(req)) {
      return sendJson(res, 401, { error: 'Unauthorized.' });
    }

    // GET /admin/api/stats
    if (parts.length === 3 && parts[2] === 'stats' && method === 'GET') {
      const rows = await store.listKeys();
      return sendJson(res, 200, { stats: computeStats(rows, now()) });
    }

    // GET/POST /admin/api/keys
    if (parts.length === 3 && parts[2] === 'keys') {
      if (method === 'GET') {
        const url = new URL(req.url, 'http://localhost');
        const rows = await store.listKeys();
        const keys = filterRows(
          rows,
          { search: url.searchParams.get('search') || '', filter: url.searchParams.get('filter') || 'all' },
          now(),
        );
        return sendJson(res, 200, { keys, total: keys.length });
      }
      if (method === 'POST') {
        if (!hasJsonContentType(req)) {
          return sendJson(res, 415, { error: 'Content-Type must be application/json.' });
        }
        const { value, error, status } = await readJson(req);
        if (error) return sendJson(res, status || 400, { error });
        if (!isPlainObject(value)) return sendJson(res, 400, { error: 'Invalid request body.' });
        const options = parseCreateOptions(value);
        if (options.error) return sendJson(res, 400, { error: options.error });
        const rows = await createLicenses(store, options, now());
        return sendJson(res, 201, {
          keys: rows.map((row) => withEffectiveStatus(row, now())),
          count: rows.length,
        });
      }
      return sendJson(res, 405, { error: 'Method not allowed.' });
    }

    // /admin/api/keys/:key[/:action]
    if (parts.length >= 4 && parts[2] === 'keys') {
      if (parts.length > 5) return sendJson(res, 404, { error: 'Not found.' });
      const key = decodeSegment(parts[3]);
      const action = parts[4];

      if (!action && method === 'DELETE') {
        const result = await deleteLicense(store, key);
        if (result.error) return sendJson(res, result.http, { error: result.error });
        return sendJson(res, 200, { ok: true, key: result.row.key });
      }

      if (action && method === 'POST') {
        if (action === 'reset') {
          const result = await resetHwid(store, key);
          if (result.error) return sendJson(res, result.http, { error: result.error });
          return sendJson(res, 200, { ok: true, key: withEffectiveStatus(result.row, now()) });
        }
        if (action === 'revoke' || action === 'suspend' || action === 'activate' || action === 'unsuspend') {
          const suspend = action === 'revoke' || action === 'suspend';
          const result = await setStatus(store, key, suspend ? 'revoked' : 'active');
          if (result.error) return sendJson(res, result.http, { error: result.error });
          return sendJson(res, 200, { ok: true, key: withEffectiveStatus(result.row, now()) });
        }
        if (action === 'extend') {
          if (!hasJsonContentType(req)) {
            return sendJson(res, 415, { error: 'Content-Type must be application/json.' });
          }
          const { value, error, status } = await readJson(req);
          if (error) return sendJson(res, status || 400, { error });
          if (!isPlainObject(value)) return sendJson(res, 400, { error: 'Invalid request body.' });
          const result = await extendLicense(store, key, value.days, now());
          if (result.error) return sendJson(res, result.http, { error: result.error });
          return sendJson(res, 200, { ok: true, key: withEffectiveStatus(result.row, now()) });
        }
        return sendJson(res, 404, { error: 'Unknown key action.' });
      }
      return sendJson(res, 405, { error: 'Method not allowed.' });
    }

    return sendJson(res, 404, { error: 'Not found.' });
  }

  const server = http.createServer(async (req, res) => {
    const method = req.method || 'GET';
    let url;
    try {
      url = new URL(req.url, 'http://localhost');
    } catch {
      return sendJson(res, 400, { error: 'Bad request.' });
    }
    let pathname = url.pathname;
    if (pathname.length > 1 && pathname.endsWith('/')) pathname = pathname.slice(0, -1);

    // Public verification endpoints (with CORS preflight)
    if (pathname === '/verify' || pathname === '/api/verify') {
      if (method === 'OPTIONS') {
        res.writeHead(204, { ...SECURITY_HEADERS, ...VERIFY_HEADERS, 'Content-Length': '0' });
        return res.end();
      }
      if (method !== 'POST') {
        return sendJson(
          res,
          405,
          { status: 'ERROR', code: 'BAD_REQUEST', message: 'POST only.' },
          VERIFY_HEADERS,
        );
      }
      return handleVerify(req, res);
    }

    // Health + info (HEAD is allowed so uptime monitors can probe without a body)
    if (pathname === '/health' || pathname === '/') {
      if (method !== 'GET' && method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed.' });
      if (pathname === '/health') {
        return sendJson(res, 200, { status: 'ok', uptime: process.uptime() });
      }
      return sendJson(res, 200, {
        name: 'EgoHub License Server',
        version: VERSION,
        endpoints: {
          verify: 'POST /verify',
          health: 'GET /health',
          admin: 'GET /admin',
        },
      });
    }

    // Admin dashboard API
    if (pathname === '/admin/api' || pathname.startsWith('/admin/api/')) {
      try {
        return await handleAdminApi(req, res, method, pathname);
      } catch (err) {
        if (err instanceof StoreError) {
          // Keep backend details server-side; never return Supabase messages to clients.
          console.error('[admin api] store error:', err.message);
          return sendJson(res, 502, { error: 'Database unavailable.' });
        }
        console.error('[admin api] unexpected error:', err && err.message ? err.message : err);
        return sendJson(res, 500, { error: 'Internal server error.' });
      }
    }

    // Admin dashboard static files (fixed allowlist; no arbitrary file serving)
    if (method === 'GET' && publicFiles[pathname]) {
      const file = publicFiles[pathname];
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': file.contentType,
        'Content-Length': file.body.length,
        'Cache-Control': 'no-store',
        'Content-Security-Policy': ADMIN_CSP,
        'Cross-Origin-Opener-Policy': 'same-origin',
        'Cross-Origin-Resource-Policy': 'same-origin',
      });
      return res.end(file.body);
    }

    return sendJson(res, 404, { error: 'Not found.' });
  });

  // Basic slow-request protection.
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;

  return server;
}

module.exports = { createServer, VERSION };

if (require.main === module) {
  loadEnv(DEFAULT_ENV_PATH);
  const config = getConfig(process.env);
  const configError = supabaseConfigError(config);
  if (configError) {
    console.error(`Error: ${configError}`);
    process.exit(1);
  }
  const adminSecretIssue = adminSecretError(config);
  if (adminSecretIssue) {
    console.error(`Error: ${adminSecretIssue}`);
    process.exit(1);
  }
  if (!/^https:\/\//i.test(config.supabaseUrl)) {
    console.warn('[warn] SUPABASE_URL is not HTTPS.');
  }

  const server = createServer({ config });
  server.listen(config.port, () => {
    console.log(`EgoHub License Server v${VERSION} listening on port ${config.port}`);
    console.log(`  Health:    http://localhost:${config.port}/health`);
    console.log(`  Verify:    POST http://localhost:${config.port}/verify`);
    console.log(`  Dashboard: http://localhost:${config.port}/admin`);
  });
}
