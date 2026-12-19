'use strict';

// Supabase (PostgREST) store for the `licenses` table, using the service role key.
// All queries go through the service role, so RLS never exposes rows to the client.

class StoreError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'StoreError';
    this.status = status;
  }
}

class SupabaseStore {
  constructor({ url, serviceKey, table = 'licenses', fetchImpl = globalThis.fetch, timeoutMs = 10_000 }) {
    if (!url || !serviceKey) throw new Error('SupabaseStore requires url and serviceKey');
    if (!/^[a-z_][a-z0-9_]*$/.test(table)) throw new Error(`Invalid table name: ${table}`);
    this.base = `${String(url).replace(/\/+$/, '')}/rest/v1/${table}`;
    this.serviceKey = serviceKey;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
  }

  headers(json) {
    const headers = {
      apikey: this.serviceKey,
      Authorization: `Bearer ${this.serviceKey}`,
      Accept: 'application/json',
    };
    if (json) headers['Content-Type'] = 'application/json';
    return headers;
  }

  async request(method, query, body) {
    const url = `${this.base}${query ? `?${query}` : ''}`;
    const headers = this.headers(body !== undefined);
    if (method !== 'GET' && method !== 'HEAD') headers.Prefer = 'return=representation';

    let res;
    try {
      res = await this.fetchImpl(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      throw new StoreError(`Supabase unreachable: ${err && err.message ? err.message : err}`, 503);
    }

    const text = await res.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }

    if (!res.ok) {
      const detail = data && typeof data === 'object' ? data.message || data.error || data.hint || '' : '';
      throw new StoreError(detail || `Supabase request failed (${res.status})`, res.status);
    }
    return data;
  }

  async findByKey(key) {
    const q = `key=eq.${encodeURIComponent(key)}&select=*&limit=1`;
    const rows = await this.request('GET', q);
    return Array.isArray(rows) && rows[0] ? rows[0] : null;
  }

  async listKeys() {
    const rows = await this.request('GET', 'select=*&order=created_at.desc&limit=1000');
    return Array.isArray(rows) ? rows : [];
  }

  async insertKey(fields) {
    const rows = await this.request('POST', 'select=*', fields);
    return Array.isArray(rows) && rows[0] ? rows[0] : fields;
  }

  async patchByKey(key, fields) {
    const q = `key=eq.${encodeURIComponent(key)}&select=*`;
    const rows = await this.request('PATCH', q, fields);
    return Array.isArray(rows) ? rows : [];
  }

  /** Atomically bind HWID only if the row is still unbound. Returns updated rows. */
  async bindIfUnbound(key, hwid, nowIso) {
    const q = `key=eq.${encodeURIComponent(key)}&hwid=is.null&select=*`;
    const rows = await this.request('PATCH', q, { hwid, last_used_at: nowIso });
    return Array.isArray(rows) ? rows : [];
  }

  async deleteByKey(key) {
    const q = `key=eq.${encodeURIComponent(key)}&select=*`;
    const rows = await this.request('DELETE', q);
    return Array.isArray(rows) ? rows : [];
  }
}

module.exports = { SupabaseStore, StoreError };
