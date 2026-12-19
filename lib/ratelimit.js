'use strict';

// Fixed-window in-memory rate limiter, keyed by client identifier (IP).

class RateLimiter {
  constructor({ limit, windowMs = 60_000, now = () => Date.now(), maxEntries = 10_000 }) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.now = now;
    this.maxEntries = maxEntries;
    this.hits = new Map();
  }

  prune(nowMs) {
    for (const [key, entry] of this.hits) {
      if (entry.resetAt <= nowMs) this.hits.delete(key);
    }
    // Bound memory: if still full (active attackers rotating keys), evict oldest.
    while (this.hits.size >= this.maxEntries) {
      const oldest = this.hits.keys().next().value;
      if (oldest === undefined) break;
      this.hits.delete(oldest);
    }
  }

  /** Record an attempt. Returns { allowed, retryAfterSec }. */
  check(id) {
    const nowMs = this.now();
    const key = String(id || 'unknown').slice(0, 128);
    const entry = this.hits.get(key);
    if (!entry || entry.resetAt <= nowMs) {
      if (this.hits.size >= this.maxEntries) this.prune(nowMs);
      this.hits.set(key, { count: 1, resetAt: nowMs + this.windowMs });
      return { allowed: true, retryAfterSec: 0 };
    }
    entry.count += 1;
    if (entry.count > this.limit) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - nowMs) / 1000)),
      };
    }
    return { allowed: true, retryAfterSec: 0 };
  }
}

module.exports = { RateLimiter };
