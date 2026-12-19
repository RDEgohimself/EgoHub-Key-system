-- ============================================================
-- EgoHub License Server — Supabase schema
-- Run once in Supabase: Dashboard -> SQL Editor -> New Query -> Run.
-- Re-running is safe (idempotent).
-- ============================================================

CREATE TABLE IF NOT EXISTS public.licenses (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  key TEXT NOT NULL UNIQUE,
  hwid TEXT,                                   -- null until the first activation binds it
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ,                      -- null = lifetime key
  last_used_at TIMESTAMPTZ,
  note TEXT
);

-- Fast lookups by key and device.
CREATE INDEX IF NOT EXISTS idx_licenses_key ON public.licenses(key);
CREATE INDEX IF NOT EXISTS idx_licenses_hwid ON public.licenses(hwid);
CREATE INDEX IF NOT EXISTS idx_licenses_status ON public.licenses(status);
CREATE INDEX IF NOT EXISTS idx_licenses_created_at ON public.licenses(created_at DESC);

-- Only the service role (used inside the license server) may read or write rows.
-- RLS is enabled with no policies, so anon/authenticated keys can never query rows
-- even if they reach the PostgREST endpoint.
ALTER TABLE public.licenses ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.licenses FROM PUBLIC;
REVOKE ALL ON TABLE public.licenses FROM anon;
REVOKE ALL ON TABLE public.licenses FROM authenticated;
GRANT ALL ON TABLE public.licenses TO service_role;
