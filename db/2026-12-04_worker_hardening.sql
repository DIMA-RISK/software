-- EWNAF worker hardening (2026-12-04)
-- Run once in the Supabase SQL editor (as postgres) BEFORE deploying the new worker.
-- Idempotent: safe to run again.
--
-- 1. A dedicated, least-privilege login for the worker (replaces using the postgres superuser).
-- 2. Queue columns for retries + stale-job recovery.
-- 3. A heartbeat table so the app/ops can see when the worker is down.
--
-- After running: set a strong password for ewnaf_worker (step 1b), put it in the worker's
-- environment as DB_PASSWORD with DB_USER=ewnaf_worker, and rotate the postgres password.

-- ── 1. Worker role ───────────────────────────────────────────────────────────
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ewnaf_worker') THEN
    CREATE ROLE ewnaf_worker LOGIN NOINHERIT NOCREATEDB NOCREATEROLE NOSUPERUSER;
  END IF;
END $$;

-- 1b. Set its password yourself (generate a long random one, keep it out of git):
--   ALTER ROLE ewnaf_worker WITH PASSWORD '<long-random-password>';

-- Row-level security is bypassed by table owners only; the worker is not an owner,
-- so give it a policy-free path via explicit grants on just what it needs.
ALTER ROLE ewnaf_worker SET search_path = public;
GRANT USAGE ON SCHEMA public TO ewnaf_worker;

-- ── 2. Queue columns ─────────────────────────────────────────────────────────
ALTER TABLE public.software_queue
  ADD COLUMN IF NOT EXISTS attempts   integer     NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS claimed_at timestamptz,
  ADD COLUMN IF NOT EXISTS claimed_by text,
  ADD COLUMN IF NOT EXISTS last_error text;

CREATE INDEX IF NOT EXISTS software_queue_status_created_idx
  ON public.software_queue (status, created_at);

-- fact_software_results.job_id must be unique for the worker's upsert (ON CONFLICT (job_id)).
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_indexes
    WHERE schemaname = 'public' AND tablename = 'fact_software_results'
      AND indexdef ILIKE '%UNIQUE%(job_id)%'
  ) THEN
    CREATE UNIQUE INDEX fact_software_results_job_id_key ON public.fact_software_results (job_id);
  END IF;
END $$;

-- ── 3. Heartbeat table ───────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.worker_heartbeats (
  worker_id      text PRIMARY KEY,
  last_seen      timestamptz NOT NULL DEFAULT now(),
  started_at     timestamptz NOT NULL DEFAULT now(),
  current_job_id bigint,
  jobs_done      bigint NOT NULL DEFAULT 0
);
ALTER TABLE public.worker_heartbeats ENABLE ROW LEVEL SECURITY;  -- no policies: only service role + worker

-- Handy check for the app / ops: "is a worker alive?"
CREATE OR REPLACE VIEW public.v_worker_status
WITH (security_invoker = on) AS
SELECT worker_id, last_seen, current_job_id, jobs_done,
       (now() - last_seen) < interval '2 minutes' AS alive
FROM public.worker_heartbeats;

-- ── 4. Grants: only what the worker touches ─────────────────────────────────
GRANT SELECT, UPDATE ON public.software_queue TO ewnaf_worker;
GRANT SELECT, INSERT, UPDATE ON public.fact_software_results TO ewnaf_worker;
GRANT SELECT, INSERT, UPDATE ON public.worker_heartbeats TO ewnaf_worker;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ewnaf_worker;

-- RLS is on for these tables in Supabase; let the worker role through on exactly these 3.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['software_queue', 'fact_software_results', 'worker_heartbeats'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = t AND policyname = 'ewnaf_worker_all') THEN
      EXECUTE format('CREATE POLICY ewnaf_worker_all ON public.%I FOR ALL TO ewnaf_worker USING (true) WITH CHECK (true)', t);
    END IF;
  END LOOP;
END $$;

-- ── 5. Related one-line fix found in the review ─────────────────────────────
-- v_session_questions was readable with the public anon key (user_id + session_id).
-- Make the view respect the caller's RLS instead of the owner's:
ALTER VIEW IF EXISTS public.v_session_questions SET (security_invoker = on);

NOTIFY pgrst, 'reload schema';
