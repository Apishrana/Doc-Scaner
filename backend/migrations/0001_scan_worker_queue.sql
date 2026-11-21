BEGIN;

-- The original SQLModel classes created compact table names. The current API
-- uses snake_case tables. Copy legacy configuration and jobs without dropping
-- the old tables or changing public API names.
INSERT INTO public.pii_types (id, code, text, name, validator, severity, enabled)
SELECT id, code, text, name, validator, severity, enabled
FROM public.piitypes
ON CONFLICT DO NOTHING;

INSERT INTO public.scan_policies (id, user_id, name, min_confidence)
SELECT id, user_id, name, min_confidence
FROM public.scanpolicies
ON CONFLICT DO NOTHING;

INSERT INTO public.policy_pii_types (id, pii_type_id)
SELECT id, pii_type_id
FROM public.policypiitypes
ON CONFLICT DO NOTHING;

ALTER TABLE public.scan_jobs
    ADD COLUMN IF NOT EXISTS attempt_count integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS worker_id text,
    ADD COLUMN IF NOT EXISTS heartbeat_at timestamptz,
    ADD COLUMN IF NOT EXISTS task_type text NOT NULL DEFAULT 'scan',
    ADD COLUMN IF NOT EXISTS source_scan_job_id uuid,
    ADD COLUMN IF NOT EXISTS redaction_id uuid;

ALTER TABLE public.scan_jobs
    ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();

-- Migrate queued/finished jobs from the compact legacy queue. The old model
-- did not retain creation time, so started_at is the best available proxy.
INSERT INTO public.scan_jobs (
    id, document_id, policy_id, status, pii_count, started_at, finished_at,
    error, created_at, attempt_count, task_type
)
SELECT id, document_id, policy_id, status, pii_count, started_at, finished_at,
       error, COALESCE(started_at, now()), 0, 'scan'
FROM public.scanjobs
ON CONFLICT (id) DO NOTHING;

ALTER TABLE public.scan_jobs
    ADD CONSTRAINT scan_jobs_attempt_count_nonnegative
        CHECK (attempt_count >= 0),
    ADD CONSTRAINT scan_jobs_task_type_valid
        CHECK (task_type IN ('scan', 'redaction')),
    ADD CONSTRAINT scan_jobs_task_references_valid
        CHECK (
            (task_type = 'scan' AND source_scan_job_id IS NULL AND redaction_id IS NULL)
            OR
            (task_type = 'redaction' AND source_scan_job_id IS NOT NULL AND redaction_id IS NOT NULL)
        );

ALTER TABLE public.scan_jobs
    ADD CONSTRAINT scan_jobs_source_scan_fk
        FOREIGN KEY (source_scan_job_id) REFERENCES public.scan_jobs(id),
    ADD CONSTRAINT scan_jobs_redaction_fk
        FOREIGN KEY (redaction_id) REFERENCES public.redactions(id);

-- Existing detection/redaction rows point to the compact legacy tables.
-- Their UUIDs are preserved above, so these constraints can safely target the
-- canonical tables used by the current API and worker.
DO $$
DECLARE constraintName text;
BEGIN
    FOR constraintName IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'public.detections'::regclass
          AND contype = 'f'
          AND confrelid IN ('public.scanjobs'::regclass, 'public.piitypes'::regclass)
    LOOP
        EXECUTE format('ALTER TABLE public.detections DROP CONSTRAINT %I', constraintName);
    END LOOP;
END $$;

DO $$
DECLARE constraintName text;
BEGIN
    FOR constraintName IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'public.redactions'::regclass
          AND contype = 'f'
          AND confrelid = 'public.scanjobs'::regclass
    LOOP
        EXECUTE format('ALTER TABLE public.redactions DROP CONSTRAINT %I', constraintName);
    END LOOP;
END $$;

ALTER TABLE public.detections
    ADD CONSTRAINT detections_scan_job_snake_fk
        FOREIGN KEY (scan_job_id) REFERENCES public.scan_jobs(id),
    ADD CONSTRAINT detections_pii_type_snake_fk
        FOREIGN KEY (pii_type_id) REFERENCES public.pii_types(id);

ALTER TABLE public.redactions
    ADD CONSTRAINT redactions_scan_job_snake_fk
        FOREIGN KEY (scan_job_id) REFERENCES public.scan_jobs(id);

CREATE INDEX IF NOT EXISTS scan_jobs_queue_order_idx
    ON public.scan_jobs (created_at, id)
    WHERE status = 'Queued';

CREATE INDEX IF NOT EXISTS scan_jobs_stale_lease_idx
    ON public.scan_jobs (heartbeat_at, started_at)
    WHERE status = 'Running';

SELECT setval(
    pg_get_serial_sequence('public.pii_types', 'id'),
    GREATEST(COALESCE((SELECT max(id) FROM public.pii_types), 1), 1),
    COALESCE((SELECT max(id) FROM public.pii_types), 0) > 0
);

COMMENT ON TABLE public.scanjobs IS
    'Legacy queue retained after migration; the worker uses public.scan_jobs.';
COMMENT ON TABLE public.piitypes IS
    'Legacy PII type table retained after migration; the API and worker use public.pii_types.';
COMMENT ON TABLE public.scanpolicies IS
    'Legacy scan policy table retained after migration; the API and worker use public.scan_policies.';

COMMIT;
