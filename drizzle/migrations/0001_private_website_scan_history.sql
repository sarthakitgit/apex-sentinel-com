CREATE TABLE public.website_scans (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id uuid NOT NULL,
 url text NOT NULL,
 visibility text NOT NULL DEFAULT 'private' CHECK (visibility IN ('private','unlisted','public')),
 consent_at timestamptz NOT NULL DEFAULT now(),
 state text NOT NULL DEFAULT 'submitting' CHECK (state IN ('submitting','pending','done','error')),
 provider_uuid uuid UNIQUE,
 report jsonb,
 error text,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(),
 completed_at timestamptz
);
GRANT SELECT, DELETE ON public.website_scans TO authenticated;
GRANT ALL ON public.website_scans TO service_role;
ALTER TABLE public.website_scans ENABLE ROW LEVEL SECURITY;
CREATE POLICY website_scans_read ON public.website_scans FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
CREATE POLICY website_scans_delete ON public.website_scans FOR DELETE TO authenticated USING (user_id = (select auth.uid()));
CREATE INDEX website_scans_user_created_idx ON public.website_scans(user_id, created_at DESC);