CREATE TABLE public.network_quotas (bucket text PRIMARY KEY, used integer NOT NULL DEFAULT 0, expires_at timestamptz NOT NULL);
GRANT ALL ON public.network_quotas TO service_role;
ALTER TABLE public.network_quotas ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Server only" ON public.network_quotas FOR ALL TO service_role USING (true) WITH CHECK (true);
CREATE INDEX network_quotas_expiry ON public.network_quotas(expires_at);
CREATE FUNCTION public.consume_network_quota(p_bucket text, p_limit integer, p_expiry timestamptz) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $$
DECLARE n integer;
BEGIN
  DELETE FROM public.network_quotas WHERE expires_at < now();
  INSERT INTO public.network_quotas(bucket, used, expires_at) VALUES(p_bucket, 1, p_expiry)
    ON CONFLICT(bucket) DO UPDATE SET used = public.network_quotas.used + 1 WHERE public.network_quotas.used < p_limit
    RETURNING used INTO n;
  RETURN n IS NOT NULL;
END; $$;
REVOKE EXECUTE ON FUNCTION public.consume_network_quota(text,integer,timestamptz) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.consume_network_quota(text,integer,timestamptz) TO service_role;