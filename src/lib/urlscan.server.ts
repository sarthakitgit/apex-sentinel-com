/** urlscan.io API v1 client. The key is read server-side only and never returned or logged. */
const BASE = "https://urlscan.io";
const key = () => process.env["URLSCAN_API_KEY"] || "";
const hdr = () => ({ "API-Key": key(), accept: "application/json" });
const SEC = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"];

export type UrlscanReport = {
  uuid: string; visibility: string; reportUrl: string; scannedAt: string;
  page: { url: string; domain: string; ip: string | null; country: string | null; asn: string | null; server: string | null; status: string | null; title: string | null; mimeType: string | null; tlsIssuer: string | null; tlsValidDays: number | null; domainAgeDays: number | null };
  redirects: { url: string; status: number }[];
  headers: { name: string; present: boolean; value: string | null }[];
  verdict: { malicious: boolean; score: number; categories: string[]; brands: string[] };
  stats: { requests: number; domains: number; ips: number; countries: number; certificates: number };
  domains: string[]; ips: string[]; resources: { url: string; type: string; status: number | null }[];
};

export async function urlscanQuota(): Promise<{ ok: boolean; detail: string }> {
  if (!key()) return { ok: false, detail: "Not configured" };
  const r = await fetch(`${BASE}/user/quotas/`, { headers: hdr(), signal: AbortSignal.timeout(8000) });
  if (r.ok) return { ok: true, detail: "Connected — verified with a live request" };
  console.warn(`[urlscan] quota check failed: ${r.status}`);
  return { ok: false, detail: r.status === 401 || r.status === 403 ? "Key rejected" : "Connection test failed" };
}

export async function urlscanSubmit(url: string, visibility: "private" | "unlisted" | "public") {
  const r = await fetch(`${BASE}/api/v1/scan/`, { method: "POST", headers: { ...hdr(), "content-type": "application/json" }, body: JSON.stringify({ url, visibility }), signal: AbortSignal.timeout(10000) });
  const j = (await r.json().catch(() => ({}))) as { uuid?: string; message?: string; description?: string };
  if (r.ok && j.uuid) return { ok: true as const, uuid: j.uuid };
  console.warn(`[urlscan] submit failed: ${r.status}`);
  const msg = r.status === 429 ? "urlscan.io rate limit reached. Try again later." : r.status === 400 ? (j.description || j.message || "urlscan.io refused to scan this URL.") : r.status === 401 ? "urlscan.io rejected the API key." : "urlscan.io is unavailable. Try again later.";
  return { ok: false as const, error: msg.slice(0, 300) };
}

type Any = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
export async function urlscanResult(uuid: string): Promise<{ state: "pending" } | { state: "error"; error: string } | { state: "done"; report: UrlscanReport }> {
  const r = await fetch(`${BASE}/api/v1/result/${uuid}/`, { headers: hdr(), signal: AbortSignal.timeout(10000) });
  if (r.status === 404) return { state: "pending" };
  if (r.status === 410) return { state: "error", error: "This scan was removed by urlscan.io." };
  if (!r.ok) { console.warn(`[urlscan] result failed: ${r.status}`); return { state: "error", error: "urlscan.io result unavailable." }; }
  const j = (await r.json()) as Any;
  const p = (j.page ?? {}) as Any, first = (j.data?.requests?.[0] ?? {}) as Any;
  const redirects = ((first.requests ?? []) as Any[]).map((x) => x.request?.redirectResponse).filter(Boolean).map((x: Any) => ({ url: String(x.url), status: Number(x.status) }));
  const h = Object.fromEntries(Object.entries((first.response?.response?.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v]));
  const v = (j.verdicts?.overall ?? {}) as Any, l = (j.lists ?? {}) as Any;
  const n = (x: unknown) => (typeof x === "number" ? x : null), s = (x: unknown) => (typeof x === "string" && x ? x : null);
  return { state: "done", report: {
    uuid, visibility: String(j.task?.visibility ?? ""), reportUrl: `${BASE}/result/${uuid}/`, scannedAt: String(j.task?.time ?? new Date().toISOString()),
    page: { url: String(p.url ?? ""), domain: String(p.domain ?? ""), ip: s(p.ip), country: s(p.country), asn: s(p.asn) && `${p.asn} — ${p.asnname ?? ""}`, server: s(p.server), status: s(p.status), title: s(p.title), mimeType: s(p.mimeType), tlsIssuer: s(p.tlsIssuer), tlsValidDays: n(p.tlsValidDays), domainAgeDays: n(p.domainAgeDays) },
    redirects, headers: SEC.map((name) => ({ name, present: name in h, value: h[name] ?? null })),
    verdict: { malicious: Boolean(v.malicious), score: Number(v.score ?? 0), categories: v.categories ?? [], brands: (v.brands ?? []).map((b: unknown) => typeof b === "string" ? b : (b as Any)?.name ?? "") },
    stats: { requests: (j.data?.requests ?? []).length, domains: (l.domains ?? []).length, ips: (l.ips ?? []).length, countries: (l.countries ?? []).length, certificates: (l.certificates ?? []).length },
    domains: (l.domains ?? []).slice(0, 50), ips: (l.ips ?? []).slice(0, 50),
    resources: ((j.data?.requests ?? []) as Any[]).slice(0, 100).map((x) => ({ url: String(x.request?.request?.url ?? ""), type: String(x.request?.type ?? ""), status: n(x.response?.response?.status) })),
  } };
}

export async function urlscanScreenshot(uuid: string): Promise<string | null> {
  const r = await fetch(`${BASE}/screenshots/${uuid}.png`, { headers: { "API-Key": key() }, signal: AbortSignal.timeout(10000) });
  if (!r.ok) return null;
  const buf = new Uint8Array(await r.arrayBuffer());
  if (buf.length > 3_000_000) return null;
  let bin = ""; for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return `data:image/png;base64,${btoa(bin)}`;
}
