/** Server-only threat-intel clients. API keys are read from process.env and never returned, logged or cached. */
export type ProviderId = "virustotal" | "safebrowsing" | "urlhaus";
export type { Rep } from "./reputation-types";
import type { Rep } from "./reputation-types";

const TTL = 15 * 60_000;
const cache = new Map<string, { at: number; v: unknown }>();
async function cached<T>(key: string, fn: () => Promise<T>, ttl = TTL): Promise<T> {
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < ttl) return hit.v as T;
  const v = await fn();
  if (cache.size > 500) cache.delete(cache.keys().next().value as string);
  cache.set(key, { at: Date.now(), v });
  return v;
}
const env = (n: string) => process.env[n] || "";
const t = (ms = 8000) => AbortSignal.timeout(ms);
const warn = (p: string, status: number | string) => console.warn(`[reputation] ${p} failed: ${status}`); // never include URLs (GSB key is a query param)

// ---------- VirusTotal v3 ----------
type VtStats = { malicious: number; suspicious: number; harmless: number; undetected: number };
async function vtGet(path: string): Promise<{ status: number; stats: VtStats | null; extra?: Record<string, unknown> }> {
  const key = env("VIRUSTOTAL_API_KEY");
  if (!key) return { status: 0, stats: null };
  const r = await fetch(`https://www.virustotal.com/api/v3/${path}`, { headers: { "x-apikey": key, accept: "application/json" }, signal: t() });
  if (!r.ok) { if (r.status !== 404) warn("virustotal", r.status); return { status: r.status, stats: null }; }
  const j = (await r.json()) as { data?: { attributes?: { last_analysis_stats?: VtStats; reputation?: number; categories?: Record<string, string> } } };
  return { status: 200, stats: j.data?.attributes?.last_analysis_stats ?? null, extra: j.data?.attributes as Record<string, unknown> };
}
function vtRep(res: Awaited<ReturnType<typeof vtGet>>, notFound: string): Rep {
  const source = "VirusTotal";
  if (res.status === 0) return { source, verdict: "Unavailable — key not configured", level: "error" };
  if (res.status === 404) return { source, verdict: notFound, level: "unknown" };
  if (res.status === 401 || res.status === 403) return { source, verdict: "Unavailable — key rejected", level: "error" };
  if (res.status === 429) return { source, verdict: "Unavailable — provider quota reached", level: "error" };
  if (!res.stats) return { source, verdict: "Lookup unavailable", level: "error" };
  const s = res.stats, total = s.malicious + s.suspicious + s.harmless + s.undetected;
  if (!Number.isFinite(total) || total <= 0) return { source, verdict: "No engine analysis available", level: "unknown" };
  return { source, verdict: `${s.malicious} malicious, ${s.suspicious} suspicious of ${total} engines`, level: s.malicious > 0 ? "malicious" : s.suspicious > 0 ? "suspicious" : "clean" };
}
const b64url = (s: string) => btoa(unescape(encodeURIComponent(s))).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
export const vtUrl = (url: string) => cached(`vt:u:${url}`, async () => vtRep(await vtGet(`urls/${b64url(url)}`), "Not previously analysed by VirusTotal")).catch(() => ({ source: "VirusTotal", verdict: "Lookup unavailable", level: "error" } as Rep));
export const vtFile = (sha: string) => cached(`vt:f:${sha}`, async () => vtRep(await vtGet(`files/${sha}`), "VirusTotal has never seen this file")).catch(() => ({ source: "VirusTotal", verdict: "Lookup unavailable", level: "error" } as Rep));
export const vtIp = (ip: string) => cached(`vt:i:${ip}`, async () => vtRep(await vtGet(`ip_addresses/${encodeURIComponent(ip)}`), "No VirusTotal record")).catch(() => ({ source: "VirusTotal", verdict: "Lookup unavailable", level: "error" } as Rep));
export const vtDomain = (d: string) => cached(`vt:d:${d}`, async () => vtRep(await vtGet(`domains/${encodeURIComponent(d)}`), "No VirusTotal record")).catch(() => ({ source: "VirusTotal", verdict: "Lookup unavailable", level: "error" } as Rep));

// ---------- Google Safe Browsing v4 Lookup API ----------
const GSB_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"];
async function gsbRaw(url: string): Promise<{ status: number; threats: string[] }> {
  const key = env("GOOGLE_SAFE_BROWSING_API_KEY");
  if (!key) return { status: 0, threats: [] };
  const r = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`, {
    method: "POST", headers: { "content-type": "application/json" }, signal: t(),
    body: JSON.stringify({ client: { clientId: "apex-sentinel", clientVersion: "1.0.0" }, threatInfo: { threatTypes: GSB_TYPES, platformTypes: ["ANY_PLATFORM"], threatEntryTypes: ["URL"], threatEntries: [{ url }] } }),
  });
  if (!r.ok) { warn("safebrowsing", r.status); return { status: r.status, threats: [] }; }
  const j = (await r.json()) as { matches?: { threatType: string }[] };
  return { status: 200, threats: [...new Set((j.matches ?? []).map((m) => m.threatType))] };
}
const nice = (s: string) => s === "SOCIAL_ENGINEERING" ? "phishing / social engineering" : s.toLowerCase().replace(/_/g, " ");
export const gsbUrl = (url: string) => cached(`gsb:${url}`, async (): Promise<Rep> => {
  const res = await gsbRaw(url), source = "Google Safe Browsing";
  if (res.status === 0) return { source, verdict: "Unavailable — key not configured", level: "error" };
  if (res.status !== 200) return { source, verdict: res.status === 400 || res.status === 403 ? "Unavailable — key rejected or API not enabled" : res.status === 429 ? "Unavailable — provider quota reached" : "Lookup unavailable", level: "error" };
  return res.threats.length ? { source, verdict: `Listed: ${res.threats.map(nice).join(", ")}`, level: "malicious" } : { source, verdict: "Not listed", level: "clean" };
}, 5 * 60_000).catch(() => ({ source: "Google Safe Browsing", verdict: "Lookup unavailable", level: "error" } as Rep));

// ---------- abuse.ch URLhaus ----------
async function uhPost(path: "url" | "host" | "payload", body: Record<string, string>) {
  const key = env("URLHAUS_AUTH_KEY");
  if (!key) return { status: 0 } as { status: number; j?: Record<string, unknown> };
  const r = await fetch(`https://urlhaus-api.abuse.ch/v1/${path}/`, { method: "POST", headers: { "Auth-Key": key }, body: new URLSearchParams(body), signal: t() });
  if (!r.ok) { warn("urlhaus", r.status); return { status: r.status }; }
  return { status: 200, j: (await r.json()) as Record<string, unknown> };
}
function uhRep(res: Awaited<ReturnType<typeof uhPost>>, listed: (j: Record<string, unknown>) => Rep): Rep {
  const source = "URLhaus (abuse.ch)";
  if (res.status === 0) return { source, verdict: "Unavailable — key not configured", level: "error" };
  if (res.status === 401 || res.status === 403) return { source, verdict: "Unavailable — key rejected", level: "error" };
  const qs = res.j?.["query_status"];
  if (qs === "ok" && res.j) return listed(res.j);
  if (qs === "no_results") return { source, verdict: "Not listed", level: "clean" };
  if (typeof qs === "string" && /auth/i.test(qs)) return { source, verdict: "Unavailable — key rejected", level: "error" };
  return { source, verdict: "Lookup unavailable", level: "error" };
}
const uhSrc = "URLhaus (abuse.ch)";
export const uhUrl = (url: string) => cached(`uh:u:${url}`, async () => uhRep(await uhPost("url", { url }), (j) => ({ source: uhSrc, verdict: `Listed: ${String(j["threat"] ?? "malware")} (status ${String(j["url_status"] ?? "unknown")})`, level: "malicious" }))).catch(() => ({ source: uhSrc, verdict: "Lookup unavailable", level: "error" } as Rep));
export const uhHost = (host: string) => cached(`uh:h:${host}`, async () => uhRep(await uhPost("host", { host }), (j) => {
  const urls = (j["urls"] as { url_status?: string }[] | undefined) ?? [];
  const online = urls.filter((u) => u.url_status === "online").length;
  return { source: uhSrc, verdict: `${urls.length} malware URL(s) recorded on this host, ${online} online`, level: online > 0 ? "malicious" : "suspicious" };
})).catch(() => ({ source: uhSrc, verdict: "Lookup unavailable", level: "error" } as Rep));
export const uhPayload = (sha256_hash: string) => cached(`uh:p:${sha256_hash}`, async () => uhRep(await uhPost("payload", { sha256_hash }), (j) => ({ source: uhSrc, verdict: `Known malware payload${j["signature"] ? `: ${String(j["signature"])}` : ""}`, level: "malicious" }))).catch(() => ({ source: uhSrc, verdict: "Lookup unavailable", level: "error" } as Rep));

// ---------- Live connection tests ----------
export type ProviderStatus = { id: ProviderId | "urlscan"; name: string; configured: boolean; connected: boolean; detail: string; checkedAt: string };
export const providerStatus = () => cached("status", async (): Promise<ProviderStatus[]> => {
  const now = new Date().toISOString();
  const wrap = async (id: ProviderId, name: string, secret: string, test: () => Promise<Rep>): Promise<ProviderStatus> => {
    if (!env(secret)) return { id, name, configured: false, connected: false, detail: "Not configured", checkedAt: now };
    try { const r = await test(); const ok = r.level !== "error"; return { id, name, configured: true, connected: ok, detail: ok ? "Connected — verified with a live request" : r.verdict, checkedAt: now }; }
    catch { return { id, name, configured: true, connected: false, detail: "Connection test failed", checkedAt: now }; }
  };
  const list = await Promise.all([
    wrap("virustotal", "VirusTotal", "VIRUSTOTAL_API_KEY", async () => vtRep(await vtGet("domains/google.com"), "ok")),
    // Google's documented test URL must be reported as malware when the key works.
    wrap("safebrowsing", "Google Safe Browsing", "GOOGLE_SAFE_BROWSING_API_KEY", async () => { const r = await gsbRaw("http://malware.testing.google.test/testing/malware/"); return r.status === 200 && r.threats.length ? { source: "", verdict: "", level: "malicious" } : { source: "", verdict: r.status === 200 ? "Test URL not detected" : r.status === 400 || r.status === 403 ? "Key rejected or API not enabled" : "Connection test failed", level: "error" }; }),
    wrap("urlhaus", "URLhaus (abuse.ch)", "URLHAUS_AUTH_KEY", async () => uhRep(await uhPost("host", { host: "example.com" }), () => ({ source: "", verdict: "", level: "clean" }))),
  ]);
  const { urlscanQuota } = await import("./urlscan.server");
  const us = await urlscanQuota().catch(() => ({ ok: false, detail: "Connection test failed" }));
  list.push({ id: "urlscan", name: "urlscan.io", configured: Boolean(env("URLSCAN_API_KEY")), connected: us.ok, detail: us.detail, checkedAt: now });
  return list;
}, 10 * 60_000);

export const worst = (reps: Rep[]): Exclude<Rep["level"], "error"> =>
  reps.some((r) => r.level === "malicious") ? "malicious" : reps.some((r) => r.level === "suspicious") ? "suspicious" : reps.some((r) => r.level === "clean") ? "clean" : "unknown";
