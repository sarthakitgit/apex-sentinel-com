/** urlscan.io API v1 client. The key is read server-side only and never returned or logged. */
const BASE = "https://urlscan.io";
const key = () => process.env["URLSCAN_API_KEY"] || "";
const hdr = () => ({ "API-Key": key(), accept: "application/json" });
import { parseUrlscan } from "./urlscan-parser";
import type { UrlscanReport } from "./urlscan-types";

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
  const msg = r.status === 429 ? "urlscan.io rate limit reached. Try again later." : r.status === 400 ? "urlscan.io refused the URL or selected visibility. Private scans require private quota; visibility is never downgraded." : r.status === 401 ? "urlscan.io rejected the API key." : "urlscan.io is unavailable. Try again later.";
  return { ok: false as const, error: msg.slice(0, 300) };
}

export async function urlscanResult(uuid: string): Promise<{ state: "pending" } | { state: "error"; error: string } | { state: "done"; report: UrlscanReport }> {
  const r = await fetch(`${BASE}/api/v1/result/${uuid}/`, { headers: hdr(), signal: AbortSignal.timeout(10000) });
  if (r.status === 404) return { state: "pending" };
  if (r.status === 410) return { state: "error", error: "This scan was removed by urlscan.io." };
  if (!r.ok) { console.warn(`[urlscan] result failed: ${r.status}`); throw new Error("urlscan.io result temporarily unavailable."); }
  try { return { state: "done", report: parseUrlscan(await r.json()) }; }
  catch { return { state: "error", error: "urlscan.io returned an unsupported result format." }; }
}

export async function urlscanScreenshot(uuid: string): Promise<string | null> {
  const r = await fetch(`${BASE}/screenshots/${uuid}.png`, { headers: { "API-Key": key() }, signal: AbortSignal.timeout(10000) });
  if (!r.ok) return null;
  const buf = new Uint8Array(await r.arrayBuffer());
  if (buf.length > 3_000_000) return null;
  let bin = ""; for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return `data:image/png;base64,${btoa(bin)}`;
}
