import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { resolveAll, reverseDns, requireQuota } from "./network.server";
import { isIPv4, isIPv6, isPrivate, validatePublicUrl, SCAN_CONFIGURATION_MESSAGE } from "./network-policy";
import { getDomain } from "tldts";
import { gsbUrl, providerStatus, uhHost, uhPayload, uhUrl, vtDomain, vtFile, vtIp, vtUrl, worst, } from "./reputation.server";
import type { Rep } from "./reputation-types";

export type IpInfo = {
  ip: string; version: string; country: string | null; countryCode: string | null; region: string | null; city: string | null;
  latitude: number | null; longitude: number | null; timezone: string | null; isp: string | null; asn: string | null; asnOrg: string | null;
  org: string | null; reverseDns: string | null; connectionType: string | null; hosting: boolean | null; proxy: boolean | null;
  mobile: boolean | null; lookedUpAt: string; provider: string;
};
export type IpResult = { ok: true; query: string; resolved: string[]; results: IpInfo[] } | { ok: false; error: string };

async function lookupIp(ip: string): Promise<IpInfo> {
  const [a, b, rdns] = await Promise.all([
    fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: AbortSignal.timeout(6000) }).then((r) => r.json() as Promise<Record<string, unknown>>).catch(() => null),
    Promise.resolve(null as Record<string, unknown> | null),
    reverseDns(ip).catch(() => null),
  ]);
  const conn = (a?.["connection"] ?? {}) as Record<string, unknown>;
  const tz = (a?.["timezone"] ?? {}) as Record<string, unknown>;
  const ok = a?.["success"] === true;
  const okB = b?.["status"] === "success";
  const s = (v: unknown) => (typeof v === "string" && v ? v : null);
  const mobile = okB ? Boolean(b["mobile"]) : null;
  const hosting = okB ? Boolean(b["hosting"]) : null;
  return {
    ip, version: isIPv6(ip) ? "IPv6" : "IPv4",
    country: ok ? s(a["country"]) : null, countryCode: ok ? s(a["country_code"]) : null, region: ok ? s(a["region"]) : null, city: ok ? s(a["city"]) : null,
    latitude: ok && typeof a["latitude"] === "number" ? a["latitude"] : null, longitude: ok && typeof a["longitude"] === "number" ? a["longitude"] : null,
    timezone: s(tz["id"]), isp: s(conn["isp"]) ?? (okB ? s(b["isp"]) : null),
    asn: typeof conn["asn"] === "number" ? `AS${conn["asn"]}` : okB ? s(String(b["as"] ?? "").split(" ")[0]) : null,
    asnOrg: s(conn["org"]) ?? (okB ? s(b["asname"]) : null), org: okB ? s(b["org"]) : s(conn["org"]),
    reverseDns: rdns, connectionType: mobile ? "Cellular" : hosting ? "Hosting / Data centre" : mobile === false ? "Fixed broadband / Business" : null,
    hosting, proxy: okB ? Boolean(b["proxy"]) : null, mobile, lookedUpAt: new Date().toISOString(), provider: "ipwho.is (HTTPS) + Cloudflare DNS",
  };
}

export const ipLookup = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ query: z.string().max(253).optional() }).parse(d))
  .handler(async ({ data }): Promise<IpResult> => {
    try {
      await requireQuota();
      let q = data.query?.trim() ?? "";
      if (!q) {
        const { getRequestIP, getRequestHeader } = await import("@tanstack/react-start/server");
        q = getRequestHeader("cf-connecting-ip") ?? getRequestIP({ xForwardedFor: true }) ?? "";
        if (!q || isPrivate(q)) return { ok: false, error: "Public IP could not be detected. Enter it manually." };
      }
      if (isIPv4(q) || isIPv6(q)) {
        if (isPrivate(q)) return { ok: false, error: "That is a private or reserved address — it has no public location data." };
        return { ok: true, query: q, resolved: [q], results: [await lookupIp(q)] };
      }
      const host = q.replace(/^https?:\/\//, "").split("/")[0] ?? "";
      if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host)) return { ok: false, error: "Enter a valid IPv4, IPv6 address or domain name." };
      const ips = (await resolveAll(host)).filter(ip => !isPrivate(ip)).slice(0, 4);
      if (!ips.length) return { ok: false, error: `No DNS records found for ${host}.` };
      return { ok: true, query: host, resolved: ips, results: await Promise.all(ips.map(lookupIp)) };
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.message : "Lookup service unavailable. Please try again." };
    }
  });

export type UrlReport = {
  ok: true; input: string; finalUrl: string; domain: string; servingIps: string[]; redirects: { url: string; status: number }[];
  status: number | null; https: boolean; responseMs: number | null; inspection: string; contentType: string | null; server: string | null;
  headers: { name: string; present: boolean; value: string | null }[];
  rdap: { registrar: string | null; created: string | null; expires: string | null; ageDays: number | null } | null;
  flags: string[]; reputation: Rep[]; verdict: "No known threats detected" | "Suspicious" | "Known malicious" | "Unknown"; riskScore: number; checkedAt: string;
} | { ok: false; error: string };

const SEC_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"];
const SUS_TLD = ["zip", "mov", "xyz", "top", "click", "gq", "tk", "ml", "cf", "ga", "work", "rest", "cam", "country", "garden", "loan", "monster"];

export const urlScan = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ url: z.string().min(3).max(2048) }).parse(d))
  .handler(async ({ data }): Promise<UrlReport> => {
    let u: URL;
    try { u = validatePublicUrl(data.url.trim()); await requireQuota(); }
    catch (e) { return { ok: false, error: e instanceof Error ? e.message : "Invalid URL" }; }
    const flags: string[] = [];
    const host = u.hostname;
    if (isIPv4(host)) flags.push("Uses a raw IP address instead of a domain");
    if (host.startsWith("xn--") || host.includes(".xn--")) flags.push("Punycode domain (possible look-alike characters)");
    if (u.href.includes("@")) flags.push("Contains '@' which can hide the real destination");
    if (host.split(".").length > 4) flags.push("Unusually many subdomains");
    if (host.split("-").length > 4) flags.push("Many hyphens in domain");
    if (SUS_TLD.includes(host.split(".").pop() ?? "")) flags.push(`Top-level domain .${host.split(".").pop()} is frequently abused`);
    if (/(login|verify|secure|account|update|wallet|bank|signin|paypal|free-?gift)/i.test(host)) flags.push("Domain contains phishing-style keywords");
    if (u.href.length > 150) flags.push("Very long URL");

    const ips = await resolveAll(host).catch(() => [] as string[]);
    if (!isIPv4(host) && !ips.length) return { ok: false, error: `The domain ${host} does not resolve in DNS.` };
    if ((isIPv4(host) ? [host] : ips).some(isPrivate)) return { ok: false, error: "Private or internal network addresses cannot be checked." };

    // Do not fetch an arbitrary destination from the shared app server: DNS checks
    // alone cannot stop rebinding. Remote HTTP/TLS inspection needs an isolated,
    // pinned-DNS inspection service. DNS/RDAP/reputation remain genuinely available.
    const final = u;
    const redirects: { url: string; status: number }[] = [];
    const responseMs = null;
    const inspection = "Live HTTP, redirect, TLS and resource inspection runs through urlscan.io below, after your consent.";
    if (u.protocol !== "https:") flags.push("The supplied URL uses HTTP, not HTTPS");
    const headers: { name: string; present: boolean; value: string | null }[] = [];
    const base = getDomain(final.hostname) ?? final.hostname;
    let rdap: Extract<UrlReport, { ok: true }>["rdap"] = null;
    try {
      const tld = base.split(".").pop();
      const rdapUrl = tld === "com" || tld === "net" ? `https://rdap.verisign.com/${tld}/v1/domain/${base}` : `https://rdap.org/domain/${base}`;
      const r = await fetch(rdapUrl, { signal: AbortSignal.timeout(6000) });
      if (r.ok) {
        const j = (await r.json()) as { events?: { eventAction: string; eventDate: string }[]; entities?: { roles?: string[]; vcardArray?: [string, [string, unknown, string, string][]] }[] };
        const ev = (a: string) => j.events?.find((e) => e.eventAction === a)?.eventDate ?? null;
        const reg = j.entities?.find((e) => e.roles?.includes("registrar"));
        const fn = reg?.vcardArray?.[1]?.find((v) => v[0] === "fn")?.[3] ?? null;
        const created = ev("registration");
        const ageDays = created ? Math.floor((Date.now() - Date.parse(created)) / 86400000) : null;
        rdap = { registrar: fn, created, expires: ev("expiration"), ageDays };
        if (ageDays !== null && ageDays < 90) flags.push(`Domain registered only ${ageDays} days ago`);
      }
    } catch { /* RDAP optional */ }

    const [vt, gsb, uh, uhH] = await Promise.all([vtUrl(final.href), gsbUrl(final.href), uhUrl(final.href), uhHost(final.hostname)]);
    const reputation: Rep[] = [vt, gsb, uh, { ...uhH, source: "URLhaus host history" }] as Rep[];
    const level = worst(reputation);
    const malicious = level === "malicious";
    const missing = headers.filter((h) => !h.present).length;
    const riskScore = Math.min(100, flags.length * 15 + missing * 3 + (malicious ? 60 : 0));
    const verdict = malicious ? "Known malicious" : level === "suspicious" || riskScore >= 40 ? "Suspicious" : level === "clean" ? "No known threats detected" : "Unknown";
    return {
      ok: true, input: data.url, finalUrl: final.href, domain: final.hostname, servingIps: final.hostname === host ? ips : await resolveAll(final.hostname).catch(() => []),
      redirects, status: null, inspection, https: final.protocol === "https:", responseMs, contentType: null, server: null,
      headers, rdap, flags, reputation, verdict, riskScore, checkedAt: new Date().toISOString(),
    };
  });

export const PORTS: Record<number, { service: string; advisory: string }> = {
  21: { service: "FTP", advisory: "Unencrypted file transfer; prefer SFTP/FTPS." },
  22: { service: "SSH", advisory: "Use key-based auth and disable password logins." },
  23: { service: "Telnet", advisory: "Insecure plaintext protocol — should be closed." },
  25: { service: "SMTP", advisory: "Ensure it is not an open relay." },
  53: { service: "DNS", advisory: "Restrict recursion to trusted clients." },
  80: { service: "HTTP", advisory: "Redirect to HTTPS." },
  110: { service: "POP3", advisory: "Plaintext mail; prefer POP3S (995)." },
  143: { service: "IMAP", advisory: "Plaintext mail; prefer IMAPS (993)." },
  443: { service: "HTTPS", advisory: "Keep TLS configuration up to date." },
  445: { service: "SMB", advisory: "Should never be exposed to the internet." },
  3306: { service: "MySQL", advisory: "Databases should not be publicly reachable." },
  3389: { service: "RDP", advisory: "Frequent ransomware entry point; restrict or use VPN." },
  8080: { service: "HTTP-Alt", advisory: "Often a dev/admin server; verify it is intended." },
};

export type PortRow = { port: number; protocol: "TCP"; state: "open" | "closed" | "filtered"; service: string; ms: number; advisory: string };
export const portScan = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ host: z.string().min(1).max(253), ports: z.array(z.number().int().min(1).max(65535)).min(1).max(13), timeoutMs: z.number().int().min(500).max(5000), consent: z.literal(true) }).parse(d))
  .handler(async ({ data }): Promise<{ ok: true; host: string; ip: string; rows: PortRow[]; scannedAt: string } | { ok: false; error: string }> => {
    return { ok: false, error: SCAN_CONFIGURATION_MESSAGE };
  });

export const hashReputation = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ sha256: z.string().regex(/^[a-f0-9]{64}$/i) }).parse(d))
  .handler(async ({ data }): Promise<{ status: "malicious" | "suspicious" | "clean" | "unknown" | "unconfigured"; detail: string; sources: Rep[] }> => {
    if (!process.env["VIRUSTOTAL_API_KEY"] && !process.env["URLHAUS_AUTH_KEY"]) return { status: "unconfigured", detail: "Hash reputation lookup not configured", sources: [] };
    try { await requireQuota(); } catch (e) { return { status: "unknown", detail: e instanceof Error ? e.message : "Reputation lookup unavailable", sources: [] }; }
    const sha = data.sha256.toLowerCase();
    const sources = await Promise.all([vtFile(sha), uhPayload(sha)]);
    const level = worst(sources);
    const lead = sources.find((s) => s.level === level) ?? sources[0]!;
    return { status: level, detail: `${lead.source}: ${lead.verdict}`, sources };
  });

export const ipReputation = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ target: z.string().min(1).max(253) }).parse(d))
  .handler(async ({ data }): Promise<{ ok: true; target: string; level: Rep["level"]; sources: Rep[] } | { ok: false; error: string }> => {
    const target = data.target.trim().toLowerCase();
    const ip = isIPv4(target) || isIPv6(target);
    if (ip ? isPrivate(target) : !/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}$/.test(target)) return { ok: false, error: "Enter a public IP address or domain." };
    try { await requireQuota(); } catch (e) { return { ok: false, error: e instanceof Error ? e.message : "Unavailable" }; }
    const sources = await Promise.all([ip ? vtIp(target) : vtDomain(target), uhHost(target)]);
    return { ok: true, target, level: worst(sources), sources };
  });

export const threatProviderStatus = createServerFn({ method: "GET" }).handler(async () => providerStatus());

const uuidSchema = z.string().regex(/^[0-9a-f-]{36}$/i);
export const urlscanStart = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ url: z.string().min(3).max(2048), visibility: z.enum(["private", "unlisted", "public"]), consent: z.literal(true) }).parse(d))
  .handler(async ({ data }): Promise<{ ok: true; uuid: string } | { ok: false; error: string }> => {
    if (!process.env["URLSCAN_API_KEY"]) return { ok: false, error: "urlscan.io is not configured." };
    let u: URL;
    try { u = validatePublicUrl(data.url.trim()); await requireQuota(); } catch (e) { return { ok: false, error: e instanceof Error ? e.message : "Invalid URL" }; }
    const ips = await resolveAll(u.hostname).catch(() => [] as string[]);
    if (!isIPv4(u.hostname) && !ips.length) return { ok: false, error: `The domain ${u.hostname} does not resolve in DNS.` };
    if ((isIPv4(u.hostname) ? [u.hostname] : ips).some(isPrivate)) return { ok: false, error: "Private or internal network addresses cannot be submitted." };
    const { urlscanSubmit } = await import("./urlscan.server");
    return urlscanSubmit(u.href, data.visibility).catch(() => ({ ok: false as const, error: "urlscan.io is unavailable. Try again later." }));
  });

export const urlscanPoll = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ uuid: uuidSchema }).parse(d))
  .handler(async ({ data }) => {
    const { urlscanResult } = await import("./urlscan.server");
    return urlscanResult(data.uuid).catch(() => ({ state: "error" as const, error: "urlscan.io result unavailable." }));
  });

export const urlscanShot = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ uuid: uuidSchema }).parse(d))
  .handler(async ({ data }) => {
    const { urlscanScreenshot } = await import("./urlscan.server");
    return { image: await urlscanScreenshot(data.uuid).catch(() => null) };
  });
