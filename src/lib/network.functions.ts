import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { doh, isIPv4, isIPv6, isPrivate, resolveAll, reverseDns, tcpProbe } from "./network.server";

export type IpInfo = {
  ip: string; version: string; country: string | null; countryCode: string | null; region: string | null; city: string | null;
  latitude: number | null; longitude: number | null; timezone: string | null; isp: string | null; asn: string | null; asnOrg: string | null;
  org: string | null; reverseDns: string | null; connectionType: string | null; hosting: boolean | null; proxy: boolean | null;
  mobile: boolean | null; lookedUpAt: string; provider: string;
};
export type IpResult = { ok: true; query: string; resolved: string[]; results: IpInfo[] } | { ok: false; error: string };

async function lookupIp(ip: string): Promise<IpInfo> {
  const [a, b, rdns] = await Promise.all([
    fetch(`https://ipwho.is/${ip}`).then((r) => r.json() as Promise<Record<string, unknown>>).catch(() => null),
    fetch(`http://ip-api.com/json/${ip}?fields=status,proxy,hosting,mobile,isp,org,as,asname`).then((r) => r.json() as Promise<Record<string, unknown>>).catch(() => null),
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
    hosting, proxy: okB ? Boolean(b["proxy"]) : null, mobile, lookedUpAt: new Date().toISOString(), provider: "ipwho.is + ip-api.com + Cloudflare DNS",
  };
}

export const ipLookup = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ query: z.string().max(253).optional() }).parse(d))
  .handler(async ({ data }): Promise<IpResult> => {
    try {
      let q = data.query?.trim() ?? "";
      if (!q) {
        const { getRequestIP, getRequestHeader } = await import("@tanstack/react-start/server");
        q = getRequestHeader("cf-connecting-ip") ?? getRequestIP({ xForwardedFor: true }) ?? "";
        if (!q || isPrivate(q)) {
          const r = (await fetch("https://api.ipify.org?format=json").then((x) => x.json())) as { ip: string };
          q = r.ip;
        }
      }
      if (isIPv4(q) || isIPv6(q)) {
        if (isPrivate(q)) return { ok: false, error: "That is a private or reserved address — it has no public location data." };
        return { ok: true, query: q, resolved: [q], results: [await lookupIp(q)] };
      }
      const host = q.replace(/^https?:\/\//, "").split("/")[0] ?? "";
      if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host)) return { ok: false, error: "Enter a valid IPv4, IPv6 address or domain name." };
      const ips = (await resolveAll(host)).slice(0, 4);
      if (!ips.length) return { ok: false, error: `No DNS records found for ${host}.` };
      return { ok: true, query: host, resolved: ips, results: await Promise.all(ips.map(lookupIp)) };
    } catch (e) {
      console.error(e);
      return { ok: false, error: "Lookup service unavailable. Please try again." };
    }
  });

export type UrlReport = {
  ok: true; input: string; finalUrl: string; domain: string; servingIps: string[]; redirects: { url: string; status: number }[];
  status: number; https: boolean; responseMs: number; contentType: string | null; server: string | null;
  headers: { name: string; present: boolean; value: string | null }[];
  rdap: { registrar: string | null; created: string | null; expires: string | null; ageDays: number | null } | null;
  flags: string[]; reputation: { source: string; verdict: string }[]; verdict: "No known threats detected" | "Suspicious" | "Known malicious" | "Unknown"; riskScore: number; checkedAt: string;
} | { ok: false; error: string };

const SEC_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"];
const SUS_TLD = ["zip", "mov", "xyz", "top", "click", "gq", "tk", "ml", "cf", "ga", "work", "rest", "cam", "country", "garden", "loan", "monster"];

export const urlScan = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ url: z.string().min(3).max(2048) }).parse(d))
  .handler(async ({ data }): Promise<UrlReport> => {
    let u: URL;
    try { u = new URL(/^https?:\/\//i.test(data.url) ? data.url : `https://${data.url}`); } catch { return { ok: false, error: "That is not a valid URL." }; }
    if (!["http:", "https:"].includes(u.protocol)) return { ok: false, error: "Only http and https URLs can be checked." };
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

    const redirects: { url: string; status: number }[] = [];
    let cur = u.href, res: Response | null = null;
    const t0 = Date.now();
    try {
      for (let i = 0; i < 8; i++) {
        res = await fetch(cur, { redirect: "manual", headers: { "user-agent": "Mozilla/5.0 (APEX SENTINEL URL Detector)" }, signal: AbortSignal.timeout(10000) });
        if (res.status >= 300 && res.status < 400 && res.headers.get("location")) {
          redirects.push({ url: cur, status: res.status });
          cur = new URL(res.headers.get("location")!, cur).href;
          continue;
        }
        break;
      }
    } catch (e) {
      return { ok: false, error: `Could not reach the site: ${e instanceof Error ? e.message : "connection failed"}` };
    }
    const responseMs = Date.now() - t0;
    if (!res) return { ok: false, error: "No response from site." };
    res.body?.cancel().catch(() => {});
    const final = new URL(cur);
    if (final.hostname !== host) flags.push(`Redirects to a different domain (${final.hostname})`);
    if (final.protocol !== "https:") flags.push("Final page is not served over HTTPS");
    const headers = SEC_HEADERS.map((n) => ({ name: n, present: res!.headers.has(n), value: res!.headers.get(n) }));

    const base = final.hostname.split(".").slice(-2).join(".");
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

    const reputation: { source: string; verdict: string }[] = [];
    let malicious = false;
    const abuseKey = process.env["ABUSECH_API_KEY"];
    if (abuseKey) {
      try {
        const r = await fetch("https://urlhaus-api.abuse.ch/v1/url/", { method: "POST", headers: { "Auth-Key": abuseKey }, body: new URLSearchParams({ url: final.href }), signal: AbortSignal.timeout(6000) });
        const j = (await r.json()) as { query_status?: string; threat?: string };
        if (j.query_status === "ok") { malicious = true; reputation.push({ source: "URLhaus (abuse.ch)", verdict: `Listed: ${j.threat ?? "malware"}` }); }
        else if (j.query_status === "no_results") reputation.push({ source: "URLhaus (abuse.ch)", verdict: "Not listed" });
        else reputation.push({ source: "URLhaus (abuse.ch)", verdict: "Lookup unavailable" });
      } catch { reputation.push({ source: "URLhaus (abuse.ch)", verdict: "Lookup unavailable" }); }
    }
    const vtKey = process.env["VIRUSTOTAL_API_KEY"];
    if (vtKey) {
      try {
        const id = btoa(final.href).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
        const r = await fetch(`https://www.virustotal.com/api/v3/urls/${id}`, { headers: { "x-apikey": vtKey } });
        if (r.ok) {
          const j = (await r.json()) as { data?: { attributes?: { last_analysis_stats?: { malicious: number; suspicious: number } } } };
          const st = j.data?.attributes?.last_analysis_stats;
          if (st) { reputation.push({ source: "VirusTotal", verdict: `${st.malicious} malicious, ${st.suspicious} suspicious engines` }); if (st.malicious > 1) malicious = true; }
        } else reputation.push({ source: "VirusTotal", verdict: "Not previously scanned" });
      } catch { reputation.push({ source: "VirusTotal", verdict: "Lookup unavailable" }); }
    }
    if (!reputation.length) reputation.push({ source: "Threat reputation feeds", verdict: "Not configured — add VirusTotal or abuse.ch API key for phishing/malware lookups" });
    const missing = headers.filter((h) => !h.present).length;
    const riskScore = Math.min(100, flags.length * 15 + missing * 3 + (malicious ? 60 : 0));
    const verdict = malicious ? "Known malicious" : riskScore >= 40 ? "Suspicious" : reputation.some((r) => r.verdict === "Not listed" || (r.source === "VirusTotal" && r.verdict.includes("engines"))) ? "No known threats detected" : "Unknown";
    return {
      ok: true, input: data.url, finalUrl: final.href, domain: final.hostname, servingIps: final.hostname === host ? ips : await resolveAll(final.hostname).catch(() => []),
      redirects, status: res.status, https: final.protocol === "https:", responseMs, contentType: res.headers.get("content-type"), server: res.headers.get("server"),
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
    const host = data.host.trim().replace(/^https?:\/\//, "").split("/")[0] ?? "";
    let ip = host;
    if (!isIPv4(host) && !isIPv6(host)) {
      const a = await doh(host, "A");
      ip = a.find((x) => x.type === 1)?.data ?? "";
      if (!ip) return { ok: false, error: `Could not resolve ${host}.` };
    }
    if (isPrivate(ip)) return { ok: false, error: "Scanning private, loopback or reserved addresses is blocked." };
    const rows = await Promise.all(data.ports.map(async (port) => {
      const r = await tcpProbe(ip, port, data.timeoutMs);
      return { port, protocol: "TCP" as const, state: r.state, service: PORTS[port]?.service ?? "Unknown", ms: r.ms, advisory: r.state === "open" ? (PORTS[port]?.advisory ?? "Verify this service is intended to be public.") : "—" };
    }));
    return { ok: true, host, ip, rows, scannedAt: new Date().toISOString() };
  });

export const hashReputation = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ sha256: z.string().regex(/^[a-f0-9]{64}$/i) }).parse(d))
  .handler(async ({ data }): Promise<{ status: "malicious" | "clean" | "unknown" | "unconfigured"; detail: string }> => {
    const vt = process.env["VIRUSTOTAL_API_KEY"];
    const ab = process.env["ABUSECH_API_KEY"];
    if (!vt && !ab) return { status: "unconfigured", detail: "Hash reputation lookup not configured" };
    try {
      if (vt) {
        const r = await fetch(`https://www.virustotal.com/api/v3/files/${data.sha256}`, { headers: { "x-apikey": vt }, signal: AbortSignal.timeout(8000) });
        if (r.status === 404) return { status: "unknown", detail: "VirusTotal has never seen this file" };
        if (r.ok) {
          const j = (await r.json()) as { data?: { attributes?: { last_analysis_stats?: { malicious: number; suspicious: number; harmless: number; undetected: number } } } };
          const st = j.data?.attributes?.last_analysis_stats;
          if (st) return { status: st.malicious > 0 ? "malicious" : "clean", detail: `VirusTotal: ${st.malicious} malicious, ${st.suspicious} suspicious of ${st.malicious + st.suspicious + st.harmless + st.undetected} engines` };
        }
      }
      if (ab) {
        const r = await fetch("https://mb-api.abuse.ch/api/v1/", { method: "POST", headers: { "Auth-Key": ab }, body: new URLSearchParams({ query: "get_info", hash: data.sha256 }), signal: AbortSignal.timeout(8000) });
        const j = (await r.json()) as { query_status?: string; data?: { signature?: string }[] };
        if (j.query_status === "ok") return { status: "malicious", detail: `MalwareBazaar: ${j.data?.[0]?.signature ?? "known malware sample"}` };
        if (j.query_status === "hash_not_found") return { status: "unknown", detail: "Not found in MalwareBazaar" };
      }
    } catch { /* fall through */ }
    return { status: "unknown", detail: "Reputation lookup unavailable" };
  });
