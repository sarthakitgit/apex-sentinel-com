type DohAnswer = { name: string; type: number; data: string; TTL: number };

export async function doh(name: string, type: "A" | "AAAA" | "PTR" | "CNAME" | "MX" | "TXT") {
  const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: "application/dns-json" } });
  if (!r.ok) return [] as DohAnswer[];
  const j = (await r.json()) as { Answer?: DohAnswer[] };
  return j.Answer ?? [];
}

export async function resolveAll(host: string) {
  const [a, aaaa] = await Promise.all([doh(host, "A"), doh(host, "AAAA")]);
  return [...a.filter((x) => x.type === 1), ...aaaa.filter((x) => x.type === 28)].map((x) => x.data);
}

export const isIPv4 = (s: string) => /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(s);
export const isIPv6 = (s: string) => s.includes(":") && /^[0-9a-f:.]+$/i.test(s);

export function isPrivate(ip: string) {
  if (isIPv4(ip)) {
    const [a = 0, b = 0] = ip.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const l = ip.toLowerCase();
  return l === "::1" || l === "::" || l.startsWith("fc") || l.startsWith("fd") || l.startsWith("fe80") || l.startsWith("::ffff:");
}

export async function reverseDns(ip: string) {
  if (!isIPv4(ip)) return null;
  const ptr = await doh(ip.split(".").reverse().join(".") + ".in-addr.arpa", "PTR");
  return ptr[0]?.data.replace(/\.$/, "") ?? null;
}

export async function tcpProbe(host: string, port: number, timeoutMs: number): Promise<{ state: "open" | "closed" | "filtered"; ms: number }> {
  const start = Date.now();
  const timeout = new Promise<"timeout">((r) => setTimeout(() => r("timeout"), timeoutMs));
  try {
    const modName = "cloudflare:sockets";
    const mod = (await import(/* @vite-ignore */ modName)) as { connect: (a: { hostname: string; port: number }) => { opened: Promise<unknown>; close: () => Promise<void> } };
    const sock = mod.connect({ hostname: host, port });
    const res = await Promise.race([sock.opened.then(() => "open" as const, () => "closed" as const), timeout]);
    sock.close().catch(() => {});
    return { state: res === "timeout" ? "filtered" : res, ms: Date.now() - start };
  } catch {
    // Local dev server (Node) fallback
    const net = await import("node:net");
    return new Promise((resolve) => {
      const s = net.createConnection({ host, port });
      const done = (state: "open" | "closed" | "filtered") => { s.destroy(); resolve({ state, ms: Date.now() - start }); };
      s.setTimeout(timeoutMs, () => done("filtered"));
      s.once("connect", () => done("open"));
      s.once("error", (e: NodeJS.ErrnoException) => done(e.code === "ECONNREFUSED" ? "closed" : "filtered"));
    });
  }
}
