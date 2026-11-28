import { isIPv4 } from './network-policy';
type DohAnswer = { name: string; type: number; data: string; TTL: number };
export async function doh(name: string, type: 'A' | 'AAAA' | 'PTR' | 'CNAME' | 'MX' | 'TXT') {
  const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error('DNS lookup unavailable.');
  const j = await r.json() as { Answer?: DohAnswer[] };
  return j.Answer ?? [];
}
export async function resolveAll(host: string) {
  const [a, aaaa] = await Promise.all([doh(host, 'A'), doh(host, 'AAAA')]);
  return [...a.filter(x => x.type === 1), ...aaaa.filter(x => x.type === 28)].map(x => x.data);
}
export async function reverseDns(ip: string) {
  if (!isIPv4(ip)) return null;
  const ptr = await doh(ip.split('.').reverse().join('.') + '.in-addr.arpa', 'PTR');
  return ptr[0]?.data.replace(/\.$/, '') ?? null;
}
/** Atomic persistent quota. No raw address, target, file or password is stored. Fail closed. */
export async function requireQuota() {
  const { getRequestHeader } = await import('@tanstack/react-start/server');
  const { supabaseAdmin } = await import('@/integrations/supabase/client.server');
  const slot = Math.floor(Date.now() / 600000);
  const ip = getRequestHeader('cf-connecting-ip') ?? 'shared-preview';
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${slot}:${ip}`));
  const key = Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
  const expires = new Date((slot + 1) * 600000).toISOString();
  for (const [bucket, limit] of [[`global:${slot}`, 200], [`caller:${key}`, 20]] as const) {
    const { data, error } = await supabaseAdmin.rpc('consume_network_quota', { p_bucket: bucket, p_limit: limit, p_expiry: expires });
    if (error) throw new Error('Network tools are temporarily unavailable. Please retry.');
    if (!data) throw new Error('Request limit reached. Try again in ten minutes.');
  }
}
