/** Public network inputs. Fail closed on malformed or non-globally-routable addresses. */
export const isIPv4 = (s: string) => /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(s);
export function isIPv6(s: string): boolean {
  if (!s.includes(':') || /[^a-f\d:.]/i.test(s)) return false;
  try { return new URL(`https://[${s}]/`).hostname.startsWith('['); } catch { return false; }
}
export function isPrivate(ip: string): boolean {
  if (isIPv4(ip)) {
    const [a = 0, b = 0, c = 0] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127)
      || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99) || (b === 0 && c === 2)))
      || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113);
  }
  if (!isIPv6(ip)) return true;
  const first = Number.parseInt(ip.split(':')[0] ?? '', 16);
  // Public IPv6 is currently allocated in 2000::/3. Block mapped, special and documentation ranges.
  return !(first >= 0x2000 && first <= 0x3fff) || /^2001:0?(?:db8|0|2|10|20):/i.test(ip) || /^2002:/i.test(ip);
}
export function validatePublicUrl(raw: string): URL {
  let u: URL;
  try { u = new URL(/^[a-z][a-z\d+.-]*:/i.test(raw) ? raw : `https://${raw}`); }
  catch { throw new Error('Enter a valid HTTP or HTTPS URL.'); }
  if (!['https:', 'http:'].includes(u.protocol)) throw new Error('Only HTTP and HTTPS links are supported.');
  if (u.username || u.password) throw new Error('Links containing embedded credentials are blocked.');
  if (u.port && !['80', '443'].includes(u.port)) throw new Error('Only web ports 80 and 443 are supported.');
  const h = u.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (isIPv4(h) || isIPv6(h)) { if (isPrivate(h)) throw new Error('Private and reserved addresses are blocked.'); }
  else if (!/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}$/i.test(h) || /\.(local|internal|localhost|test|invalid|onion)$/i.test(h)) throw new Error('Enter a public domain name.');
  return u;
}
export const SCAN_CONFIGURATION_MESSAGE = 'Configuration Required: an isolated scanning service with verified target ownership, authentication, quotas and audit records is not connected.';
export const MAX_FILE_BYTES = 200 * 1024 * 1024;
