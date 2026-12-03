import { z } from 'zod';
import { validatePublicUrl } from './network-policy';

export const inspectionInput = z.object({
  url: z.string().min(3).max(2048),
  visibility: z.enum(['private', 'unlisted', 'public']).default('private'),
  consent: z.literal(true),
});
export function confidentialUrl(raw: string): boolean {
  try {
    const u = validatePublicUrl(raw);
    return Boolean(u.search || u.hash || /(?:token|secret|password|session|invite|reset|oauth|callback|[a-f\d]{32,})/i.test(u.pathname));
  } catch { return true; }
}
export function inspectionUrl(raw: string, visibility: 'private' | 'unlisted' | 'public'): URL {
  const u = validatePublicUrl(raw);
  if (visibility !== 'private' && confidentialUrl(raw)) throw new Error('URLs with query strings, fragments or confidential paths require private visibility.');
  return u;
}
