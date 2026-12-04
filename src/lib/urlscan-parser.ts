import { z } from 'zod';
import type { UrlscanReport } from './urlscan-types';
const responseSchema = z.object({ url: z.string().optional(), status: z.number().optional(), headers: z.record(z.string(), z.string()).optional() });
const requestSchema = z.object({
  request: z.object({ url: z.string().optional() }).optional(),
  type: z.string().optional(), primaryRequest: z.boolean().optional(),
  redirectResponse: responseSchema.optional(),
});
const transactionSchema = z.object({
  request: requestSchema.optional(),
  requests: z.array(requestSchema).optional(),
  response: z.object({ response: responseSchema.optional(), type: z.string().optional() }).optional(),
});
const providerSchema = z.object({
  task: z.object({ uuid: z.string(), time: z.string(), visibility: z.string() }),
  page: z.object({
    url: z.string(), domain: z.string(), ip: z.string().optional(), country: z.string().optional(), asn: z.string().optional(), asnname: z.string().optional(),
    server: z.string().optional(), status: z.union([z.string(),z.number()]).optional(), title: z.string().optional(), mimeType: z.string().optional(),
    tlsIssuer: z.string().optional(), tlsValidDays: z.number().optional(), domainAgeDays: z.number().optional(),
  }),
  data: z.object({ requests: z.array(transactionSchema).optional() }).optional(),
  lists: z.object({ domains: z.array(z.string()).optional(), ips: z.array(z.string()).optional(), countries: z.array(z.string()).optional(), certificates: z.array(z.unknown()).optional() }).optional(),
  verdicts: z.object({ overall: z.object({ malicious: z.boolean().optional(), hasVerdicts: z.boolean().optional(), score: z.number().optional(), categories: z.array(z.string()).optional(), brands: z.array(z.union([z.string(),z.object({ name: z.string().optional() })])).optional() }).optional() }).optional(),
});
const SEC = ['strict-transport-security','content-security-policy','x-frame-options','x-content-type-options','referrer-policy','permissions-policy'];
export function parseUrlscan(raw: unknown): UrlscanReport {
  const j = providerSchema.parse(raw), p = j.page, requests = j.data?.requests ?? [];
  const main = requests.find(x => x.request?.primaryRequest && x.response?.response?.url === p.url)
    ?? requests.find(x => x.request?.type === 'Document' && x.response?.response?.url === p.url);
  const redirects = (main?.requests ?? []).flatMap(x => x.redirectResponse?.url && x.redirectResponse.status != null ? [{ url:x.redirectResponse.url,status:x.redirectResponse.status }] : []);
  // Some result versions expose redirects as separate primary Document transactions.
  if (!redirects.length) for (const x of requests) {
    const rr = x.request?.redirectResponse;
    if (x.request?.type === 'Document' && rr?.url && rr.status != null) redirects.push({url:rr.url,status:rr.status});
  }
  const h = main?.response?.response?.headers;
  const headers = new Map(Object.entries(h ?? {}).map(([k,v])=>[k.toLowerCase(),v]));
  const v = j.verdicts?.overall, l = j.lists;
  return {
    uuid:j.task.uuid, visibility:j.task.visibility, scannedAt:j.task.time, reportUrl:`https://urlscan.io/result/${j.task.uuid}/`,
    page:{ url:p.url,domain:p.domain,ip:p.ip||null,country:p.country||null,asn:p.asn ? `${p.asn} — ${p.asnname ?? ''}` : null,server:p.server??null,status:p.status!=null?String(p.status):null,title:p.title??null,mimeType:p.mimeType??null,tlsIssuer:p.tlsIssuer??null,tlsValidDays:p.tlsValidDays??null,domainAgeDays:p.domainAgeDays??null },
    redirectsInspected:Boolean(main), headersInspected:Boolean(h), redirects,
    headers:h ? SEC.map(name=>({name,present:headers.has(name),value:headers.get(name)??null})) : [],
    verdict:{malicious:v?.hasVerdicts===false?null:v?.malicious??null, score:v?.score??null,categories:v?.categories??[],brands:(v?.brands??[]).flatMap(b=>typeof b==='string'?[b]:b.name?[b.name]:[])},
    stats:{ requests:j.data?.requests?.length??null,domains:l?.domains?.length??null,ips:l?.ips?.length??null,countries:l?.countries?.length??null,certificates:l?.certificates?.length??null },
    domains:(l?.domains??[]).slice(0,50),ips:(l?.ips??[]).slice(0,50),resources:requests.slice(0,100).map(x=>({url:x.request?.request?.url??'',type:x.request?.type??'',status:x.response?.response?.status??null})),
  };
}
