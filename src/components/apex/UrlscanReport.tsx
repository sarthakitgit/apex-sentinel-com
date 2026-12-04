import {useQuery} from '@tanstack/react-query';
import {useServerFn} from '@tanstack/react-start';
import {Check,X} from 'lucide-react';
import {KV,Pill,ResultActions,toText} from './ui';
import {urlscanShot} from '@/lib/scans.functions';
import type {UrlscanReport} from '@/lib/urlscan-types';
import {useApexAuth} from './Auth';

export function UrlscanReportView({report:done,id}:{report:UrlscanReport;id:string}) {
  const shot=useServerFn(urlscanShot),{userId}=useApexAuth();
  const img=useQuery({queryKey:['urlscan-shot',userId,id],enabled:!!userId,queryFn:()=>shot({data:{id}}),staleTime:300000,retry:1});
  const p=done.page;
  const rows:[string,string|number|null][]=[['Final URL',p.url],['Page title',p.title],['HTTP status',p.status],['Content type',p.mimeType],['Server',p.server],['IP address',p.ip],['ASN',p.asn],['Country',p.country],['TLS issuer',p.tlsIssuer],['TLS validity',p.tlsValidDays!=null?`${p.tlsValidDays} days`:null],['Domain age',p.domainAgeDays!=null?`${p.domainAgeDays} days`:null],['Requests',done.stats.requests],['Domains contacted',done.stats.domains],['IPs contacted',done.stats.ips],['Certificates',done.stats.certificates],['Visibility',done.visibility],['Scanned',new Date(done.scannedAt).toLocaleString()]];
  return <div className="space-y-4">
    <div className="flex flex-wrap items-center gap-2">
      <Pill t={done.verdict.malicious===true?'critical':done.verdict.malicious===false?'success':'neutral'}>{done.verdict.malicious===true?'urlscan.io verdict: malicious':done.verdict.malicious===false?'urlscan.io: no malicious verdict':'urlscan.io verdict unavailable'}</Pill>
      {done.verdict.categories.map(c=><Pill key={c} t="warning">{c}</Pill>)}
      {done.verdict.brands.map(b=><Pill key={b} t="warning">Targets brand: {b}</Pill>)}
      <a href={done.reportUrl} target="_blank" rel="noreferrer noopener" className="text-sm font-medium text-primary underline">Full report on urlscan.io</a>
    </div>
    <p className="text-xs text-muted-foreground">A negative verdict is not a guarantee of safety. This is one observation at the time of the scan.</p>
    {img.isPending?<p className="text-sm text-muted-foreground">Loading screenshot…</p>:img.data?.image?<img src={img.data.image} alt={`Screenshot of ${p.domain}`} width={1280} height={1024} className="w-full rounded-lg border"/>:<p className="text-sm text-muted-foreground">Screenshot not available.</p>}
    <KV rows={rows}/>
    <div><h3 className="mb-1 font-bold text-sm">Redirect chain</h3>{!done.redirectsInspected?<p className="text-sm text-muted-foreground">Redirect information unavailable.</p>:done.redirects.length?<ol className="space-y-1 text-sm">{done.redirects.map((r,i)=><li key={i} className="break-all"><Pill t="neutral">{r.status}</Pill> {r.url}</li>)}<li className="break-all"><Pill t="success">{p.status}</Pill> {p.url}</li></ol>:<p className="text-sm text-muted-foreground">No redirects observed.</p>}</div>
    <div><h3 className="mb-1 font-bold text-sm">Security headers (observed)</h3>{!done.headersInspected?<p className="text-sm text-muted-foreground">Response headers unavailable.</p>:<ul className="divide-y text-sm">{done.headers.map(h=><li key={h.name} className="flex items-center justify-between gap-3 py-2"><span className="min-w-0 break-all font-mono">{h.name}</span>{h.present?<Check className="h-4 w-4 shrink-0 text-success" aria-label="present"/>:<X className="h-4 w-4 shrink-0 text-destructive" aria-label="missing"/>}</li>)}</ul>}</div>
    {done.stats.requests != null ? <details className="text-sm"><summary className="cursor-pointer font-bold">Observed resources ({done.resources.length})</summary><ul className="mt-2 max-h-80 space-y-1 overflow-auto">{done.resources.map((r,i)=><li key={i} className="break-all font-mono text-xs">{r.status??'—'} · {r.type||'other'} · {r.url}</li>)}</ul></details> : <p className="text-sm text-muted-foreground">Resource observations unavailable.</p>}
    <details className="text-sm"><summary className="cursor-pointer font-bold">Domains contacted ({done.domains.length})</summary><p className="mt-2 break-all font-mono text-xs">{done.domains.join(', ')}</p></details>
    <ResultActions tool="url" title={`urlscan.io ${p.domain}`} data={done} text={toText(rows)}/>
  </div>;
}
