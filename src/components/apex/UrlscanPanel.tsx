import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {useServerFn} from '@tanstack/react-start';
import {LoaderCircle,Radar} from 'lucide-react';
import {useEffect,useRef,useState} from 'react';
import {Button} from '@/components/ui/button';
import {Checkbox} from '@/components/ui/checkbox';
import {Select,SelectContent,SelectItem,SelectTrigger,SelectValue} from '@/components/ui/select';
import {Panel} from './ui';
import {logEvent} from '@/lib/apex-store';
import {urlscanPoll,urlscanStart} from '@/lib/scans.functions';
import {confidentialUrl} from '@/lib/urlscan-policy';
import {useApexAuth,SignInControls} from './Auth';
import {UrlscanReportView} from './UrlscanReport';

type Vis='private'|'unlisted'|'public';
const VIS:Record<Vis,string>={private:"Private — app's urlscan.io account only",unlisted:'Unlisted — also visible to vetted researchers',public:'Public — anyone can find this scan'};
export function UrlscanPanel({url}:{url:string}) {
  const start=useServerFn(urlscanStart),poll=useServerFn(urlscanPoll),qc=useQueryClient();
  const {userId,loading}=useApexAuth();
  const [consent,setConsent]=useState(false),[vis,setVis]=useState<Vis>('private'),[id,setId]=useState<string|null>(null);
  const polls=useRef(0),logged=useRef<string|null>(null);
  const confidential=confidentialUrl(url);
  useEffect(()=>{setConsent(false);setId(null);if(confidentialUrl(url))setVis('private');},[url,userId]);
  const submit=useMutation({
    mutationFn:()=>start({data:{url,visibility:vis,consent:true}}),
    onSuccess:r=>{if(r.ok){polls.current=0;setId(r.id);logEvent('info','urlscan.io','Authorised website submitted with '+vis+' visibility.');}else logEvent('warning','urlscan.io',r.error);void qc.invalidateQueries({queryKey:['scan-history']});},
  });
  const res=useQuery({queryKey:['urlscan',userId,id],enabled:!!id&&!!userId,queryFn:()=>{
    if(!id)throw new Error('No inspection selected.');polls.current++;return poll({data:{id}});
  },retry:1,refetchInterval:q=>q.state.data?.state==='pending'&&polls.current<40?5000:false});
  const done=res.data?.state==='done'?res.data.report:null;
  useEffect(()=>{if(done&&logged.current!==done.uuid){logged.current=done.uuid;logEvent(done.verdict.malicious?'critical':'info','urlscan.io',`${done.verdict.malicious?'Malicious verdict':'Scan complete'}: ${done.page.domain}`);void qc.invalidateQueries({queryKey:['scan-history']});}},[done,qc]);
  const pending=id&&!done&&res.data?.state!=='error'&&!res.isError;
  return <Panel title="Website inspection (urlscan.io)">
    {loading?<p className="text-sm text-muted-foreground">Checking sign-in…</p>:!userId?<div className="space-y-3"><p className="text-sm text-muted-foreground">Sign in to submit authorised website inspections and keep their history private.</p><SignInControls/></div>:!id?<div className="space-y-3 text-sm">
      <p className="text-muted-foreground">The exact URL and loaded content will be sent to urlscan.io. Private scans remain visible to the provider and this app's urlscan.io account; never submit passwords or access tokens.</p>
      <label className="block font-medium">Scan visibility</label>
      <Select value={vis} onValueChange={v=>{if(v==='private'||v==='unlisted'||v==='public'){setVis(v);setConsent(false);}}}><SelectTrigger aria-label="Scan visibility" className="w-full"><SelectValue/></SelectTrigger><SelectContent>{(['private','unlisted','public'] as const).map(v=><SelectItem key={v} value={v} disabled={confidential&&v!=='private'}>{VIS[v]}</SelectItem>)}</SelectContent></Select>
      {confidential&&<p className="text-warning">Query strings, fragments and confidential paths are restricted to private visibility.</p>}
      {vis!=='private'&&<p className="text-warning">This scan may be visible to others. Never use {vis} visibility for confidential links.</p>}
      <label className="flex items-start gap-2"><Checkbox checked={consent} onCheckedChange={v=>setConsent(v===true)} aria-label="Consent to submit URL" className="mt-0.5"/><span>I'm authorised to inspect this website, and consent to sending this URL to urlscan.io and saving the result in my private history.</span></label>
      <Button disabled={!consent||url.trim().length<3||submit.isPending} onClick={()=>submit.mutate()}><Radar/>{submit.isPending?'Submitting…':'Inspect website'}</Button>
      {submit.data&&!submit.data.ok&&<p className="font-medium text-destructive">{submit.data.error}</p>}
      {submit.isError&&<p className="font-medium text-destructive">Submission failed. Confirm you are signed in before retrying.</p>}
    </div>:null}
    {pending&&<div role="status" className="flex flex-wrap items-center gap-2 text-sm"><LoaderCircle className="size-4 animate-spin motion-reduce:animate-none"/>{polls.current>=40?'Still waiting for a result. Continue from Reports History.':'Waiting for urlscan.io’s browser to finish…'}{polls.current>=40&&<Button variant="outline" size="sm" onClick={()=>{polls.current=0;void res.refetch();}}>Check again</Button>}</div>}
    {(res.isError||res.data?.state==='error')&&<p className="text-sm font-medium text-destructive">{res.data?.state==='error'?res.data.error:'Inspection status unavailable. Check Reports History.'}</p>}
    {done&&id&&<UrlscanReportView report={done} id={id}/>}
  </Panel>;
}
