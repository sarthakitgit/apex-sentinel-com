import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {useServerFn} from '@tanstack/react-start';
import {useState} from 'react';
import {Link} from '@tanstack/react-router';
import {Trash2} from 'lucide-react';
import {Button} from '@/components/ui/button';
import {scanHistory,urlscanPoll,deleteScan} from '@/lib/scans.functions';
import {Panel,Pill} from './ui';
import {useApexAuth,SignInControls} from './Auth';
import {UrlscanReportView} from './UrlscanReport';

export function ScanHistory({compact=false}:{compact?:boolean}) {
  const {userId,loading}=useApexAuth(),qc=useQueryClient();
  const history=useServerFn(scanHistory),poll=useServerFn(urlscanPoll),del=useServerFn(deleteScan);
  const [open,setOpen]=useState<string|null>(null);
  const q=useQuery({queryKey:['scan-history',userId],enabled:!!userId,queryFn:()=>history(),refetchInterval:15000});
  const detail=useQuery({queryKey:['urlscan',userId,open],enabled:!!open&&!!userId,queryFn:()=>{if(!open)throw new Error('No scan selected.');return poll({data:{id:open}});},refetchInterval:x=>x.state.data?.state==='pending'?5000:false});
  const remove=useMutation({mutationFn:(id:string)=>del({data:{id}}),onSuccess:()=>{setOpen(null);void qc.invalidateQueries({queryKey:['scan-history']});}});
  const scans=q.data?.ok?q.data.scans:[];
  if(compact&&!userId)return null;
  return <div className="mt-6 space-y-3">
    <div className="flex flex-wrap items-center justify-between gap-2"><h2 className="text-xl font-bold">{compact?'Recent website inspections':'Private website scan history'}</h2>{compact?<Link to="/reports" className="text-sm text-primary underline">All reports</Link>:userId?<SignInControls/>:null}</div>
    {loading?<p className="text-sm text-muted-foreground">Checking sign-in…</p>:!userId?<Panel><p className="mb-3 text-sm text-muted-foreground">Sign in to view your private website inspections across devices.</p><SignInControls/></Panel>:q.isPending?<p className="text-sm text-muted-foreground">Loading private history…</p>:q.isError||q.data&&!q.data.ok?<p className="text-sm text-destructive">Private history is temporarily unavailable.</p>:scans.length===0?<p className="text-sm text-muted-foreground">No website inspections yet.</p>:(compact?scans.slice(0,3):scans).map(s=><Panel key={s.id}>
      <div className="flex flex-wrap items-center justify-between gap-3"><div className="min-w-0"><p className="break-all text-sm font-bold">{s.url}</p><p className="mt-1 text-xs text-muted-foreground">{new Date(s.created_at).toLocaleString()} · {s.visibility} · <Pill t={s.state==='error'?'warning':'neutral'}>{s.state}</Pill></p></div>
      <div className="flex gap-1"><Button variant="outline" size="sm" onClick={()=>setOpen(open===s.id?null:s.id)}>{open===s.id?'Hide':s.state==='pending'?'Resume':'View'}</Button><Button variant="ghost" size="icon" aria-label="Delete private scan" disabled={remove.isPending} onClick={()=>remove.mutate(s.id)}><Trash2/></Button></div></div>
      {open===s.id&&<div className="mt-4">{detail.isPending||detail.data?.state==='pending'?<p role="status" className="text-sm text-muted-foreground">Waiting for inspection results…</p>:detail.data?.state==='done'?<UrlscanReportView id={s.id} report={detail.data.report}/>:<p className="text-sm text-destructive">{detail.data?.state==='error'?detail.data.error:'Inspection result unavailable.'}</p>}</div>}
    </Panel>)}
    {!compact&&userId&&<p className="text-xs text-muted-foreground">History refreshes every 15 seconds. Deleting history here does not delete the provider's retained scan.</p>}
  </div>;
}
