import type { SupabaseClient } from '@supabase/supabase-js';
import type { Database, Json } from '@/integrations/supabase/types';
import type { UrlscanReport } from './urlscan-types';
import { inspectionUrl } from './urlscan-policy';
import { isIPv4, isIPv6, isPrivate } from './network-policy';
import { requireQuota, resolveAll } from './network.server';
import { urlscanSubmit, urlscanResult, urlscanScreenshot } from './urlscan.server';

type Client = SupabaseClient<Database>;
export async function startInspection(client: Client, userId: string, data: {url:string;visibility:'private'|'unlisted'|'public';consent:true}) {
  let u: URL;
  try { u = inspectionUrl(data.url.trim(), data.visibility); await requireQuota(); }
  catch(e) { return {ok:false as const,error:e instanceof Error?e.message:'Invalid inspection request.'}; }
  if (!process.env['URLSCAN_API_KEY']) return {ok:false as const,error:'urlscan.io is not configured.'};
  const host=u.hostname.replace(/^\[|\]$/g,'');
  const ips=isIPv4(host)||isIPv6(host)?[host]:await resolveAll(host).catch(()=>[] as string[]);
  if (!ips.length || ips.some(isPrivate)) return {ok:false as const,error:'The target must resolve only to public IP addresses.'};
  // Only a verified caller reaches this helper. Provider-owned fields cannot be edited via the Data API.
  const {supabaseAdmin} = await import('@/integrations/supabase/client.server');
  const inserted=await supabaseAdmin.from('website_scans').insert({user_id:userId,url:u.href,visibility:data.visibility}).select('id').single();
  if (inserted.error || !inserted.data) return {ok:false as const,error:'Private scan history is unavailable. No URL was submitted.'};
  const id=inserted.data.id;
  const submission=await urlscanSubmit(u.href,data.visibility).catch(()=>({ok:false as const,error:'urlscan.io submission did not complete. Check history before retrying.'}));
  const changed=await supabaseAdmin.from('website_scans').update({
    state:submission.ok?'pending':'error',provider_uuid:submission.ok?submission.uuid:null,
    error:submission.ok?null:submission.error,updated_at:new Date().toISOString(),
  }).eq('id',id).eq('user_id',userId);
  if (changed.error) return {ok:false as const,error:'Submission was attempted, but its history could not be updated. Do not resubmit immediately.'};
  // Confirm owner read access before returning a scan reference.
  const readable=await client.from('website_scans').select('id').eq('id',id).maybeSingle();
  if (!readable.data) return {ok:false as const,error:'Scan was submitted, but private history could not be read.'};
  return submission.ok?{ok:true as const,id}:{ok:false as const,error:submission.error};
}

export async function pollInspection(client:Client,userId:string,id:string) {
  const row=await client.from('website_scans').select('*').eq('id',id).eq('user_id',userId).maybeSingle();
  if(row.error||!row.data) return {state:'error' as const,error:'Scan not found or access denied.'};
  const s=row.data;
  if(s.state==='done'&&s.report) return {state:'done' as const,report:s.report as unknown as UrlscanReport};
  if(s.state==='error') return {state:'error' as const,error:s.error??'Inspection failed.'};
  if(!s.provider_uuid) return {state:'pending' as const};
  const {supabaseAdmin}=await import('@/integrations/supabase/client.server');
  // Atomic per-scan pacing across tabs/worker instances, independent of caller-side polling.
  const now=Date.now();
  const claim=await supabaseAdmin.from('website_scans').update({updated_at:new Date(now).toISOString()})
    .eq('id',id).eq('user_id',userId).eq('state','pending').lt('updated_at',new Date(now-4000).toISOString()).select('id');
  if(claim.error) return {state:'error' as const,error:'Private scan history is temporarily unavailable.'};
  if(!claim.data?.length) return {state:'pending' as const};
  const result=await urlscanResult(s.provider_uuid).catch(()=>({state:'pending' as const,notice:'urlscan.io is temporarily unavailable; retrying.'}));
  if(result.state==='pending') return result;
  const update=await supabaseAdmin.from('website_scans').update({
    state:result.state,report:result.state==='done'?JSON.parse(JSON.stringify(result.report)) as Json:null,
    error:result.state==='error'?result.error:null,completed_at:new Date().toISOString(),
  }).eq('id',id).eq('user_id',userId);
  if(update.error) return {state:'error' as const,error:'Inspection returned a result, but history could not be saved.'};
  return result;
}

const shots=new Map<string,{image:string;expires:number}>();
export async function inspectionScreenshot(client:Client,userId:string,id:string) {
  const row=await client.from('website_scans').select('provider_uuid,state').eq('id',id).eq('user_id',userId).maybeSingle();
  if(!row.data?.provider_uuid||row.data.state!=='done') return {image:null};
  const hit=shots.get(id);
  if(hit&&hit.expires>Date.now()) return {image:hit.image};
  await requireQuota();
  const image=await urlscanScreenshot(row.data.provider_uuid).catch(()=>null);
  if(image) { if(shots.size>=3) {const first=shots.keys().next().value;if(first)shots.delete(first);}shots.set(id,{image,expires:Date.now()+300000}); }
  return {image};
}
