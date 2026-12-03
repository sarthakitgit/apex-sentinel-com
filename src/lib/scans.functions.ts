import {createServerFn} from '@tanstack/react-start';
import {z} from 'zod';
import {requireSupabaseAuth} from '@/integrations/supabase/auth-middleware';
import {inspectionInput} from './urlscan-policy';

const scanId=z.object({id:z.string().uuid()});
export const urlscanStart=createServerFn({method:'POST'}).middleware([requireSupabaseAuth])
  .inputValidator(d=>inspectionInput.parse(d)).handler(async({data,context})=>{
    const {startInspection}=await import('./scans.server');
    return startInspection(context.supabase,context.userId,data);
  });
export const urlscanPoll=createServerFn({method:'POST'}).middleware([requireSupabaseAuth])
  .inputValidator(d=>scanId.parse(d)).handler(async({data,context})=>{
    const {pollInspection}=await import('./scans.server');
    return pollInspection(context.supabase,context.userId,data.id);
  });
export const urlscanShot=createServerFn({method:'POST'}).middleware([requireSupabaseAuth])
  .inputValidator(d=>scanId.parse(d)).handler(async({data,context})=>{
    const {inspectionScreenshot}=await import('./scans.server');
    return inspectionScreenshot(context.supabase,context.userId,data.id);
  });
export const scanHistory=createServerFn({method:'GET'}).middleware([requireSupabaseAuth]).handler(async({context})=>{
  const r=await context.supabase.from('website_scans').select('id,url,visibility,state,created_at,completed_at,error,provider_uuid')
    .eq('user_id',context.userId).order('created_at',{ascending:false}).limit(50);
  return r.error?{ok:false as const,error:'Private history is unavailable.'}:{ok:true as const,scans:r.data};
});
export const deleteScan=createServerFn({method:'POST'}).middleware([requireSupabaseAuth]).inputValidator(d=>scanId.parse(d)).handler(async({data,context})=>{
  const r=await context.supabase.from('website_scans').delete().eq('id',data.id).eq('user_id',context.userId);
  return {ok:!r.error};
});
