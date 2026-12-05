import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { supabase } from '@/integrations/supabase/client';
import { Button } from '@/components/ui/button';

const AuthContext=createContext<{userId:string|null;loading:boolean}>({userId:null,loading:true});
export const useApexAuth=()=>useContext(AuthContext);
export function ApexAuth({children}:{children:ReactNode}) {
  const [userId,setUserId]=useState<string|null>(null),[loading,setLoading]=useState(true);
  const qc=useQueryClient(),navigate=useNavigate();
  useEffect(()=>{
    let alive=true;
    const refresh=async()=>{
      const {data}=await supabase.auth.getUser();
      if(!alive)return;
      setUserId(data.user?.id??null);setLoading(false);
      if(data.user){
        const intended=sessionStorage.getItem('apex.signin-return');
        if(intended==='/url'||intended==='/reports'||intended==='/settings'){
          sessionStorage.removeItem('apex.signin-return');void navigate({to:intended});
        }
      }
    };
    const {data:{subscription}}=supabase.auth.onAuthStateChange((event)=>{
      if(event==='SIGNED_OUT'){
        setUserId(null);qc.removeQueries({queryKey:['scan-history']});qc.removeQueries({queryKey:['urlscan']});qc.removeQueries({queryKey:['urlscan-shot']});
      }else if(event==='SIGNED_IN'||event==='USER_UPDATED')queueMicrotask(()=>{void refresh();});
    });
    void refresh();return()=>{alive=false;subscription.unsubscribe();};
  },[qc,navigate]);
  return <AuthContext.Provider value={{userId,loading}}>{children}</AuthContext.Provider>;
}
export function SignInControls() {
  const {userId,loading}=useApexAuth();
  const qc=useQueryClient();
  const [busy,setBusy]=useState(false);
  if(loading||!userId)return null;
  const signOut=async()=>{
    setBusy(true);
    await qc.cancelQueries({queryKey:['scan-history']});
    await qc.cancelQueries({queryKey:['urlscan']});
    await qc.cancelQueries({queryKey:['urlscan-shot']});
    qc.removeQueries({queryKey:['scan-history']});
    qc.removeQueries({queryKey:['urlscan']});
    qc.removeQueries({queryKey:['urlscan-shot']});
    await supabase.auth.signOut();
    setBusy(false);
  };
  return <Button variant="outline" size="sm" disabled={busy} onClick={()=>{void signOut();}}>Sign out</Button>;
}
