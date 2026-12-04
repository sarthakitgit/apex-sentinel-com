import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { LovableMark } from '@lovable.dev/cloud-auth-js/react';
import { supabase } from '@/integrations/supabase/client';
import { lovable } from '@/integrations/lovable';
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
  const {userId,loading}=useApexAuth();const [busy,setBusy]=useState(false),[error,setError]=useState('');
  const signin=async(provider:'google'|'lovable')=>{
    setBusy(true);setError('');
    sessionStorage.setItem('apex.signin-return',['/url','/reports','/settings'].includes(window.location.pathname)?window.location.pathname:'/url');
    try{const r=await lovable.auth.signInWithOAuth(provider,{redirect_uri:window.location.origin});if(r.error)setError('Sign-in did not complete. Please try again.');}
    catch{setError('Sign-in is temporarily unavailable.');}finally{setBusy(false);}
  };
  if(loading)return <p className="text-sm text-muted-foreground">Checking sign-in…</p>;
  if(userId)return <Button variant="outline" size="sm" onClick={()=>{void supabase.auth.signOut();}}>Sign out</Button>;
  return <div className="space-y-2"><div className="flex flex-col gap-2 sm:flex-row">
    <Button variant="outline" className="google-signin h-10 sm:min-w-52" disabled={busy} onClick={()=>{void signin('google');}}>
      <svg aria-hidden="true" viewBox="0 0 24 24" className="size-[18px] shrink-0"><path fill="#4285F4" d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"/><path fill="#34A853" d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24z"/><path fill="#FBBC05" d="M5.27 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.98-3.09z"/><path fill="#EA4335" d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"/></svg>Continue with Google
    </Button>
    <Button variant="outline" className="h-10 sm:min-w-52" disabled={busy} onClick={()=>{void signin('lovable');}}><LovableMark className="size-[18px]"/>Continue with Lovable</Button>
  </div>{error&&<p className="text-sm text-destructive">{error}</p>}</div>;
}
