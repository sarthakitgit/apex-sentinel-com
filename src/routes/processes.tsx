import { createFileRoute, useHydrated } from "@tanstack/react-router";
import { Copy, Layers } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { KV, Panel, ToolHeader } from "@/components/apex/ui";
import { getJobs, getRequestCount, subscribe } from "@/lib/apex-store";

export const Route = createFileRoute("/processes")({
  head: () => ({ meta: [{ title: "Process & Services Monitor — APEX SENTINEL" }, { name: "description", content: "Monitor APEX SENTINEL jobs and analyse real process listings from Linux, Termux or Android (ps aux output)." }, { property: "og:title", content: "Process & Services Monitor — APEX SENTINEL" }, { property: "og:description", content: "Application jobs and process report analysis." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: ProcPage,
});

type Proc = { user: string; pid: number; cpu: number; mem: number; vsz: number; rss: number; stat: string; start: string; time: string; cmd: string };
function parsePs(t: string): Proc[] {
  const out: Proc[] = [];
  for (const line of t.split(/\r?\n/)) {
    const m = line.trim().match(/^(\S+)\s+(\d+)\s+([\d.]+)\s+([\d.]+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$/);
    if (m) out.push({ user: m[1]!, pid: +m[2]!, cpu: +m[3]!, mem: +m[4]!, vsz: +m[5]!, rss: +m[6]!, stat: m[8]!, start: m[9]!, time: m[10]!, cmd: m[11]! });
  }
  return out;
}
function parseFree(t: string) {
  const mem = t.match(/^Mem:\s+(\d+)\s+(\d+)\s+(\d+)(?:\s+\d+\s+\d+\s+(\d+))?/m);
  const swap = t.match(/^Swap:\s+(\d+)\s+(\d+)/m);
  return { mem: mem ? { total: +mem[1]!, used: +mem[2]!, avail: mem[4] ? +mem[4] : +mem[3]! } : null, swap: swap ? { total: +swap[1]!, used: +swap[2]! } : null };
}

function ProcPage() {
  const hydrated = useHydrated();
  if (!hydrated) return null;
  return <ProcPageInner />;
}

function ProcPageInner() {
  const [, tick] = useState(0);
  const [start] = useState(() => Date.now());
  const [ps, setPs] = useState("");
  const [free, setFree] = useState("");
  useEffect(() => { const u = subscribe(() => tick((x) => x + 1)); const i = setInterval(() => tick((x) => x + 1), 1000); return () => { u(); clearInterval(i); }; }, []);
  const procs = useMemo(() => parsePs(ps), [ps]);
  const fr = useMemo(() => parseFree(free), [free]);
  const states = { running: 0, sleeping: 0, stopped: 0, zombie: 0 };
  procs.forEach((p) => { const c = p.stat[0]; if (c === "R") states.running++; else if (c === "S" || c === "I" || c === "D") states.sleeping++; else if (c === "T") states.stopped++; else if (c === "Z") states.zombie++; });
  const perf = typeof performance !== "undefined" ? (performance as unknown as { memory?: { usedJSHeapSize: number; jsHeapSizeLimit: number } }).memory : undefined;
  const nav = typeof performance !== "undefined" ? (performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined) : undefined;
  const jobs = getJobs();
  const secs = Math.floor((Date.now() - start) / 1000);
  const cmd = (c: string) => { navigator.clipboard.writeText(c); toast.success("Command copied"); };
  const mb = (k: number) => `${(k / 1024).toFixed(0)} MB`;
  return (
    <div>
      <ToolHeader icon={Layers} title="Process & Services Monitor" desc="APEX SENTINEL's own activity, plus real reports from your device" />
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="This application (live)">
          <KV rows={[["Status", <span className="text-success">Running</span>], ["Session duration", `${Math.floor(secs / 60)}m ${secs % 60}s`], ["Active jobs", jobs.length], ["Requests this session", getRequestCount()], ["Managed Web Workers", "File analysis uses a dedicated worker while active"], ["JS heap used", perf ? mb(perf.usedJSHeapSize / 1024) : "Not supported by this browser"], ["Page load time", nav ? `${Math.round(nav.duration)} ms` : null], ["CPU threads", navigator.hardwareConcurrency ?? null]]} />
          {jobs.length > 0 && <ul className="mt-3 space-y-1 text-sm">{jobs.map((j) => <li key={j.id} className="rounded-md bg-muted p-2">{j.name} — {((Date.now() - j.startedAt) / 1000).toFixed(1)}s</li>)}</ul>}
        </Panel>
        <Panel title="Why paste a report?">
          <p className="text-sm text-muted-foreground">Websites cannot see other processes on your device — browsers block it for your safety. Run a command in Termux, a Linux terminal or an Android shell and paste the output here for a real analysis.</p>
          <div className="mt-3 space-y-2">
            {[["Processes", "ps aux"], ["Memory", "free -m"], ["Services (Linux)", "systemctl list-units --type=service --state=running"], ["Android packages", "pm list packages -3"]].map(([l, c]) => (
              <div key={l} className="flex items-center justify-between gap-2 rounded-lg border p-2 text-sm"><span className="min-w-0"><span className="text-muted-foreground">{l}: </span><code className="break-all font-mono">{c}</code></span><Button size="icon" variant="ghost" onClick={() => cmd(c!)} aria-label={`Copy ${c}`}><Copy /></Button></div>
            ))}
          </div>
        </Panel>
        <Panel title="Process list (ps aux)">
          <Textarea value={ps} onChange={(e) => setPs(e.target.value)} rows={6} className="font-mono text-xs" placeholder="Paste the output of: ps aux" aria-label="ps aux output" />
          {procs.length > 0 && (
            <div className="mt-3 space-y-3">
              <KV rows={[["Total", procs.length], ["Running", states.running], ["Sleeping", states.sleeping], ["Stopped", states.stopped], ["Zombie", states.zombie]]} />
              <div className="max-h-80 overflow-auto"><table className="w-full text-left text-xs"><thead className="sticky top-0 bg-card text-muted-foreground"><tr>{["PID", "User", "CPU%", "MEM%", "RSS", "VSZ", "Stat", "Command"].map((h) => <th key={h} className="px-1 py-1">{h}</th>)}</tr></thead>
                <tbody className="divide-y font-mono">{[...procs].sort((a, b) => b.cpu - a.cpu || b.mem - a.mem).slice(0, 100).map((p) => <tr key={p.pid}><td className="px-1">{p.pid}</td><td className="px-1">{p.user}</td><td className="px-1">{p.cpu}</td><td className="px-1">{p.mem}</td><td className="px-1">{mb(p.rss)}</td><td className="px-1">{mb(p.vsz)}</td><td className="px-1">{p.stat}</td><td className="max-w-48 truncate px-1" title={p.cmd}>{p.cmd}</td></tr>)}</tbody></table></div>
            </div>
          )}
          {ps.trim() && procs.length === 0 && <p className="mt-2 text-sm text-destructive">Could not recognise this format. Paste the output of "ps aux".</p>}
        </Panel>
        <Panel title="Memory (free -m)">
          <Textarea value={free} onChange={(e) => setFree(e.target.value)} rows={6} className="font-mono text-xs" placeholder="Paste the output of: free -m" aria-label="free output" />
          {fr.mem && (
            <div className="mt-3"><KV rows={[["Total RAM", `${fr.mem.total} MB`], ["Used RAM", `${fr.mem.used} MB (${Math.round((fr.mem.used / fr.mem.total) * 100)}%)`], ["Available RAM", `${fr.mem.avail} MB`], ["Swap", fr.swap ? `${fr.swap.used} / ${fr.swap.total} MB` : null]]} /></div>
          )}
        </Panel>
      </div>
    </div>
  );
}
