import { createFileRoute } from "@tanstack/react-router";
import { List, Trash2, Upload } from "lucide-react";
import { useRef, useState, useSyncExternalStore } from "react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Panel, Pill, ToolHeader } from "@/components/apex/ui";
import { clearEvents, getEvents, getServerEvents, subscribe, type LogLevel } from "@/lib/apex-store";

export const Route = createFileRoute("/logs")({
  head: () => ({ meta: [{ title: "Real-Time Log Detection — APEX SENTINEL" }, { name: "description", content: "Live application and browser events plus analysis of pasted or uploaded logs for attack patterns." }, { property: "og:title", content: "Real-Time Log Detection — APEX SENTINEL" }, { property: "og:description", content: "Live event stream and log threat detection." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: LogsPage,
});

const RULES: { name: string; re: RegExp; level: LogLevel }[] = [
  { name: "Failed login / auth failure", re: /(failed password|authentication fail|invalid user|login failed|401 )/i, level: "warning" },
  { name: "SQL injection attempt", re: /(union\s+select|or\s+1=1|' or '|sleep\(\d|information_schema|drop\s+table)/i, level: "critical" },
  { name: "Cross-site scripting attempt", re: /(<script|%3cscript|onerror=|javascript:)/i, level: "critical" },
  { name: "Path traversal", re: /(\.\.\/|%2e%2e%2f|\/etc\/passwd|boot\.ini)/i, level: "critical" },
  { name: "Command injection / shell", re: /(;\s*(cat|wget|curl|bash|nc)\s|\/bin\/(ba)?sh|cmd\.exe|powershell)/i, level: "critical" },
  { name: "Scanner / tool user-agent", re: /(sqlmap|nikto|nmap|masscan|dirbuster|hydra|acunetix)/i, level: "warning" },
  { name: "Privilege escalation", re: /(sudo:.*incorrect password|su: failed|permission denied|segfault)/i, level: "warning" },
  { name: "Server error", re: /(\s5\d\d\s|error|exception|fatal|panic)/i, level: "warning" },
];
const tone = { info: "neutral", warning: "warning", critical: "critical" } as const;

function LogsPage() {
  const events = useSyncExternalStore(subscribe, getEvents, getServerEvents);
  const [filter, setFilter] = useState<LogLevel | "all">("all");
  const [text, setText] = useState("");
  const [hits, setHits] = useState<{ n: number; rule: string; level: LogLevel; line: string }[] | null>(null);
  const [total, setTotal] = useState(0);
  const file = useRef<HTMLInputElement>(null);
  const shown = events.filter((e) => filter === "all" || e.level === filter);
  const analyse = (t: string) => {
    const lines = t.slice(0, 5_000_000).split(/\r?\n/);
    const out: { n: number; rule: string; level: LogLevel; line: string }[] = [];
    lines.forEach((line, i) => { for (const r of RULES) if (out.length < 2000 && r.re.test(line)) out.push({ n: i + 1, rule: r.name, level: r.level, line: line.slice(0, 300) }); });
    setTotal(lines.filter(Boolean).length); setHits(out);
  };
  const counts = hits ? RULES.map((r) => [r.name, hits.filter((h) => h.rule === r.name).length] as const).filter((x) => x[1]) : [];
  return (
    <div>
      <ToolHeader icon={List} title="Real-Time Log Detection" desc="Live APEX SENTINEL events and log file threat analysis" />
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Live event stream" action={<Button size="sm" variant="ghost" onClick={clearEvents}><Trash2 />Clear</Button>}>
          <div className="mb-3 flex flex-wrap gap-1">{(["all", "info", "warning", "critical"] as const).map((f) => <Button key={f} size="sm" variant={filter === f ? "default" : "outline"} onClick={() => setFilter(f)} className="capitalize">{f}</Button>)}</div>
          <ul className="max-h-[28rem] space-y-1 overflow-y-auto font-mono text-xs" aria-live="polite">
            {shown.length === 0 && <li className="text-muted-foreground">No events yet. Use any tool to generate events.</li>}
            {shown.map((e) => <li key={e.id} className="flex flex-wrap gap-2 rounded-md bg-muted/60 p-2"><span className="shrink-0 text-muted-foreground">{new Date(e.time).toLocaleTimeString()}</span><Pill t={tone[e.level]}>{e.level}</Pill><span className="min-w-0 flex-1 break-words"><b>{e.source}</b> — {e.message}</span></li>)}
          </ul>
        </Panel>
        <Panel title="Analyse a log file">
          <Textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="Paste auth.log, nginx/apache access logs, Android logcat…" rows={8} className="font-mono text-xs" aria-label="Log text" />
          <input ref={file} type="file" accept=".log,.txt,text/*" className="sr-only" aria-label="Choose log file" onChange={async (e) => { const f = e.target.files?.[0]; if (f) { try { const t = await f.slice(0, 5_000_000).text(); setText(t); analyse(t); } catch { setHits(null); } } }} />
          <div className="mt-2 flex gap-2"><Button onClick={() => analyse(text)} disabled={!text.trim()}>Analyse</Button><Button variant="outline" onClick={() => file.current?.click()}><Upload />Upload</Button></div>
          {hits && (
            <div className="mt-4 space-y-3">
              <p className="text-sm"><b>{hits.length}</b> findings across {total.toLocaleString()} lines.</p>
              <div className="flex flex-wrap gap-1">{counts.map(([n, c]) => <Pill key={n} t="warning">{n}: {c}</Pill>)}</div>
              <ul className="max-h-72 space-y-1 overflow-y-auto font-mono text-xs">{hits.slice(0, 200).map((h, i) => <li key={i} className="rounded-md bg-muted/60 p-2"><Pill t={tone[h.level]}>{h.rule}</Pill> <span className="text-muted-foreground">line {h.n}</span><div className="mt-1 break-all">{h.line}</div></li>)}</ul>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
