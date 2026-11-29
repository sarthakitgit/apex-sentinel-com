import { createFileRoute } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { Network, Play, Square, Trash2 } from "lucide-react";
import { useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Panel, Pill, ResultActions, ToolHeader } from "@/components/apex/ui";
import { trackJob } from "@/lib/apex-store";
import { PORTS, portScan, type PortRow } from "@/lib/network.functions";

export const Route = createFileRoute("/ports")({
  head: () => ({ meta: [{ title: "Port Scanner — APEX SENTINEL" }, { name: "description", content: "Check which common TCP ports are open on a host you own or are authorised to test." }, { property: "og:title", content: "Port Scanner — APEX SENTINEL" }, { property: "og:description", content: "Port selection and security advisories; active scanning requires an authorised scanning service." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: PortsPage,
});

const COMMON = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080];

function PortsPage() {
  const fn = useServerFn(portScan);
  const [host, setHost] = useState("");
  const [sel, setSel] = useState<number[]>([80, 443]);
  const [custom, setCustom] = useState("");
  const [timeout, setTimeoutMs] = useState("2000");
  const [auth, setAuth] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [res, setRes] = useState<{ host: string; ip: string; rows: PortRow[]; scannedAt: string } | null>(null);
  const cancelled = useRef(false);

  const start = async () => {
    setErr(""); setRes(null); cancelled.current = false;
    const extra = custom.trim() ? [Number(custom)] : [];
    if (extra.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) return setErr("Custom port must be between 1 and 65535.");
    const ports = [...new Set([...sel, ...extra])];
    if (!ports.length) return setErr("Select at least one port.");
    if (ports.length > 13) return setErr("Maximum 13 ports per scan.");
    setBusy(true);
    try {
      const r = await trackJob("Port Scan", () => fn({ data: { host, ports, timeoutMs: Number(timeout), consent: true } }));
      if (cancelled.current) return;
      if (r.ok) setRes(r); else setErr(r.error);
    } catch { if (!cancelled.current) setErr("Scan failed. Check the target and try again."); } finally { setBusy(false); }
  };
  const toggle = (p: number) => setSel((s) => (s.includes(p) ? s.filter((x) => x !== p) : [...s, p]));
  const state = (s: string) => (s === "open" ? "success" : s === "closed" ? "neutral" : "warning");
  return (
    <div>
      <ToolHeader icon={Network} title="Port Scanner" desc="Active scanning unavailable — authorised scanning service not connected" />
      <Panel className="mb-4 space-y-4">
        <div className="grid gap-3 sm:grid-cols-[1fr_auto_auto]">
          <Input value={host} onChange={(e) => setHost(e.target.value)} placeholder="Hostname or public IP you are authorised to test" aria-label="Target host" className="h-11" />
          <Input value={custom} onChange={(e) => setCustom(e.target.value.replace(/\D/g, ""))} placeholder="Custom port" aria-label="Custom port" className="h-11 sm:w-32" inputMode="numeric" />
          <Select value={timeout} onValueChange={setTimeoutMs}>
            <SelectTrigger className="h-11 sm:w-36" aria-label="Timeout"><SelectValue /></SelectTrigger>
            <SelectContent>{["1000", "2000", "3000", "5000"].map((t) => <SelectItem key={t} value={t}>{Number(t) / 1000}s timeout</SelectItem>)}</SelectContent>
          </Select>
        </div>
        <div>
          <div className="mb-2 flex gap-2 text-sm"><button className="font-semibold text-primary" onClick={() => setSel(COMMON.slice(0, 13))}>Select all</button><span className="text-muted-foreground">·</span><button className="font-semibold text-primary" onClick={() => setSel([])}>None</button></div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4">
            {COMMON.map((p) => (
              <label key={p} className="flex cursor-pointer items-center gap-2 rounded-lg border p-2 text-sm"><Checkbox checked={sel.includes(p)} onCheckedChange={() => toggle(p)} />{p} — {PORTS[p]?.service}</label>
            ))}
          </div>
        </div>
        <label className="flex items-start gap-2 rounded-lg bg-warning/10 p-3 text-sm"><Checkbox checked={auth} onCheckedChange={(v) => setAuth(v === true)} className="mt-0.5" />I own this target or have explicit written permission to scan it. Unauthorised scanning may be illegal.</label>
        <div className="flex flex-wrap gap-2">
          <Button onClick={start} disabled={busy || !auth || !host.trim()}><Play />{busy ? "Scanning…" : "Start Scan"}</Button>
          <Button variant="outline" disabled={!busy} onClick={() => { cancelled.current = true; setBusy(false); }}><Square />Cancel Scan</Button>
          <Button variant="ghost" onClick={() => { setRes(null); setErr(""); }}><Trash2 />Clear Results</Button>
        </div>
        {err && <p className="text-sm font-medium text-destructive">{err}</p>}
      </Panel>
      {res && (
        <Panel title={`Results for ${res.host} (${res.ip})`}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-muted-foreground"><tr>{["Port", "Proto", "State", "Service", "Time", "Advisory"].map((h) => <th key={h} className="px-2 py-2 font-semibold">{h}</th>)}</tr></thead>
              <tbody className="divide-y">{res.rows.sort((a, b) => a.port - b.port).map((r) => (
                <tr key={r.port}><td className="px-2 py-2 font-mono font-bold">{r.port}</td><td className="px-2">{r.protocol}</td><td className="px-2"><Pill t={state(r.state)}>{r.state}</Pill></td><td className="px-2">{r.service}</td><td className="px-2">{r.ms} ms</td><td className="min-w-48 px-2 text-muted-foreground">{r.advisory}</td></tr>
              ))}</tbody>
            </table>
          </div>
          <p className="mt-3 text-xs text-muted-foreground">Scanned {new Date(res.scannedAt).toLocaleString()}. "Filtered" means no reply within the timeout (often a firewall). Service versions are not probed.</p>
          <div className="mt-3"><ResultActions tool="ports" title={`Ports ${res.host}`} data={res} text={res.rows.map((r) => `${r.port}/${r.protocol} ${r.state} ${r.service}`).join("\n")} /></div>
        </Panel>
      )}
    </div>
  );
}
