import { createFileRoute, useHydrated } from "@tanstack/react-router";
import { Activity } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { KV, Panel, Pill, ToolHeader } from "@/components/apex/ui";

export const Route = createFileRoute("/monitor")({
  head: () => ({ meta: [{ title: "Real-Time System Monitoring — APEX SENTINEL" }, { name: "description", content: "Live network latency, browser memory, frame rate, battery and connection metrics from your device." }, { property: "og:title", content: "Real-Time System Monitoring — APEX SENTINEL" }, { property: "og:description", content: "Live device and network metrics." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: MonitorPage,
});

type Pt = { t: string; latency: number | null; fps: number; heap: number | null };
type Bat = { level: number; charging: boolean };

function MonitorPage() {
  const hydrated = useHydrated();
  if (!hydrated) return null;
  return <MonitorPageInner />;
}

function MonitorPageInner() {
  const [pts, setPts] = useState<Pt[]>([]);
  const [bat, setBat] = useState<Bat | null | undefined>(undefined);
  const [online, setOnline] = useState(true);
  const fps = useRef(60);
  useEffect(() => {
    let frames = 0, last = performance.now(), raf = 0;
    const loop = (n: number) => { frames++; if (n - last >= 1000) { fps.current = Math.round((frames * 1000) / (n - last)); frames = 0; last = n; } raf = requestAnimationFrame(loop); };
    raf = requestAnimationFrame(loop);
    const sample = async () => {
      let latency: number | null = null;
      const s = performance.now();
      try { await fetch(`/favicon.svg?_=${Date.now()}`, { cache: "no-store" }); latency = Math.round(performance.now() - s); } catch { /* offline */ }
      const m = (performance as unknown as { memory?: { usedJSHeapSize: number } }).memory;
      setPts((p) => [...p, { t: new Date().toLocaleTimeString([], { minute: "2-digit", second: "2-digit" }), latency, fps: fps.current, heap: m ? Math.round(m.usedJSHeapSize / 1048576) : null }].slice(-40));
    };
    sample(); const i = setInterval(sample, 2000);
    setOnline(navigator.onLine);
    const on = () => setOnline(true), off = () => setOnline(false);
    window.addEventListener("online", on); window.addEventListener("offline", off);
    const nb = (navigator as unknown as { getBattery?: () => Promise<{ level: number; charging: boolean }> }).getBattery;
    if (nb) nb.call(navigator).then((b) => setBat({ level: b.level, charging: b.charging })).catch(() => setBat(null)); else setBat(null);
    return () => { cancelAnimationFrame(raf); clearInterval(i); window.removeEventListener("online", on); window.removeEventListener("offline", off); };
  }, []);
  const cur = pts[pts.length - 1];
  const c = (navigator as unknown as { connection?: { effectiveType?: string; downlink?: number; rtt?: number } }).connection;
  const chart = (key: keyof Pt, title: string, unit: string) => (
    <Panel title={`${title}${cur && cur[key] != null ? ` — ${cur[key]} ${unit}` : ""}`}>
      <div className="h-44">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={pts}><CartesianGrid strokeDasharray="3 3" stroke="var(--border)" /><XAxis dataKey="t" tick={{ fontSize: 10 }} stroke="var(--muted-foreground)" interval="preserveStartEnd" /><YAxis tick={{ fontSize: 10 }} stroke="var(--muted-foreground)" width={36} /><Tooltip /><Line type="monotone" dataKey={key} stroke="var(--primary)" strokeWidth={2} dot={false} isAnimationActive={false} connectNulls /></LineChart>
        </ResponsiveContainer>
      </div>
    </Panel>
  );
  return (
    <div>
      <ToolHeader icon={Activity} title="Real-Time System Monitoring" desc="Live metrics your browser is allowed to measure" />
      <div className="mb-4 flex flex-wrap gap-2"><Pill t={online ? "success" : "critical"}>{online ? "Online" : "Offline"}</Pill>{cur?.latency != null && <Pill t={cur.latency < 150 ? "success" : cur.latency < 400 ? "warning" : "critical"}>Latency {cur.latency} ms</Pill>}</div>
      <div className="grid gap-4 lg:grid-cols-2">
        {chart("latency", "Network latency", "ms")}
        {chart("fps", "Frame rate", "fps")}
        {pts.some((p) => p.heap != null) ? chart("heap", "JS memory", "MB") : <Panel title="JS memory"><p className="text-sm text-muted-foreground">Not supported by this browser (Chromium only).</p></Panel>}
        <Panel title="Device">
          <KV rows={[["CPU threads", navigator.hardwareConcurrency ?? null], ["Device memory", (navigator as unknown as { deviceMemory?: number }).deviceMemory ? `≥ ${(navigator as unknown as { deviceMemory: number }).deviceMemory} GB` : null], ["Battery", bat === undefined ? "Checking…" : bat ? `${Math.round(bat.level * 100)}%${bat.charging ? " (charging)" : ""}` : "Not supported by this browser"], ["Connection", c?.effectiveType ?? null], ["Downlink", c?.downlink ? `${c.downlink} Mbps` : null], ["Browser RTT", c?.rtt != null ? `${c.rtt} ms` : null], ["Screen", `${screen.width}×${screen.height} @${window.devicePixelRatio}x`], ["Platform", navigator.platform]]} />
        </Panel>
      </div>
    </div>
  );
}
