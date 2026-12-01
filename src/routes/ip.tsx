import { createFileRoute } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Globe, LocateFixed, RefreshCw, Search } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { KV, Panel, Pill, ResultActions, ToolHeader, toText } from "@/components/apex/ui";
import { logEvent, trackJob } from "@/lib/apex-store";
import { ipLookup, ipReputation, type IpInfo } from "@/lib/network.functions";
import { RepList } from "@/components/apex/ThreatIntel";

export const Route = createFileRoute("/ip")({
  head: () => ({ meta: [{ title: "IP Information — APEX SENTINEL" }, { name: "description", content: "Look up IP address geolocation, ASN, ISP, reverse DNS and proxy/hosting indicators." }, { property: "og:title", content: "IP Information — APEX SENTINEL" }, { property: "og:description", content: "Real IP intelligence lookup." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: IpPage,
});

function IpPage() {
  const fn = useServerFn(ipLookup);
  const [q, setQ] = useState("");
  const [last, setLast] = useState("");
  const [net, setNet] = useState<Record<string, string> | null>(null);
  const m = useMutation({ mutationFn: (query: string) => trackJob("IP Information", () => fn({ data: { query } })) });
  const run = (query: string) => { setLast(query); m.mutate(query); };
  useEffect(() => {
    const c = (navigator as unknown as { connection?: { effectiveType?: string; type?: string; downlink?: number; rtt?: number; saveData?: boolean } }).connection;
    if (c) setNet({ "Effective type": c.effectiveType ?? "n/a", "Connection type": c.type ?? "not reported by browser", Downlink: c.downlink ? `${c.downlink} Mbps` : "n/a", RTT: c.rtt != null ? `${c.rtt} ms` : "n/a" });
    run("");
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const d = m.data;
  return (
    <div>
      <ToolHeader icon={Globe} title="IP Information" desc="IP intelligence from public data sources" />
      <Panel className="mb-4">
        <form className="flex flex-col gap-2 sm:flex-row" onSubmit={(e) => { e.preventDefault(); run(q.trim()); }}>
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="IPv4, IPv6 or domain (e.g. 8.8.8.8, example.com)" aria-label="IP address or domain" className="h-11" />
          <Button type="submit" className="h-11" disabled={m.isPending || !q.trim()}><Search />Lookup</Button>
          <Button type="button" variant="outline" className="h-11" disabled={m.isPending} onClick={() => { setQ(""); run(""); }}><LocateFixed />My Public IP</Button>
        </form>
      </Panel>
      {m.isPending && <Panel>Looking up…</Panel>}
      {d && !d.ok && <Panel><p className="text-destructive font-medium">{d.error}</p></Panel>}
      {d?.ok && (
        <div className="space-y-4">
          {d.resolved.length > 1 || d.query !== d.results[0]?.ip ? <Panel title={`Domain ${d.query} resolves to`}><p className="font-mono text-sm">{d.resolved.join(", ")}</p></Panel> : null}
          {d.query !== d.results[0]?.ip && <Reputation target={d.query} label={`Domain reputation — ${d.query}`} />}
          {d.results.map((r) => <div key={r.ip} className="space-y-4"><IpCard r={r} refresh={() => run(last)} loading={m.isPending} /><Reputation target={r.ip} label={`IP reputation — ${r.ip}`} /></div>)}
          {net && <Panel title="Your browser's Network Information"><KV rows={Object.entries(net)} /></Panel>}
          <p className="text-xs text-muted-foreground">Location is approximate and derived from IP registration and routing data — it is not GPS and does not reveal an exact physical address.</p>
        </div>
      )}
    </div>
  );
}

function IpCard({ r, refresh, loading }: { r: IpInfo; refresh: () => void; loading: boolean }) {
  const loc = [r.city, r.region, r.countryCode].filter(Boolean).join(", ");
  const rows: [string, React.ReactNode][] = [
    ["IP address", <span className="font-mono">{r.ip}</span>], ["IP version", r.version], ["Location (approx.)", loc || null], ["Country", r.country ? `${r.country} (${r.countryCode})` : null],
    ["Coordinates (approx.)", r.latitude != null ? `${r.latitude}, ${r.longitude}` : null], ["Time zone", r.timezone], ["ISP", r.isp],
    ["ASN", r.asn && r.asnOrg ? `${r.asn} — ${r.asnOrg}` : r.asn], ["Network organisation", r.org], ["Reverse DNS", r.reverseDns],
    ["Connection type", r.connectionType],
    ["Indicators", <span className="flex flex-wrap gap-1">{r.proxy == null ? "Not available" : <><Pill t={r.proxy ? "critical" : "success"}>{r.proxy ? "Proxy/VPN" : "No proxy/VPN"}</Pill><Pill t={r.hosting ? "warning" : "success"}>{r.hosting ? "Hosting/Data centre" : "Not hosting"}</Pill></>}</span>],
    ["Lookup time", new Date(r.lookedUpAt).toLocaleString()], ["Data provider", r.provider],
  ];
  return (
    <Panel title={r.ip} action={<Button variant="ghost" size="sm" onClick={refresh} disabled={loading}><RefreshCw />Refresh</Button>}>
      <KV rows={rows} />
      <div className="mt-4"><ResultActions tool="ip" title={`IP ${r.ip}`} data={r} text={toText(rows.map(([k, v]) => [k, typeof v === "string" ? v : k === "IP address" ? r.ip : null]))} /></div>
    </Panel>
  );
}

function Reputation({ target, label }: { target: string; label: string }) {
  const fn = useServerFn(ipReputation);
  const q = useQuery({ queryKey: ["ip-rep", target], queryFn: () => fn({ data: { target } }), staleTime: 10 * 60_000 });
  useEffect(() => { if (q.data?.ok && (q.data.level === "malicious" || q.data.level === "suspicious")) logEvent(q.data.level === "malicious" ? "critical" : "warning", "IP Information", `Reputation ${q.data.level}: ${target}`); }, [q.data, target]);
  return <Panel title={label}>{q.isPending ? <p className="text-sm text-muted-foreground">Checking reputation…</p> : q.data?.ok ? <RepList sources={q.data.sources} /> : <p className="text-sm text-destructive">{q.data?.error ?? "Reputation lookup unavailable."}</p>}</Panel>;
}
