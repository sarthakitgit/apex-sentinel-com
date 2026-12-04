import { createFileRoute } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useMutation } from "@tanstack/react-query";
import { Check, Link2, ScanSearch, X } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { KV, Panel, Pill, ResultActions, ToolHeader, toText } from "@/components/apex/ui";
import { logEvent, trackJob } from "@/lib/apex-store";
import { RepList } from "@/components/apex/ThreatIntel";
import { UrlscanPanel } from "@/components/apex/UrlscanPanel";
import { urlScan } from "@/lib/network.functions";

export const Route = createFileRoute("/url")({
  head: () => ({ meta: [{ title: "URL Detector — APEX SENTINEL" }, { name: "description", content: "Check real URL reputation and inspect authorised websites privately through urlscan.io." }, { property: "og:title", content: "URL Detector — APEX SENTINEL" }, { property: "og:description", content: "Consent-based threat reputation and private website inspections." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: UrlPage,
});

function UrlPage() {
  const fn = useServerFn(urlScan);
  const [url, setUrl] = useState("");
  const [consent, setConsent] = useState(false);
  const m = useMutation({ mutationFn: (u: string) => trackJob("URL Detector", () => fn({ data: { url: u, consent: true } })), onSuccess: (r) => { if (r.ok && r.verdict !== "No known threats detected" && r.verdict !== "Unknown") logEvent(r.verdict === "Known malicious" ? "critical" : "warning", "URL Detector", `${r.verdict}: ${r.domain}`); } });
  const d = m.data;
  return (
    <div>
      <ToolHeader icon={Link2} title="URL Detector" desc="Safely inspect a link without opening it yourself" />
      <Panel className="mb-4">
        <form className="flex flex-col gap-2 sm:flex-row" onSubmit={(e) => { e.preventDefault(); if (consent) m.mutate(url.trim()); }}>
          <Input value={url} onChange={(e) => { setUrl(e.target.value); setConsent(false); }} placeholder="https://example.com/path" aria-label="URL to analyse" className="h-11" />
          <Button type="submit" className="h-11" disabled={!consent || m.isPending || url.trim().length < 3}><ScanSearch />{m.isPending ? "Analysing…" : "Analyse"}</Button>
        </form>
        <label className="mt-3 flex items-start gap-2 text-sm"><Checkbox aria-label="Consent to reputation lookups" checked={consent} onCheckedChange={v => setConsent(v === true)} className="mt-0.5"/><span>I consent to sending this URL to VirusTotal, Google Safe Browsing and URLhaus for reputation lookups. Do not include confidential tokens or personal data.</span></label>
      </Panel>
      <div className="mb-4"><UrlscanPanel url={url.trim()} /></div>
      {m.isError && <Panel><p className="font-medium text-destructive">Analysis failed. Check the URL and try again.</p></Panel>}
      {d && !d.ok && <Panel><p className="font-medium text-destructive">{d.error}</p></Panel>}
      {d?.ok && (() => {
        const t = d.verdict === "Known malicious" ? "critical" : d.verdict === "Suspicious" ? "warning" : d.verdict === "Unknown" ? "neutral" : "success";
        const rows: [string, string | number | null][] = [
          ["Submitted URL", d.input], ["Domain", d.domain], ["Serving IPs", d.servingIps.join(", ") || null], ["HTTP status", d.status], ["URL scheme", d.https ? "HTTPS (TLS not tested)" : "HTTP"],
          ["Response time", d.responseMs == null ? null : `${d.responseMs} ms`], ["Content type", d.contentType], ["Server", d.server], ["Redirects", d.status == null ? "Not inspected" : d.redirects.length],
          ["Registrar", d.rdap?.registrar ?? null], ["Registered", d.rdap?.created ? new Date(d.rdap.created).toLocaleDateString() : null], ["Domain age", d.rdap?.ageDays != null ? `${d.rdap.ageDays} days` : null], ["Checked", new Date(d.checkedAt).toLocaleString()],
        ];
        return (
          <div className="space-y-4">
            <Panel>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div><p className="text-sm text-muted-foreground">Assessment</p><p className="text-2xl font-extrabold">{d.verdict}</p></div>
                <div className="text-right"><Pill t={t}>Pattern risk {d.riskScore}/100</Pill></div>
              </div>
              <p className="mt-2 text-sm text-warning">{d.inspection}</p>
               <p className="mt-2 text-xs text-muted-foreground">No scan can guarantee a site is safe. "No known threats" means it is not on the reputation lists we checked.</p>
            </Panel>
            <Panel title="Details"><KV rows={rows} /></Panel>
            {d.redirects.length > 0 && <Panel title="Redirect chain"><ol className="space-y-1 text-sm">{d.redirects.map((r, i) => <li key={i} className="break-all"><Pill t="neutral">{r.status}</Pill> {r.url}</li>)}<li className="break-all"><Pill t="success">{d.status}</Pill> {d.finalUrl}</li></ol></Panel>}
            <Panel title="Suspicious pattern checks">{d.flags.length ? <ul className="list-disc space-y-1 pl-5 text-sm">{d.flags.map((f) => <li key={f}>{f}</li>)}</ul> : <p className="text-sm text-success font-medium">No suspicious URL patterns found.</p>}</Panel>
            <Panel title="Reputation lookups"><RepList sources={d.reputation} /></Panel>

            <Panel title="Security headers">{d.headers.length === 0 && <p className="text-sm text-muted-foreground">Not inspected here — use Website inspection (urlscan.io) above for observed headers.</p>}<ul className="divide-y text-sm">{d.headers.map((h) => <li key={h.name} className="flex items-center justify-between gap-3 py-2"><span className="font-mono">{h.name}</span>{h.present ? <Check className="h-4 w-4 text-success" aria-label="present" /> : <X className="h-4 w-4 text-destructive" aria-label="missing" />}</li>)}</ul></Panel>
            <ResultActions tool="url" title={`URL ${d.domain}`} data={d} text={toText(rows)} />
          </div>
        );
      })()}
    </div>
  );
}
