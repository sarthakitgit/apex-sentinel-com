import { useMutation, useQuery } from "@tanstack/react-query";
import { useServerFn } from "@tanstack/react-start";
import { Check, Radar, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Progress } from "@/components/ui/progress";
import { KV, Panel, Pill, ResultActions, toText } from "@/components/apex/ui";
import { logEvent, saveReport } from "@/lib/apex-store";
import { urlscanPoll, urlscanShot, urlscanStart } from "@/lib/network.functions";

type Vis = "private" | "unlisted" | "public";
const VIS: Record<Vis, string> = { private: "Private — only visible to your urlscan.io account", unlisted: "Unlisted — visible to urlscan.io security researchers", public: "Public — anyone can find this scan" };
const MAX_POLLS = 40;

export function UrlscanPanel({ url }: { url: string }) {
  const start = useServerFn(urlscanStart), poll = useServerFn(urlscanPoll), shot = useServerFn(urlscanShot);
  const [consent, setConsent] = useState(false);
  const [vis, setVis] = useState<Vis>("private");
  const [uuid, setUuid] = useState<string | null>(null);
  const polls = useRef(0);
  const saved = useRef<string | null>(null);
  useEffect(() => { setUuid(null); setConsent(false); }, [url]);
  const submit = useMutation({
    mutationFn: () => start({ data: { url, visibility: vis, consent: true } }),
    onSuccess: (r) => { if (r.ok) { polls.current = 0; setUuid(r.uuid); logEvent("info", "urlscan.io", `Submitted ${new URL(url.includes("://") ? url : `https://${url}`).hostname} (${vis})`); } else logEvent("warning", "urlscan.io", r.error); },
  });
  const res = useQuery({
    queryKey: ["urlscan", uuid], enabled: !!uuid,
    queryFn: () => { polls.current++; return poll({ data: { uuid: uuid! } }); },
    refetchInterval: (q) => (q.state.data?.state === "pending" && polls.current < MAX_POLLS ? 4000 : false),
  });
  const done = res.data?.state === "done" ? res.data.report : null;
  const img = useQuery({ queryKey: ["urlscan-shot", uuid], enabled: !!done, queryFn: () => shot({ data: { uuid: uuid! } }), staleTime: Infinity, retry: 2 });
  useEffect(() => {
    if (!done || saved.current === done.uuid) return;
    saved.current = done.uuid;
    saveReport("url", `urlscan.io ${done.page.domain}`, done);
    logEvent(done.verdict.malicious ? "critical" : "info", "urlscan.io", `${done.verdict.malicious ? "Malicious verdict" : "Scan complete"}: ${done.page.domain}`);
  }, [done]);
  const timedOut = res.data?.state === "pending" && polls.current >= MAX_POLLS;
  const scanning = submit.isPending || (!!uuid && !done && res.data?.state !== "error" && !timedOut);

  return (
    <Panel title="Website inspection (urlscan.io)">
      {!uuid && (
        <div className="space-y-3 text-sm">
          <p className="text-muted-foreground">urlscan.io visits the link in an isolated browser and records a screenshot, redirects, response headers and every resource the page loads. The URL is sent to urlscan.io.</p>
          <label className="block font-medium">Scan visibility
            <select value={vis} onChange={(e) => setVis(e.target.value as Vis)} className="mt-1 block h-10 w-full rounded-md border bg-background px-3" aria-label="Scan visibility">
              {(Object.keys(VIS) as Vis[]).map((k) => <option key={k} value={k}>{VIS[k]}</option>)}
            </select>
          </label>
          {vis !== "private" && <p className="text-warning">Do not use {vis} visibility for links containing tokens, personal data or internal pages.</p>}
          <label className="flex items-start gap-2"><Checkbox checked={consent} onCheckedChange={(v) => setConsent(v === true)} aria-label="Consent to submit URL" className="mt-0.5" /><span>I'm authorised to inspect this link and agree to send it to urlscan.io.</span></label>
          <Button disabled={!consent || submit.isPending} onClick={() => submit.mutate()}><Radar />{submit.isPending ? "Submitting…" : "Inspect website"}</Button>
          {submit.data && !submit.data.ok && <p className="font-medium text-destructive">{submit.data.error}</p>}
          {submit.isError && <p className="font-medium text-destructive">Submission failed. Try again.</p>}
        </div>
      )}
      {scanning && uuid && <div className="space-y-2 text-sm"><p>Scanning in urlscan.io's isolated browser… this usually takes 10–30 seconds.</p><Progress value={Math.min(95, polls.current * 8)} aria-label="Scan progress" /></div>}
      {timedOut && <p className="text-sm text-destructive">The scan is taking longer than expected. <Button variant="link" className="px-1" onClick={() => { polls.current = 0; void res.refetch(); }}>Check again</Button></p>}
      {res.data?.state === "error" && <p className="text-sm font-medium text-destructive">{res.data.error}</p>}
      {done && (() => {
        const p = done.page;
        const rows: [string, string | number | null][] = [["Final URL", p.url], ["Page title", p.title], ["HTTP status", p.status], ["Content type", p.mimeType], ["Server", p.server], ["IP address", p.ip], ["ASN", p.asn], ["Country", p.country], ["TLS issuer", p.tlsIssuer], ["TLS validity", p.tlsValidDays != null ? `${p.tlsValidDays} days` : null], ["Domain age", p.domainAgeDays != null ? `${p.domainAgeDays} days` : null], ["Requests", done.stats.requests], ["Domains contacted", done.stats.domains], ["IPs contacted", done.stats.ips], ["Certificates", done.stats.certificates], ["Visibility", done.visibility], ["Scanned", new Date(done.scannedAt).toLocaleString()]];
        return (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Pill t={done.verdict.malicious ? "critical" : "success"}>{done.verdict.malicious ? "urlscan.io verdict: malicious" : "urlscan.io verdict: no malicious verdict"}</Pill>
              {done.verdict.categories.map((c) => <Pill key={c} t="warning">{c}</Pill>)}
              {done.verdict.brands.filter(Boolean).map((b) => <Pill key={b} t="warning">Targets brand: {b}</Pill>)}
              <a href={done.reportUrl} target="_blank" rel="noreferrer noopener" className="text-sm font-medium text-primary underline">Full report on urlscan.io</a>
            </div>
            {img.isPending ? <p className="text-sm text-muted-foreground">Loading screenshot…</p> : img.data?.image ? <img src={img.data.image} alt={`Screenshot of ${p.domain}`} width={1280} height={1024} className="w-full rounded-xl border" /> : <p className="text-sm text-muted-foreground">Screenshot not available.</p>}
            <KV rows={rows} />
            <div><p className="mb-1 font-bold text-sm">Redirect chain</p>{done.redirects.length ? <ol className="space-y-1 text-sm">{done.redirects.map((r, i) => <li key={i} className="break-all"><Pill t="neutral">{r.status}</Pill> {r.url}</li>)}<li className="break-all"><Pill t="success">{p.status}</Pill> {p.url}</li></ol> : <p className="text-sm text-muted-foreground">No redirects observed.</p>}</div>
            <div><p className="mb-1 font-bold text-sm">Security headers (observed)</p><ul className="divide-y text-sm">{done.headers.map((h) => <li key={h.name} className="flex items-center justify-between gap-3 py-2"><span className="font-mono">{h.name}</span>{h.present ? <Check className="h-4 w-4 shrink-0 text-success" aria-label="present" /> : <X className="h-4 w-4 shrink-0 text-destructive" aria-label="missing" />}</li>)}</ul></div>
            <details className="text-sm"><summary className="cursor-pointer font-bold">Observed resources ({done.resources.length})</summary><ul className="mt-2 max-h-80 space-y-1 overflow-auto">{done.resources.map((r, i) => <li key={i} className="break-all font-mono text-xs">{r.status ?? "—"} · {r.type || "other"} · {r.url}</li>)}</ul></details>
            <details className="text-sm"><summary className="cursor-pointer font-bold">Domains contacted ({done.domains.length})</summary><p className="mt-2 break-all font-mono text-xs">{done.domains.join(", ")}</p></details>
            <ResultActions tool="url" title={`urlscan.io ${p.domain}`} data={done} text={toText(rows)} />
          </div>
        );
      })()}
    </Panel>
  );
}
