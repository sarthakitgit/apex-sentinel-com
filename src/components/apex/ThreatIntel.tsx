import { useQuery } from "@tanstack/react-query";
import { useServerFn } from "@tanstack/react-start";
import { KV, Panel, Pill } from "@/components/apex/ui";
import { threatProviderStatus } from "@/lib/network.functions";
import type { Rep } from "@/lib/reputation-types";

export const levelTone = (l: Rep["level"]) => (l === "malicious" ? "critical" : l === "suspicious" ? "warning" : l === "clean" ? "success" : "neutral") as "critical" | "warning" | "success" | "neutral";

export function RepList({ sources }: { sources: Rep[] }) {
  return <KV rows={sources.map((r) => [r.source, <Pill t={levelTone(r.level)}>{r.verdict}</Pill>])} />;
}

export function ProviderStatusPanel() {
  const fn = useServerFn(threatProviderStatus);
  const q = useQuery({ queryKey: ["threat-provider-status"], queryFn: () => fn(), staleTime: 5 * 60_000 });
  return (
    <Panel title="Threat intelligence connections">
      {q.isPending && <p className="text-sm text-muted-foreground">Testing connections…</p>}
      {q.isError && <p className="text-sm text-destructive">Connection status unavailable.</p>}
      {q.data && <KV rows={q.data.map((p) => [p.name, <Pill t={p.connected ? "success" : p.configured ? "critical" : "neutral"}>{p.detail}</Pill>])} />}
    </Panel>
  );
}
