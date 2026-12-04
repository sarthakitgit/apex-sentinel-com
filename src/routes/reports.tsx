import { createFileRoute } from "@tanstack/react-router";
import { Download, History, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Panel, Pill, ToolHeader } from "@/components/apex/ui";
import { ScanHistory } from "@/components/apex/ScanHistory";
import { clearReports, deleteReport, downloadJson, getReports, subscribe, type Report } from "@/lib/apex-store";

export const Route = createFileRoute("/reports")({
  head: () => ({ meta: [{ title: "Reports History — APEX SENTINEL" }, { name: "description", content: "Private cloud website scan history and local security reports." }, { property: "og:title", content: "Reports History — APEX SENTINEL" }, { property: "og:description", content: "Your saved security reports." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: ReportsPage,
});

function ReportsPage() {
  const [list, setList] = useState<Report[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => { const load = () => setList(getReports()); load(); return subscribe(load); }, []);
  return (
    <div>
      <ToolHeader icon={History} title="Reports History" desc="Private website inspections and local tool reports" />
      <ScanHistory />
      <h2 className="mb-3 mt-8 text-xl font-bold">Reports saved on this device</h2>
      {list.length === 0 ? <Panel><p className="text-sm text-muted-foreground">No saved reports yet. Run a tool and press “Save Report”.</p></Panel> : (
        <div className="space-y-3">
          <div className="flex justify-end"><Button variant="outline" size="sm" onClick={clearReports}><Trash2 />Delete all</Button></div>
          {list.map((r) => (
            <Panel key={r.id}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0"><p className="truncate font-bold">{r.title}</p><p className="text-xs text-muted-foreground"><Pill t="neutral">{r.tool}</Pill> {new Date(r.createdAt).toLocaleString()}</p></div>
                <div className="flex gap-1">
                  <Button size="sm" variant="outline" onClick={() => setOpen(open === r.id ? null : r.id)}>{open === r.id ? "Hide" : "View"}</Button>
                  <Button size="icon" variant="ghost" aria-label="Export report" onClick={() => downloadJson(`${r.tool}-${r.id}`, r)}><Download /></Button>
                  <Button size="icon" variant="ghost" aria-label="Delete report" onClick={() => deleteReport(r.id)}><Trash2 /></Button>
                </div>
              </div>
              {open === r.id && <pre className="mt-3 max-h-80 overflow-auto rounded-lg bg-muted p-3 text-xs">{JSON.stringify(r.data, null, 2)}</pre>}
            </Panel>
          ))}
        </div>
      )}
    </div>
  );
}
