import { Link } from "@tanstack/react-router";
import { ArrowLeft, Copy, Download, Save } from "lucide-react";
import type { ReactNode } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { downloadJson, saveReport } from "@/lib/apex-store";
import { cn } from "@/lib/utils";

export function ToolHeader({ icon: Icon, title, desc }: { icon: React.ComponentType<{ className?: string }>; title: string; desc: string }) {
  return (
    <div className="mb-6">
      <Link to="/" className="mb-3 inline-flex items-center gap-1 text-sm font-medium text-muted-foreground hover:text-primary"><ArrowLeft className="h-4 w-4" />Dashboard</Link>
      <div className="flex items-center gap-3">
        <span className="grid h-12 w-12 shrink-0 place-items-center rounded-xl border bg-card text-primary shadow-card"><Icon className="h-6 w-6" /></span>
        <div className="min-w-0"><h1 className="text-2xl font-extrabold tracking-tight md:text-3xl">{title}</h1><p className="text-sm text-muted-foreground">{desc}</p></div>
      </div>
    </div>
  );
}

export function Panel({ title, children, className, action }: { title?: string; children: ReactNode; className?: string; action?: ReactNode }) {
  return (
    <section className={cn("min-w-0 rounded-2xl border bg-card p-4 shadow-card md:p-5", className)}>
      {(title || action) && <div className="mb-3 flex items-center justify-between gap-2"><h2 className="font-bold">{title}</h2>{action}</div>}
      {children}
    </section>
  );
}

export function KV({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="divide-y">
      {rows.map(([k, v]) => (
        <div key={k} className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-3 py-2 text-sm">
          <dt className="text-muted-foreground">{k}</dt>
          <dd className="min-w-0 break-words font-medium">{v ?? <span className="text-muted-foreground">Not available</span>}</dd>
        </div>
      ))}
    </dl>
  );
}

export function ResultActions({ tool, title, data, text }: { tool: string; title: string; data: unknown; text: string }) {
  return (
    <div className="flex flex-wrap gap-2">
      <Button variant="outline" size="sm" onClick={() => { navigator.clipboard.writeText(text); toast.success("Copied to clipboard"); }}><Copy />Copy</Button>
      <Button variant="outline" size="sm" onClick={() => downloadJson(`${tool}-${Date.now()}`, data)}><Download />Export</Button>
      <Button size="sm" onClick={() => { saveReport(tool, title, data); toast.success("Report saved to history"); }}><Save />Save Report</Button>
    </div>
  );
}

const tone = { success: "bg-success/12 text-success border-success/30", warning: "bg-warning/15 text-warning border-warning/40", critical: "bg-destructive/10 text-destructive border-destructive/30", neutral: "bg-muted text-muted-foreground border-border" };
export function Pill({ t, children }: { t: keyof typeof tone; children: ReactNode }) {
  return <span className={cn("inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-bold", tone[t])}>{children}</span>;
}
export const toText = (rows: [string, unknown][]) => rows.map(([k, v]) => `${k}: ${v ?? "n/a"}`).join("\n");
