import { createFileRoute } from "@tanstack/react-router";
import { Settings } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Panel, ToolHeader } from "@/components/apex/ui";
import { ProviderStatusPanel } from "@/components/apex/ThreatIntel";
import { clearEvents, clearReports } from "@/lib/apex-store";

export const Route = createFileRoute("/settings")({
  head: () => ({ meta: [{ title: "Settings — APEX SENTINEL" }, { name: "description", content: "Choose light or dark mode and manage data stored on your device." }, { property: "og:title", content: "Settings — APEX SENTINEL" }, { property: "og:description", content: "Appearance and privacy controls." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: SettingsPage,
});

function SettingsPage() {
  const [dark, setDark] = useState(false);
  useEffect(() => setDark(document.documentElement.classList.contains("dark")), []);
  const toggle = (v: boolean) => { setDark(v); document.documentElement.classList.toggle("dark", v); localStorage.setItem("apex.theme", v ? "dark" : "light"); };
  return (
    <div className="max-w-2xl">
      <ToolHeader icon={Settings} title="Settings" desc="Appearance and privacy" />
      <div className="space-y-4">
        <Panel title="Appearance"><label className="flex items-center justify-between text-sm font-medium">Dark mode<Switch checked={dark} onCheckedChange={toggle} aria-label="Dark mode" /></label></Panel>
        <ProviderStatusPanel />
        <Panel title="Your data">
          <p className="mb-3 text-sm text-muted-foreground">Local tool reports and event logs stay in this browser. Signed-in website inspections are saved in private cloud history, and submitted URLs are retained by urlscan.io according to its policy.</p>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" onClick={() => { clearReports(); toast.success("Saved reports deleted"); }}>Delete saved reports</Button>
            <Button variant="outline" onClick={() => { clearEvents(); toast.success("Event log cleared"); }}>Clear event log</Button>
          </div>
        </Panel>
      </div>
    </div>
  );
}
