import { createFileRoute, Link } from "@tanstack/react-router";
import { ChevronRight } from "lucide-react";
import { ScanHistory } from "@/components/apex/ScanHistory";
import { ProviderStatusPanel } from "@/components/apex/ThreatIntel";
import { TOOLS } from "@/components/apex/tools";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "APEX SENTINEL — Main Dashboard" },
      { name: "description", content: "Eight working cybersecurity tools in one place: IP info, URL detector, port scanner, password checker, file analysis and live monitoring." },
      { property: "og:title", content: "APEX SENTINEL — Main Dashboard" },
      { property: "og:description", content: "All-in-one cybersecurity and system intelligence toolkit." },
      { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Dashboard,
});

function Dashboard() {
  return (
    <div>
      <h1 className="text-3xl font-extrabold tracking-tight md:text-4xl">Main Dashboard</h1>
      <h2 className="mb-4 mt-6 text-xl font-bold md:text-2xl">Tools</h2>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 md:gap-5">
        {TOOLS.map((t) => (
          <Link key={t.to} to={t.to} className="group flex min-h-40 flex-col items-center justify-center gap-3 rounded-2xl border bg-card p-3 text-center shadow-card transition hover:-translate-y-0.5 hover:border-primary md:min-h-52 md:p-6">
            <t.icon className="h-11 w-11 text-primary md:h-14 md:w-14" strokeWidth={1.6} />
            <span className="text-base font-bold leading-tight md:text-xl">{t.name}</span>
            <span className="hidden text-sm text-muted-foreground md:block">{t.desc}</span>
            <ChevronRight className="hidden h-4 w-4 text-primary opacity-0 transition group-hover:opacity-100 md:block" />
          </Link>
        ))}
      </div>
      <div className="mt-6"><ProviderStatusPanel /></div>
      <ScanHistory compact />
      <p className="mt-6 text-sm text-muted-foreground">Everything runs on real data sources. Local tool reports stay on this device. Signed-in website inspections have private cloud history.</p>
    </div>
  );
}
