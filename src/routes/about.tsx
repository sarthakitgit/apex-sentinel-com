import { createFileRoute } from "@tanstack/react-router";
import { Info } from "lucide-react";
import { Panel, ToolHeader } from "@/components/apex/ui";

export const Route = createFileRoute("/about")({
  head: () => ({ meta: [{ title: "About — APEX SENTINEL" }, { name: "description", content: "What APEX SENTINEL does, where its data comes from, and its privacy and safety limits." }, { property: "og:title", content: "About — APEX SENTINEL" }, { property: "og:description", content: "Data sources, privacy and limits." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: AboutPage,
});

function AboutPage() {
  return (
    <div className="max-w-3xl">
      <ToolHeader icon={Info} title="About APEX SENTINEL" desc="Cybersecurity and system intelligence toolkit" />
      <div className="space-y-4">
        <Panel title="Data sources"><ul className="list-disc space-y-1 pl-5 text-sm"><li>IP data: ipwho.is (HTTPS); reverse DNS and domain lookups via Cloudflare DNS-over-HTTPS</li><li>URL checks: DNS, URL patterns and RDAP domain registration data, VirusTotal, Google Safe Browsing and abuse.ch URLhaus reputation; urlscan.io not configured</li><li>Breached passwords: Have I Been Pwned (k-anonymity range API)</li><li>File hashes: VirusTotal and URLhaus payload lookup by SHA-256 hash</li><li>IP and domain reputation: VirusTotal and URLhaus host history</li></ul></Panel>
        <Panel title="Privacy"><p className="text-sm">Passwords are analysed in your browser. Files are hashed in your browser and never uploaded; only the SHA-256 hash is looked up. Reports are saved only on your device.</p></Panel>
        <Panel title="Limits & responsible use"><ul className="list-disc space-y-1 pl-5 text-sm"><li>IP location is approximate and never an exact address.</li><li>Reputation lookups cannot prove a site or file is safe.</li><li>Browsers cannot read other processes on your device; use the pasted-report analysis instead.</li><li>Active port scanning and HTTP/redirect/TLS inspection require an isolated authorised service and are currently unavailable.</li><li>Only scan systems you own or have written permission to test.</li></ul></Panel>
      </div>
    </div>
  );
}
