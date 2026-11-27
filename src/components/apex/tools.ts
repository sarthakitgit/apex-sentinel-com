import { Activity, FileText, Globe, KeyRound, Layers, Link2, List, Network } from "lucide-react";
export const TOOLS = [
  { to: "/ip", name: "IP Information", desc: "Geo, ASN & network intel", icon: Globe },
  { to: "/url", name: "URL Detector", desc: "Redirects, headers, reputation", icon: Link2 },
  { to: "/ports", name: "Port Scanner", desc: "Check exposed services", icon: Network },
  { to: "/password", name: "Password Checker", desc: "Strength & breach check", icon: KeyRound },
  { to: "/processes", name: "Process & Services Monitor", desc: "App jobs & system reports", icon: Layers },
  { to: "/files", name: "File Analysis", desc: "Hashes, magic bytes, entropy", icon: FileText },
  { to: "/logs", name: "Real-Time Log Detection", desc: "Live events & log parsing", icon: List },
  { to: "/monitor", name: "Real-Time System Monitoring", desc: "Device & network metrics", icon: Activity },
] as const;
