import { createFileRoute } from "@tanstack/react-router";
import { FileText, Upload } from "lucide-react";
import { useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { KV, Panel, Pill, ResultActions, ToolHeader, toText } from "@/components/apex/ui";
import { trackJob } from "@/lib/apex-store";
import { useServerFn } from "@tanstack/react-start";
import { hashReputation } from "@/lib/network.functions";
import { entropy, hex, humanhash, identify, md5, suspiciousStrings } from "@/lib/file-analysis";

export const Route = createFileRoute("/files")({
  head: () => ({ meta: [{ title: "File Analysis — APEX SENTINEL" }, { name: "description", content: "Hash and inspect files locally: SHA-256, SHA-1, SHA-512, MD5, magic bytes, entropy and suspicious strings. Files never leave your device." }, { property: "og:title", content: "File Analysis — APEX SENTINEL" }, { property: "og:description", content: "Private, in-browser file analysis." }, { property: "og:type", content: "website" }] }),
  component: FilesPage,
});

type Result = { name: string; ext: string; size: number; mime: string; type: string; magic: string; mismatch: boolean; sha256: string; sha1: string; sha512: string; md5: string; human: string; entropy: number; modified: string; analysed: string; strings: string[] };
const MAX = 200 * 1024 * 1024;

function FilesPage() {
  const rep_fn = useServerFn(hashReputation);
  const [r, setR] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [vt, setVt] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);

  const analyse = async (f: File) => {
    setErr(""); setR(null); setVt(null);
    if (f.size > MAX) return setErr("File is larger than 200 MB.");
    setBusy(true);
    try {
      await trackJob("File Analysis", async () => {
        const buf = await f.arrayBuffer();
        const bytes = new Uint8Array(buf);
        const h = async (a: string) => hex(await crypto.subtle.digest(a, buf));
        const [sha256, sha1, sha512] = await Promise.all([h("SHA-256"), h("SHA-1"), h("SHA-512")]);
        const ext = f.name.includes(".") ? f.name.split(".").pop()!.toLowerCase() : "";
        const id = identify(bytes.slice(0, 16), ext);
        setR({ name: f.name, ext, size: f.size, mime: f.type || "unknown", type: id.type, magic: id.magic, mismatch: id.mismatch, sha256, sha1, sha512, md5: md5(bytes), human: humanhash(sha256), entropy: entropy(bytes), modified: new Date(f.lastModified).toLocaleString(), analysed: new Date().toLocaleString(), strings: suspiciousStrings(bytes) });
        try {
          const rep = await rep_fn({ data: { sha256 } });
          setVt(rep.detail);
        } catch { setVt("Reputation lookup unavailable"); }
      });
    } catch { setErr("Could not read this file."); } finally { setBusy(false); }
  };

  const rows: [string, string | number | null][] = r ? [
    ["File name", r.name], ["Extension", r.ext || "none"], ["Size", `${r.size.toLocaleString()} bytes`], ["Declared MIME", r.mime], ["Detected type", r.type], ["Magic bytes", r.magic],
    ["SHA-256", r.sha256], ["SHA-1", r.sha1], ["SHA-512", r.sha512], ["MD5", r.md5], ["Humanhash", r.human], ["Entropy", `${r.entropy.toFixed(3)} / 8.000 bits per byte`], ["Last modified", r.modified], ["Analysed", r.analysed],
  ] : [];
  return (
    <div>
      <ToolHeader icon={FileText} title="File Analysis" desc="Everything is computed in your browser — the file is never uploaded" />
      <Panel className="mb-4">
        <input ref={input} type="file" className="sr-only" aria-label="Choose file" onChange={(e) => { const f = e.target.files?.[0]; if (f) analyse(f); }} />
        <div onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); const f = e.dataTransfer.files[0]; if (f) analyse(f); }} className="grid place-items-center gap-3 rounded-xl border-2 border-dashed p-8 text-center">
          <Upload className="h-10 w-10 text-primary" />
          <p className="text-sm text-muted-foreground">Drag a file here or choose one (max 200 MB)</p>
          <Button onClick={() => input.current?.click()} disabled={busy}>{busy ? "Analysing…" : "Choose file"}</Button>
        </div>
        {err && <p className="mt-3 text-sm font-medium text-destructive">{err}</p>}
      </Panel>
      {r && (
        <div className="space-y-4">
          <Panel>
            <div className="flex flex-wrap gap-2">
              {r.mismatch ? <Pill t="warning">Extension does not match content</Pill> : <Pill t="success">Extension matches content</Pill>}
              {r.entropy > 7.5 && <Pill t="warning">High entropy (packed/encrypted/compressed)</Pill>}
              {vt && <Pill t={/[1-9]\d* malicious|MalwareBazaar: (?!Not)/.test(vt) ? "critical" : /0 malicious/.test(vt) ? "success" : "neutral"}>{vt}</Pill>}
            </div>
            <div className="mt-3 text-sm"><p className="font-bold">Suspicious embedded strings</p>{r.strings.length ? <p className="font-mono text-warning">{r.strings.join(", ")}</p> : <p className="text-muted-foreground">None found in the first 5 MB.</p>}</div>
          </Panel>
          <Panel title="Metadata & hashes"><KV rows={rows.map(([k, v]) => [k, <span className={k.startsWith("SHA") || k === "MD5" ? "font-mono text-xs" : ""}>{v}</span>])} /></Panel>
          <ResultActions tool="file" title={`File ${r.name}`} data={{ ...r, reputation: vt }} text={toText(rows)} />
        </div>
      )}
    </div>
  );
}
