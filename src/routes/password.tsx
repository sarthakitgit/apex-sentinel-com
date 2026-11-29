import { createFileRoute } from "@tanstack/react-router";
import { Check, Copy, Eye, EyeOff, KeyRound, RefreshCw, ShieldAlert, X } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Slider } from "@/components/ui/slider";
import { Panel, Pill, ToolHeader, KV } from "@/components/apex/ui";
import { analyzePassword, breachCount, generatePassphrase, generatePassword } from "@/lib/password";
import { trackJob } from "@/lib/apex-store";

export const Route = createFileRoute("/password")({
  head: () => ({ meta: [{ title: "Password Checker — APEX SENTINEL" }, { name: "description", content: "Check password strength locally, generate secure passwords and passphrases, and test for known breaches privately." }, { property: "og:title", content: "Password Checker — APEX SENTINEL" }, { property: "og:description", content: "Private password strength and breach checking." }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: PasswordPage,
});

const BAR = ["bg-destructive", "bg-destructive", "bg-warning", "bg-success", "bg-success"];

function PasswordPage() {
  const [pw, setPw] = useState("");
  const [show, setShow] = useState(false);
  const [breach, setBreach] = useState<{ n?: number; err?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [len, setLen] = useState(20);
  const [gen, setGen] = useState(() => "");
  const a = useMemo(() => analyzePassword(pw), [pw]);
  const copy = (t: string) => { navigator.clipboard.writeText(t); toast.success("Copied"); };
  const check = async () => {
    setBusy(true);
    try { setBreach({ n: await trackJob("Breach check", () => breachCount(pw)) }); } catch { setBreach({ err: "Breach service unavailable right now." }); } finally { setBusy(false); }
  };
  return (
    <div>
      <ToolHeader icon={KeyRound} title="Password Checker" desc="Analysis runs in your browser — your password is never sent anywhere" />
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Check strength">
          <div className="relative">
            <Input type={show ? "text" : "password"} value={pw} onChange={(e) => { setPw(e.target.value); setBreach(null); }} placeholder="Type a password to test" aria-label="Password" className="h-11 pr-11" autoComplete="off" />
            <button type="button" onClick={() => setShow(!show)} aria-label={show ? "Hide password" : "Show password"} className="absolute right-3 top-3 text-muted-foreground">{show ? <EyeOff className="h-5 w-5" /> : <Eye className="h-5 w-5" />}</button>
          </div>
          {pw && (
            <div className="mt-4 space-y-4">
              <div>
                <div className="mb-1 flex justify-between text-sm font-bold"><span>{a.label}</span><span className="text-muted-foreground">{a.entropy} bits</span></div>
                <div className="flex gap-1" role="meter" aria-valuenow={a.score + 1} aria-valuemin={1} aria-valuemax={5} aria-label="Strength">{[0, 1, 2, 3, 4].map((i) => <div key={i} className={`h-2 flex-1 rounded-full ${i <= a.score ? BAR[a.score] : "bg-muted"}`} />)}</div>
              </div>
              <KV rows={[["Length", `${pw.length} characters`], ["Est. time to crack*", a.crackTime], ["Lowercase", a.classes.lower ? <Check className="h-4 w-4 text-success" /> : <X className="h-4 w-4 text-destructive" />], ["Uppercase", a.classes.upper ? <Check className="h-4 w-4 text-success" /> : <X className="h-4 w-4 text-destructive" />], ["Numbers", a.classes.digit ? <Check className="h-4 w-4 text-success" /> : <X className="h-4 w-4 text-destructive" />], ["Symbols", a.classes.symbol ? <Check className="h-4 w-4 text-success" /> : <X className="h-4 w-4 text-destructive" />]]} />
              <p className="text-xs text-muted-foreground">*Offline attack at 10 billion guesses/second against a fast hash. A heuristic estimate, not a guarantee.</p>
              {a.issues.length > 0 && <div className="rounded-lg bg-destructive/10 p-3 text-sm"><p className="mb-1 flex items-center gap-1 font-bold text-destructive"><ShieldAlert className="h-4 w-4" />Weaknesses found</p><ul className="list-disc pl-5">{a.issues.map((i) => <li key={i}>{i}</li>)}</ul></div>}
              <div><p className="mb-1 text-sm font-bold">Recommendations</p><ul className="list-disc space-y-0.5 pl-5 text-sm">{a.tips.map((t) => <li key={t}>{t}</li>)}</ul></div>
              <div>
                <Button variant="outline" onClick={check} disabled={busy}>{busy ? "Checking…" : "Check known breaches"}</Button>
                <p className="mt-1 text-xs text-muted-foreground">Uses Have I Been Pwned k-anonymity: only the first 5 characters of a SHA-1 hash leave your device.</p>
                {breach?.err && <p className="mt-2 text-sm text-destructive">{breach.err}</p>}
                {breach?.n != null && (breach.n > 0 ? <Pill t="critical">Seen in {breach.n.toLocaleString()} data breaches — do not use</Pill> : <Pill t="success">Not found in known breaches</Pill>)}
              </div>
            </div>
          )}
        </Panel>
        <Panel title="Generator">
          <div className="space-y-4">
            <div>
              <p className="mb-2 text-sm font-medium">Length: {len}</p>
              <Slider min={8} max={64} step={1} value={[len]} onValueChange={(v) => setLen(v[0] ?? 20)} aria-label="Length" />
            </div>
            <div className="flex flex-wrap gap-2">
              <Button onClick={() => setGen(generatePassword(len))}><RefreshCw />Generate password</Button>
              <Button variant="outline" onClick={() => setGen(generatePassphrase(5))}>Generate passphrase</Button>
            </div>
            {gen && (
              <div className="flex items-center gap-2 rounded-lg border bg-muted p-3">
                <code className="min-w-0 flex-1 break-all font-mono text-sm">{gen}</code>
                <Button size="icon" variant="ghost" onClick={() => copy(gen)} aria-label="Copy generated"><Copy /></Button>
                <Button size="sm" variant="outline" onClick={() => { setPw(gen); setBreach(null); }}>Test it</Button>
              </div>
            )}
            <p className="text-xs text-muted-foreground">Generated with your browser's cryptographically secure random number generator (Web Crypto).</p>
          </div>
        </Panel>
      </div>
    </div>
  );
}
