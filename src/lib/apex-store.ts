// Client-side, privacy-first storage for reports and app events (never sent to a server).
export type Report = { id: string; tool: string; title: string; createdAt: string; data: unknown };
export type LogLevel = "info" | "warning" | "critical";
export type AppEvent = { id: string; time: string; level: LogLevel; source: string; message: string };

const REPORTS_KEY = "apex.reports";
const listeners = new Set<() => void>();
let events: AppEvent[] = [];
const jobs = new Map<string, { name: string; startedAt: number }>();
let requestCount = 0;

const uid = () => (typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : String(Date.now() + Math.random()));
const emit = () => listeners.forEach((l) => l());
export const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };

export function logEvent(level: LogLevel, source: string, message: string) {
  events = [{ id: uid(), time: new Date().toISOString(), level, source, message }, ...events].slice(0, 500);
  emit();
}
const SERVER_EVENTS: AppEvent[] = [];
export const getEvents = () => events;
export const getServerEvents = () => SERVER_EVENTS;
export const clearEvents = () => { events = []; emit(); };

export async function trackJob<T>(name: string, fn: () => Promise<T>): Promise<T> {
  const id = uid();
  jobs.set(id, { name, startedAt: Date.now() });
  requestCount++;
  logEvent("info", name, "Started");
  emit();
  try {
    const r = await fn();
    const failed = typeof r === "object" && r !== null && "ok" in r && r.ok === false;
    logEvent(failed ? "warning" : "info", name, failed ? "Could not complete" : "Completed");
    return r;
  } catch (e) {
    logEvent("warning", name, `Failed: ${e instanceof Error ? e.message : String(e)}`);
    throw e;
  } finally {
    jobs.delete(id);
    emit();
  }
}
export const getJobs = () => [...jobs.entries()].map(([id, j]) => ({ id, ...j }));
export const getRequestCount = () => requestCount;

export function getReports(): Report[] {
  try { return JSON.parse(localStorage.getItem(REPORTS_KEY) ?? "[]") as Report[]; } catch { return []; }
}
export function saveReport(tool: string, title: string, data: unknown) {
  const r: Report = { id: uid(), tool, title, createdAt: new Date().toISOString(), data };
  localStorage.setItem(REPORTS_KEY, JSON.stringify([r, ...getReports()].slice(0, 200)));
  logEvent("info", tool, `Report saved: ${title}`);
  emit();
}
export function deleteReport(id: string) {
  localStorage.setItem(REPORTS_KEY, JSON.stringify(getReports().filter((r) => r.id !== id)));
  emit();
}
export function clearReports() { localStorage.removeItem(REPORTS_KEY); emit(); }

export function downloadJson(name: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${name.replace(/[^a-z0-9-_]+/gi, "_")}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

let installed = false;
export function installGlobalLogging() {
  if (installed || typeof window === "undefined") return;
  installed = true;
  window.addEventListener("error", (e) => logEvent("critical", "Browser", e.message || "Script error"));
  window.addEventListener("unhandledrejection", (e) => logEvent("critical", "Browser", `Unhandled promise rejection: ${String(e.reason)}`));
  window.addEventListener("online", () => logEvent("info", "Network", "Connection restored"));
  window.addEventListener("offline", () => logEvent("warning", "Network", "Device went offline"));
  document.addEventListener("visibilitychange", () => logEvent("info", "Session", `Tab ${document.visibilityState}`));
  try {
    new PerformanceObserver((list) => {
      for (const en of list.getEntries()) logEvent("warning", "Performance", `Long task blocked the page for ${Math.round(en.duration)} ms`);
    }).observe({ type: "longtask", buffered: false });
  } catch { /* unsupported */ }
  logEvent("info", "Session", "APEX SENTINEL session started");
}
