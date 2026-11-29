import { describe, expect, it } from "vitest";
import { entropy, identify, md5 } from "@/lib/file-analysis";
import { clearEvents, getEvents, getServerEvents, trackJob } from "@/lib/apex-store";

describe("File analysis", () => {
  it("matches known MD5 vectors", () => {
    expect(md5(new TextEncoder().encode("abc"))).toBe("900150983cd24fb0d6963f7d28e17f72");
    expect(md5(new Uint8Array())).toBe("d41d8cd98f00b204e9800998ecf8427e");
  });
  it("does not certify unknown data as matching its extension", () => {
    expect(identify(new TextEncoder().encode("abc"), "exe").matched).toBe(false);
  });
  it("flags a known PDF signature disguised as an executable", () => {
    expect(identify(new TextEncoder().encode("%PDF-1.7"), "exe").mismatch).toBe(true);
  });
  it("calculates concrete byte entropy", () => {
    expect(entropy(new Uint8Array())).toBe(0);
    expect(entropy(Uint8Array.from({ length: 256 }, (_, i) => i))).toBe(8);
  });
});

describe("Live events", () => {
  it("keeps the server snapshot empty even after client events", async () => {
    clearEvents();
    await trackJob("Lookup", async () => ({ ok: true }));
    expect(getEvents().length).toBe(2);
    expect(getServerEvents()).toEqual([]);
  });
  it("does not report unsuccessful tools as completed", async () => {
    clearEvents();
    await trackJob("Lookup", async () => ({ ok: false }));
    expect(getEvents()[0]?.level).toBe("warning");
  });
});