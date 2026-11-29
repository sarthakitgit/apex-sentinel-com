import { entropy, hex, humanhash, identify, md5, suspiciousStrings } from "./file-analysis";

export type FileResult = {
  name: string; ext: string; size: number; mime: string; type: string; magic: string;
  matched: boolean; mismatch: boolean; sha256: string; sha1: string; sha512: string;
  md5: string; human: string; entropy: number; modified: string; analysed: string; strings: string[];
};

self.onmessage = async (event: MessageEvent<File>) => {
  try {
    const file = event.data;
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    const hash = async (algorithm: string) => hex(await crypto.subtle.digest(algorithm, buffer));
    const [sha256, sha1, sha512] = await Promise.all([hash("SHA-256"), hash("SHA-1"), hash("SHA-512")]);
    const ext = file.name.includes(".") ? (file.name.split(".").pop() ?? "").toLowerCase() : "";
    const id = identify(bytes.subarray(0, 16), ext);
    const result: FileResult = {
      name: file.name, ext, size: file.size, mime: file.type || "unknown", ...id,
      sha256, sha1, sha512, md5: md5(bytes), human: humanhash(sha256),
      entropy: entropy(bytes), modified: new Date(file.lastModified).toLocaleString(),
      analysed: new Date().toLocaleString(), strings: suspiciousStrings(bytes),
    };
    self.postMessage({ ok: true, result });
  } catch {
    self.postMessage({ ok: false });
  }
};