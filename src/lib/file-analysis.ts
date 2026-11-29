import { md5 as md5Digest } from "@noble/hashes/legacy.js";
export const hex = (b: ArrayBuffer | Uint8Array) => [...(b instanceof Uint8Array ? b : new Uint8Array(b))].map((x) => x.toString(16).padStart(2, "0")).join("");

// Established implementation: Web Crypto does not provide MD5.
export function md5(bytes: Uint8Array): string {
  return hex(md5Digest(bytes));
}

// Humanhash (zacharyvoase/humanhash) default wordlist subset of 256 words.
const HH = "ack alabama alanine alaska alpha angel apart april arizona arkansas artist asparagus aspen august autumn avocado bacon bakerloo batman beer berlin beryllium black blossom blue bluebird bravo bulldog burger butter california carbon cardinal carolina carpet cat ceiling charlie chicken coffee cola cold colorado comet connecticut crazy cup dakota december delaware delta diet don double early earth east echo edward eight eighteen eleven emma enemy equal failed fanta fifteen fillet finch fish five fix floor florida football four fourteen foxtrot freddie friend fruit gee georgia glucose golf green grey hamper happy harry hawaii helium high hot hotel hydrogen idaho illinois india indigo ink iowa island item jersey jig johnny juliet july jupiter kansas kentucky kilo king kitten lactose lake lamp lemon leopard lima lion lithium london louisiana low magazine magnesium maine mango march mars maryland massachusetts may mexico michigan mike minnesota mirror mississippi missouri mobile mockingbird monkey montana moon mountain muppet music nebraska neptune network nevada nine nineteen nitrogen north november nuts october ohio oklahoma one orange oranges oregon oscar oven oxygen papa paris pasta pennsylvania pip pizza pluto potato princess purple quebec queen quiet red river robert robin romeo rugby sad salami saturn september seven seventeen shade sierra single sink six sixteen skylark snake social sodium solar south spaghetti speaker spring stairway steak stream summer sweet table tango ten tennessee tennis texas thirteen three timing triple twelve twenty two uncle undress uniform uranus utah vegan venus vermont victor video violet virginia washington west whiskey white william winner winter wisconsin wolfram wyoming xray yankee yellow zebra zulu".split(" ");
export function humanhash(hexDigest: string, words = 4) {
  const bytes = (hexDigest.match(/../g) ?? []).map((h) => parseInt(h, 16));
  const seg = Math.floor(bytes.length / words);
  const out: number[] = [];
  for (let i = 0; i < words; i++) {
    const part = i === words - 1 ? bytes.slice(i * seg) : bytes.slice(i * seg, (i + 1) * seg);
    out.push(part.reduce((x, y) => x ^ y, 0));
  }
  return out.map((b) => HH[b] ?? "unknown").join("-");
}

export function entropy(bytes: Uint8Array) {
  if (!bytes.length) return 0;
  const f = new Array<number>(256).fill(0);
  for (const b of bytes) f[b] = (f[b] ?? 0) + 1;
  let e = 0;
  for (const c of f) if (c) { const p = c / bytes.length; e -= p * Math.log2(p); }
  return e;
}

const SIGS: { sig: number[]; type: string; exts: string[]; offset?: number }[] = [
  { sig: [0x4d, 0x5a], type: "Windows PE executable", exts: ["exe", "dll", "sys", "scr", "com"] },
  { sig: [0x7f, 0x45, 0x4c, 0x46], type: "ELF executable", exts: ["", "so", "elf", "bin", "o"] },
  { sig: [0x25, 0x50, 0x44, 0x46], type: "PDF document", exts: ["pdf"] },
  { sig: [0x50, 0x4b, 0x03, 0x04], type: "ZIP archive (also DOCX/XLSX/APK/JAR)", exts: ["zip", "docx", "xlsx", "pptx", "apk", "jar", "odt", "epub"] },
  { sig: [0x52, 0x61, 0x72, 0x21], type: "RAR archive", exts: ["rar"] },
  { sig: [0x37, 0x7a, 0xbc, 0xaf], type: "7-Zip archive", exts: ["7z"] },
  { sig: [0x1f, 0x8b], type: "GZIP archive", exts: ["gz", "tgz"] },
  { sig: [0x89, 0x50, 0x4e, 0x47], type: "PNG image", exts: ["png"] },
  { sig: [0xff, 0xd8, 0xff], type: "JPEG image", exts: ["jpg", "jpeg"] },
  { sig: [0x47, 0x49, 0x46, 0x38], type: "GIF image", exts: ["gif"] },
  { sig: [0x52, 0x49, 0x46, 0x46], type: "RIFF container (WAV/AVI/WEBP)", exts: ["wav", "avi", "webp"] },
  { sig: [0x49, 0x44, 0x33], type: "MP3 audio", exts: ["mp3"] },
  { sig: [0x66, 0x74, 0x79, 0x70], type: "MP4/MOV media", exts: ["mp4", "m4a", "mov", "heic"], offset: 4 },
  { sig: [0xd0, 0xcf, 0x11, 0xe0], type: "Legacy MS Office (OLE)", exts: ["doc", "xls", "ppt", "msi"] },
  { sig: [0x23, 0x21], type: "Script with shebang", exts: ["sh", "py", "pl", "rb", ""] },
];

export function identify(head: Uint8Array, ext: string) {
  for (const s of SIGS) {
    const off = s.offset ?? 0;
    if (s.sig.every((b, i) => head[off + i] === b)) return { type: s.type, matched: true, mismatch: !s.exts.includes(ext), magic: hex(head.slice(0, 8)).toUpperCase().replace(/(..)/g, "$1 ").trim() };
  }
  return { type: "Unknown / plain data", matched: false, mismatch: false, magic: hex(head.slice(0, 8)).toUpperCase().replace(/(..)/g, "$1 ").trim() };
}

const SUS = [/powershell/i, /cmd\.exe/i, /eval\(/i, /base64_decode/i, /CreateRemoteThread/, /VirtualAlloc/, /WScript\.Shell/i, /\/bin\/sh/, /wget\s+http/i, /curl\s+http/i, /keylog/i, /mimikatz/i, /\/JavaScript/, /\/OpenAction/, /<script/i];
export function suspiciousStrings(bytes: Uint8Array) {
  const text = new TextDecoder("latin1").decode(bytes.slice(0, 5_000_000));
  return SUS.filter((r) => r.test(text)).map((r) => r.source.replace(/\\/g, ""));
}
