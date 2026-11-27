const COMMON = ["123456","password","123456789","12345678","12345","qwerty","abc123","111111","1234567","iloveyou","admin","welcome","monkey","letmein","dragon","football","sunshine","princess","master","login","passw0rd","qwerty123","1q2w3e4r","000000","654321","superman","trustno1","baseball","shadow","michael","password1","123123","zaq12wsx","starwars","whatever","hello","freedom","computer","india123","asdfgh"];
const WORDS = ["password","admin","love","secret","dragon","monkey","summer","winter","qwerty","welcome","login","user","test","guest","india","master","hello","football","cricket","god"];
const SEQS = ["abcdefghijklmnopqrstuvwxyz","0123456789","qwertyuiop","asdfghjkl","zxcvbnm"];

export type Strength = { score: number; label: "Very Weak" | "Weak" | "Fair" | "Strong" | "Very Strong"; entropy: number; crackTime: string; issues: string[]; tips: string[]; classes: { lower: boolean; upper: boolean; digit: boolean; symbol: boolean } };

function fmt(sec: number) {
  if (sec < 1) return "instantly";
  const u: [number, string][] = [[31536000 * 100, "centuries"], [31536000, "years"], [2592000, "months"], [86400, "days"], [3600, "hours"], [60, "minutes"], [1, "seconds"]];
  for (const [s, n] of u) if (sec >= s) return n === "centuries" ? "centuries" : `${Math.round(sec / s)} ${n}`;
  return "instantly";
}

export function analyzePassword(pw: string): Strength {
  const classes = { lower: /[a-z]/.test(pw), upper: /[A-Z]/.test(pw), digit: /\d/.test(pw), symbol: /[^A-Za-z0-9]/.test(pw) };
  const pool = (classes.lower ? 26 : 0) + (classes.upper ? 26 : 0) + (classes.digit ? 10 : 0) + (classes.symbol ? 33 : 0);
  let entropy = pw.length * Math.log2(Math.max(pool, 1));
  const issues: string[] = [], tips: string[] = [];
  const low = pw.toLowerCase();
  if (COMMON.includes(low)) { issues.push("This is one of the most common passwords"); entropy = Math.min(entropy, 5); }
  if (/(.)\1{2,}/.test(pw)) { issues.push("Contains repeated characters (e.g. aaa)"); entropy -= 10; }
  for (const s of SEQS) for (let i = 0; i + 3 <= s.length; i++) {
    const seg = s.slice(i, i + 3);
    if (low.includes(seg) || low.includes([...seg].reverse().join(""))) { issues.push("Contains a sequential pattern (e.g. abc, 123, qwe)"); entropy -= 8; i = s.length; }
  }
  const w = WORDS.find((x) => low.replace(/[@4]/g, "a").replace(/0/g, "o").replace(/[1!]/g, "i").replace(/3/g, "e").replace(/\$|5/g, "s").includes(x));
  if (w) { issues.push(`Contains a common dictionary word ("${w}")`); entropy = Math.min(entropy - 12, 34); }
  if (/(19|20)\d{2}/.test(pw)) { issues.push("Contains a year, which is easy to guess"); entropy -= 6; }
  entropy = Math.max(0, Math.round(entropy));
  if (pw.length < 12) tips.push("Use at least 12–16 characters");
  if (!classes.upper || !classes.lower) tips.push("Mix upper- and lower-case letters");
  if (!classes.digit) tips.push("Add numbers");
  if (!classes.symbol) tips.push("Add symbols such as ! # % &");
  if (issues.length) tips.push("Avoid common words, patterns and personal dates");
  tips.push("Use a unique password for every account and a password manager");
  const score = entropy < 28 ? 0 : entropy < 40 ? 1 : entropy < 60 ? 2 : entropy < 80 ? 3 : 4;
  const label = (["Very Weak", "Weak", "Fair", "Strong", "Very Strong"] as const)[score]!;
  // Offline fast-hash attack at 10 billion guesses/second, average case
  const crackTime = fmt(Math.pow(2, entropy) / 2 / 1e10);
  return { score, label, entropy, crackTime, issues: pw ? issues : [], tips, classes };
}

function randInt(max: number) { const a = new Uint32Array(1); crypto.getRandomValues(a); return a[0]! % max; }
export function generatePassword(len = 20, sets = { lower: true, upper: true, digit: true, symbol: true }) {
  const chars = (sets.lower ? "abcdefghijkmnopqrstuvwxyz" : "") + (sets.upper ? "ABCDEFGHJKLMNPQRSTUVWXYZ" : "") + (sets.digit ? "23456789" : "") + (sets.symbol ? "!@#$%^&*-_=+?" : "");
  const pool = chars || "abcdefghijkmnopqrstuvwxyz";
  return Array.from({ length: len }, () => pool[randInt(pool.length)]).join("");
}
const PHRASE = ["anchor","bamboo","canyon","delta","ember","falcon","glacier","harbor","island","jungle","kernel","lantern","meadow","nebula","orbit","pebble","quartz","river","summit","thunder","umbra","velvet","willow","xenon","yonder","zephyr","cobalt","maple","prism","raven","saffron","tundra","violet","walnut","copper","marble","onyx","pixel","sierra","topaz"];
export function generatePassphrase(words = 5) {
  return Array.from({ length: words }, () => PHRASE[randInt(PHRASE.length)]).join("-") + "-" + randInt(100);
}

export async function sha1Hex(s: string) {
  const h = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}
/** k-anonymity lookup: only the first 5 hash characters leave the device. */
export async function breachCount(pw: string): Promise<number> {
  const h = await sha1Hex(pw);
  const res = await fetch(`https://api.pwnedpasswords.com/range/${h.slice(0, 5)}`, { headers: { "Add-Padding": "true" } });
  if (!res.ok) throw new Error("Breach service unavailable");
  const line = (await res.text()).split("\n").find((l) => l.startsWith(h.slice(5)));
  return line ? parseInt(line.split(":")[1] ?? "0", 10) : 0;
}
