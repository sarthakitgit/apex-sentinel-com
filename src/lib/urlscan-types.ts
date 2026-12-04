export type UrlscanReport = {
  uuid: string; visibility: string; reportUrl: string; scannedAt: string;
  page: { url: string; domain: string; ip: string | null; country: string | null; asn: string | null; server: string | null; status: string | null; title: string | null; mimeType: string | null; tlsIssuer: string | null; tlsValidDays: number | null; domainAgeDays: number | null };
  redirectsInspected: boolean; headersInspected: boolean;
  redirects: { url: string; status: number }[];
  headers: { name: string; present: boolean; value: string | null }[];
  verdict: { malicious: boolean | null; score: number | null; categories: string[]; brands: string[] };
  stats: { requests: number | null; domains: number | null; ips: number | null; countries: number | null; certificates: number | null };
  domains: string[]; ips: string[]; resources: { url: string; type: string; status: number | null }[];
};
