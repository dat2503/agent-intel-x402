import { fetchBoundedJson, type FetchLike } from "../lib/fetch";
import { validateDomain } from "../lib/security";

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohResponse {
  Status: number;
  Answer?: DohAnswer[];
}

interface RdapEntity {
  roles?: string[];
  vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>];
}

interface RdapResponse {
  ldhName?: string;
  status?: string[];
  events?: Array<{ eventAction?: string; eventDate?: string }>;
  nameservers?: Array<{ ldhName?: string }>;
  entities?: RdapEntity[];
  secureDNS?: { delegationSigned?: boolean };
}

export interface SpfAnalysis {
  present: boolean;
  valid: boolean;
  record: string | null;
  allQualifier: "-all" | "~all" | "?all" | "+all" | "none";
  multipleRecords: boolean;
  mechanisms: string[];
}

export interface DmarcAnalysis {
  present: boolean;
  valid: boolean;
  record: string | null;
  policy: "reject" | "quarantine" | "none" | "unknown" | null;
  subdomainPolicy: string | null;
  pct: number | null;
  rua: string[];
  ruf: string[];
}

export interface DnsWhoisReport {
  domain: string;
  records: {
    A: string[];
    AAAA: string[];
    MX: string[];
    TXT: string[];
    NS: string[];
    CAA: string[];
    DMARC_TXT: string[];
  };
  spf: SpfAnalysis;
  dmarc: DmarcAnalysis;
  rdap: {
    available: boolean;
    registrar: string | null;
    status: string[];
    registeredAt: string | null;
    expiresAt: string | null;
    lastChangedAt: string | null;
    nameservers: string[];
    dnssecSigned: boolean | null;
  };
  emailSecurityScore: number;
  emailSecurityGrade: "A" | "B" | "C" | "D" | "F";
  emailSecurityBreakdown: {
    mxPoints: number;
    spfPoints: number;
    dmarcPoints: number;
    caaPoints: number;
    notes: string[];
  };
}

function unquoteTxt(data: string): string {
  // DoH TXT records may be wrapped in quotes or split across quoted chunks
  const trimmed = data.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/"\s+"/g, "")
      .replace(/\\"/g, '"');
  }
  return trimmed;
}

export function parseSpfRecords(txtRecords: string[]): SpfAnalysis {
  const spfRecords = txtRecords
    .map((r) => r.trim())
    .filter((r) => /^v=spf1(?:\s|$)/i.test(r));

  if (spfRecords.length === 0) {
    return {
      present: false,
      valid: false,
      record: null,
      allQualifier: "none",
      multipleRecords: false,
      mechanisms: [],
    };
  }

  const multipleRecords = spfRecords.length > 1;
  const record = spfRecords[0];
  const tokens = record.split(/\s+/).slice(1);

  let allQualifier: SpfAnalysis["allQualifier"] = "none";
  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower === "-all") allQualifier = "-all";
    else if (lower === "~all") allQualifier = "~all";
    else if (lower === "?all") allQualifier = "?all";
    else if (lower === "+all" || lower === "all") allQualifier = "+all";
  }

  return {
    present: true,
    valid: !multipleRecords,
    record,
    allQualifier,
    multipleRecords,
    mechanisms: tokens,
  };
}

export function parseDmarcRecords(dmarcTxtRecords: string[]): DmarcAnalysis {
  const dmarcRecord = dmarcTxtRecords
    .map((r) => r.trim())
    .find((r) => /^v=DMARC1\s*;/i.test(r));

  if (!dmarcRecord) {
    return {
      present: false,
      valid: false,
      record: null,
      policy: null,
      subdomainPolicy: null,
      pct: null,
      rua: [],
      ruf: [],
    };
  }

  const tags = new Map<string, string>();
  for (const part of dmarcRecord.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    const val = part.slice(eq + 1).trim();
    if (key) tags.set(key, val);
  }

  const rawPolicy = tags.get("p")?.toLowerCase() ?? null;
  let policy: DmarcAnalysis["policy"] = null;
  if (rawPolicy === "reject" || rawPolicy === "quarantine" || rawPolicy === "none") {
    policy = rawPolicy;
  } else if (rawPolicy) {
    policy = "unknown";
  }

  const rawPct = tags.get("pct");
  const pct = rawPct !== undefined && /^\d+$/.test(rawPct) ? Number(rawPct) : 100;

  const splitUriList = (raw: string | undefined): string[] =>
    raw
      ? raw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : [];

  return {
    present: true,
    valid: policy === "reject" || policy === "quarantine" || policy === "none",
    record: dmarcRecord,
    policy,
    subdomainPolicy: tags.get("sp")?.toLowerCase() ?? null,
    pct,
    rua: splitUriList(tags.get("rua")),
    ruf: splitUriList(tags.get("ruf")),
  };
}

export function computeEmailSecurityScore(input: {
  mx: string[];
  caa: string[];
  spf: SpfAnalysis;
  dmarc: DmarcAnalysis;
}): {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  breakdown: {
    mxPoints: number;
    spfPoints: number;
    dmarcPoints: number;
    caaPoints: number;
    notes: string[];
  };
} {
  const notes: string[] = [];

  // MX (10 pts)
  const mxPoints = input.mx.length > 0 ? 10 : 0;
  if (mxPoints === 0) notes.push("No MX records found");

  // SPF (40 pts max)
  let spfPoints = 0;
  if (!input.spf.present) {
    notes.push("Missing SPF record");
  } else if (input.spf.multipleRecords) {
    spfPoints = 10;
    notes.push("Multiple SPF records detected (RFC 7208 PermError)");
  } else {
    spfPoints = 25;
    if (input.spf.allQualifier === "-all") {
      spfPoints += 15;
    } else if (input.spf.allQualifier === "~all") {
      spfPoints += 10;
    } else if (input.spf.allQualifier === "+all") {
      spfPoints -= 15;
      notes.push("SPF uses unsafe +all qualifier");
    } else {
      notes.push("SPF lacks strict -all or ~all qualifier");
    }
  }

  // DMARC (45 pts max)
  let dmarcPoints = 0;
  if (!input.dmarc.present) {
    notes.push("Missing DMARC record at _dmarc");
  } else {
    dmarcPoints = 20;
    if (input.dmarc.policy === "reject") {
      dmarcPoints += 20;
    } else if (input.dmarc.policy === "quarantine") {
      dmarcPoints += 15;
    } else if (input.dmarc.policy === "none") {
      dmarcPoints += 5;
      notes.push("DMARC policy is p=none (monitoring only)");
    }
    if (input.dmarc.rua.length > 0) {
      dmarcPoints += 5;
    }
  }

  // CAA (5 pts)
  const caaPoints = input.caa.length > 0 ? 5 : 0;
  if (caaPoints === 0) notes.push("No CAA records published");

  const score = Math.max(
    0,
    Math.min(100, mxPoints + spfPoints + dmarcPoints + caaPoints),
  );

  let grade: "A" | "B" | "C" | "D" | "F" = "F";
  if (score >= 85) grade = "A";
  else if (score >= 70) grade = "B";
  else if (score >= 55) grade = "C";
  else if (score >= 40) grade = "D";

  return {
    score,
    grade,
    breakdown: { mxPoints, spfPoints, dmarcPoints, caaPoints, notes },
  };
}

async function queryDoh(
  name: string,
  type: string,
  fetcher: FetchLike,
): Promise<string[]> {
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const res = await fetchBoundedJson<DohResponse>(url, {
      fetcher,
      headers: { Accept: "application/dns-json" },
      timeoutMs: 6_000,
    });
    if (!res.ok || !res.data?.Answer) return [];
    return res.data.Answer.map((a) =>
      type === "TXT" ? unquoteTxt(a.data) : a.data.trim(),
    );
  } catch {
    return [];
  }
}

function extractRegistrarName(rdap: RdapResponse): string | null {
  if (!Array.isArray(rdap.entities)) return null;
  const registrar = rdap.entities.find(
    (e) => Array.isArray(e.roles) && e.roles.includes("registrar"),
  );
  const vcard = registrar?.vcardArray?.[1];
  if (!Array.isArray(vcard)) return null;
  const fn = vcard.find((entry) => entry[0] === "fn");
  return typeof fn?.[3] === "string" ? fn[3] : null;
}

function extractEventDate(rdap: RdapResponse, action: string): string | null {
  const match = rdap.events?.find(
    (ev) => ev.eventAction?.toLowerCase() === action.toLowerCase(),
  );
  return match?.eventDate ?? null;
}

export async function runDnsWhois(
  rawDomain: string,
  fetcher: FetchLike = fetch,
): Promise<DnsWhoisReport> {
  const domain = validateDomain(rawDomain);

  const [aRecs, aaaaRecs, mxRecs, txtRecs, nsRecs, caaRecs, dmarcTxtRecs, rdapRes] =
    await Promise.all([
      queryDoh(domain, "A", fetcher),
      queryDoh(domain, "AAAA", fetcher),
      queryDoh(domain, "MX", fetcher),
      queryDoh(domain, "TXT", fetcher),
      queryDoh(domain, "NS", fetcher),
      queryDoh(domain, "CAA", fetcher),
      queryDoh(`_dmarc.${domain}`, "TXT", fetcher),
      fetchBoundedJson<RdapResponse>(
        `https://rdap.org/domain/${encodeURIComponent(domain)}`,
        {
          fetcher,
          headers: { Accept: "application/rdap+json, application/json" },
          timeoutMs: 8_000,
        },
      ).catch(() => ({ ok: false, status: 0, data: null, rawText: "" })),
    ]);

  const spf = parseSpfRecords(txtRecs);
  const dmarc = parseDmarcRecords(dmarcTxtRecs);
  const emailScore = computeEmailSecurityScore({
    mx: mxRecs,
    caa: caaRecs,
    spf,
    dmarc,
  });

  const rdapData = rdapRes.ok ? rdapRes.data : null;

  return {
    domain,
    records: {
      A: aRecs,
      AAAA: aaaaRecs,
      MX: mxRecs,
      TXT: txtRecs,
      NS: nsRecs,
      CAA: caaRecs,
      DMARC_TXT: dmarcTxtRecs,
    },
    spf,
    dmarc,
    rdap: {
      available: Boolean(rdapData),
      registrar: rdapData ? extractRegistrarName(rdapData) : null,
      status: rdapData?.status ?? [],
      registeredAt: rdapData ? extractEventDate(rdapData, "registration") : null,
      expiresAt: rdapData ? extractEventDate(rdapData, "expiration") : null,
      lastChangedAt: rdapData ? extractEventDate(rdapData, "last changed") : null,
      nameservers:
        rdapData?.nameservers
          ?.map((n) => n.ldhName)
          .filter((n): n is string => Boolean(n)) ?? [],
      dnssecSigned: rdapData?.secureDNS?.delegationSigned ?? null,
    },
    emailSecurityScore: emailScore.score,
    emailSecurityGrade: emailScore.grade,
    emailSecurityBreakdown: emailScore.breakdown,
  };
}
