import {
  fetchBoundedJson,
  MAX_REMOTE_BODY_BYTES,
  safeFetchPublicUrl,
  type FetchLike,
} from "../lib/fetch";
import { validateDomainOrUrl, ValidationError } from "../lib/security";
import { decodeHtmlEntities } from "./siteAudit";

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

export interface CompanyJsonLdOrg {
  type: string | null;
  name: string | null;
  legalName: string | null;
  description: string | null;
  url: string | null;
  logo: string | null;
  foundingDate: string | null;
  sameAs: string[];
}

export interface CompanyTechStack {
  hostingCdn: string[];
  frameworks: string[];
  emailProviders: string[];
  marketingAnalyticsPayments: string[];
}

export interface CompanySocialProfiles {
  linkedin: string | null;
  twitter: string | null;
  github: string | null;
  discord: string | null;
  youtube: string | null;
  all: string[];
}

export interface CompanyKeyLinks {
  pricing: string | null;
  about: string | null;
  careers: string | null;
  docs: string | null;
  blog: string | null;
}

export interface CompanyEnrichReport {
  domain: string;
  requestedInput: string;
  company: {
    name: string | null;
    description: string | null;
    logo: string | null;
    foundingDate: string | null;
    website: string;
  };
  website: {
    reachable: boolean;
    finalUrl: string;
    status: number | null;
    ttfbMs: number | null;
    title: string | null;
    metaDescription: string | null;
    favicon: string | null;
    openGraph: {
      title: string | null;
      description: string | null;
      siteName: string | null;
      image: string | null;
      type: string | null;
      url: string | null;
    };
    error: string | null;
  };
  jsonLdOrganization: CompanyJsonLdOrg | null;
  techStack: CompanyTechStack;
  socialProfiles: CompanySocialProfiles;
  contactEmails: string[];
  keyLinks: CompanyKeyLinks;
  dns: {
    a: string[];
    cname: string[];
    mx: string[];
    ns: string[];
    spf: string | null;
  };
  confidence: {
    score: number;
    level: "high" | "medium" | "low";
  };
  signals: {
    websiteReachable: boolean;
    hasMetadata: boolean;
    hasJsonLdOrganization: boolean;
    hasDnsRecords: boolean;
    techStackCount: number;
    socialProfileCount: number;
    contactEmailCount: number;
    keyLinkCount: number;
  };
  enrichedAt: string;
}

function unquoteTxt(data: string): string {
  const trimmed = data.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/"\s+"/g, "")
      .replace(/\\"/g, '"');
  }
  return trimmed;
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

function getTagAttribute(tag: string, attrName: string): string | null {
  const re = new RegExp(
    `\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + "`" + `]+))`,
    "i",
  );
  const match = tag.match(re);
  if (!match) return null;
  const val = match[1] ?? match[2] ?? match[3] ?? "";
  return decodeHtmlEntities(val).trim() || null;
}

function extractMetaContent(
  html: string,
  attrKey: "name" | "property",
  targetValue: string,
): string | null {
  const metaTags = html.match(/<meta\b[^>]*>/gi) ?? [];
  const lowerTarget = targetValue.toLowerCase();
  for (const tag of metaTags) {
    const keyVal = getTagAttribute(tag, attrKey);
    if (keyVal && keyVal.toLowerCase() === lowerTarget) {
      return getTagAttribute(tag, "content");
    }
  }
  return null;
}

function resolveOptionalUrl(raw: string | null, baseUrl: string): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw, baseUrl);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
  } catch {
    // ignore malformed URL
  }
  return null;
}

function extractFavicon(html: string, baseUrl: string): string | null {
  const linkTags = html.match(/<link\b[^>]*>/gi) ?? [];
  for (const tag of linkTags) {
    const rel = getTagAttribute(tag, "rel")?.toLowerCase() ?? "";
    const tokens = rel.split(/\s+/);
    if (
      tokens.includes("icon") ||
      tokens.includes("apple-touch-icon") ||
      rel === "shortcut icon"
    ) {
      const href = getTagAttribute(tag, "href");
      const resolved = resolveOptionalUrl(href, baseUrl);
      if (resolved) return resolved;
    }
  }
  return null;
}

const ORG_SCHEMA_TYPES = new Set([
  "organization",
  "corporation",
  "localbusiness",
  "onlinebusiness",
  "researchorganization",
  "educationalorganization",
  "governmentorganization",
  "ngo",
  "newsmediaorganization",
  "fundingscheme",
  "consortium",
]);

function getNodeTypes(obj: Record<string, unknown>): string[] {
  const t = obj["@type"];
  if (typeof t === "string") return [t.trim()];
  if (Array.isArray(t)) {
    return t.filter((v): v is string => typeof v === "string").map((v) => v.trim());
  }
  return [];
}

function extractLogoValue(logo: unknown, baseUrl: string): string | null {
  if (typeof logo === "string") {
    return resolveOptionalUrl(logo.trim(), baseUrl) ?? logo.trim();
  }
  if (logo && typeof logo === "object" && !Array.isArray(logo)) {
    const rec = logo as Record<string, unknown>;
    const candidate = rec.url ?? rec.contentUrl;
    if (typeof candidate === "string") {
      return resolveOptionalUrl(candidate.trim(), baseUrl) ?? candidate.trim();
    }
  }
  if (Array.isArray(logo)) {
    for (const item of logo) {
      const val = extractLogoValue(item, baseUrl);
      if (val) return val;
    }
  }
  return null;
}

function extractSameAs(sameAs: unknown): string[] {
  const out = new Set<string>();
  const addItem = (val: unknown) => {
    if (typeof val === "string") {
      const trimmed = val.trim();
      if (/^https?:\/\//i.test(trimmed)) {
        out.add(trimmed);
      }
    }
  };
  if (Array.isArray(sameAs)) {
    for (const item of sameAs) addItem(item);
  } else {
    addItem(sameAs);
  }
  return Array.from(out);
}

function collectJsonLdNodes(node: unknown, out: Record<string, unknown>[]): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectJsonLdNodes(item, out);
    return;
  }
  const obj = node as Record<string, unknown>;
  out.push(obj);
  if (obj["@graph"]) {
    collectJsonLdNodes(obj["@graph"], out);
  }
  if (obj.publisher && typeof obj.publisher === "object") {
    collectJsonLdNodes(obj.publisher, out);
  }
}

export function extractJsonLdOrganization(
  html: string,
  baseUrl: string,
): CompanyJsonLdOrg | null {
  const jsonLdRegex =
    /<script\b[^>]*type\s*=\s*(?:"application\/ld\+json"|'application\/ld\+json'|application\/ld\+json)[^>]*>([\s\S]*?)<\/script>/gi;

  const nodes: Record<string, unknown>[] = [];
  let match: RegExpExecArray | null;
  while ((match = jsonLdRegex.exec(html)) !== null) {
    const raw = match[1].trim();
    if (!raw) continue;
    try {
      const parsed: unknown = JSON.parse(raw);
      collectJsonLdNodes(parsed, nodes);
    } catch {
      // Ignore malformed JSON-LD blocks
    }
  }

  let bestNode: Record<string, unknown> | null = null;
  let bestType: string | null = null;
  let bestPriority = -1;

  for (const node of nodes) {
    const types = getNodeTypes(node);
    for (const typeName of types) {
      const lower = typeName.toLowerCase();
      if (!ORG_SCHEMA_TYPES.has(lower)) continue;
      const priority =
        lower === "organization" || lower === "corporation" ? 2 : 1;
      if (priority > bestPriority) {
        bestPriority = priority;
        bestNode = node;
        bestType = typeName;
      }
    }
  }

  if (!bestNode) return null;

  const asString = (v: unknown): string | null =>
    typeof v === "string" && v.trim() ? decodeHtmlEntities(v.trim()) : null;

  return {
    type: bestType,
    name: asString(bestNode.name),
    legalName: asString(bestNode.legalName),
    description: asString(bestNode.description),
    url: resolveOptionalUrl(asString(bestNode.url), baseUrl),
    logo: extractLogoValue(bestNode.logo, baseUrl),
    foundingDate: asString(bestNode.foundingDate),
    sameAs: extractSameAs(bestNode.sameAs),
  };
}

export function detectTechStack(input: {
  html: string;
  headers: Headers;
  mx: string[];
  txt: string[];
  ns: string[];
  cname: string[];
}): CompanyTechStack {
  const hostingCdn = new Set<string>();
  const frameworks = new Set<string>();
  const emailProviders = new Set<string>();
  const marketingAnalyticsPayments = new Set<string>();

  const htmlLower = input.html.toLowerCase();
  const server = (input.headers.get("server") ?? "").toLowerCase();
  const poweredBy = (input.headers.get("x-powered-by") ?? "").toLowerCase();
  const via = (input.headers.get("via") ?? "").toLowerCase();
  const linkHeader = (input.headers.get("link") ?? "").toLowerCase();
  const generator = (extractMetaContent(input.html, "name", "generator") ?? "").toLowerCase();

  const mxJoined = input.mx.join(" ").toLowerCase();
  const txtJoined = input.txt.join(" ").toLowerCase();
  const nsJoined = input.ns.join(" ").toLowerCase();
  const cnameJoined = input.cname.join(" ").toLowerCase();
  const emailDnsJoined = `${mxJoined} ${txtJoined}`;

  // 1. Hosting / CDN / CMS platforms
  if (
    server.includes("cloudflare") ||
    input.headers.has("cf-ray") ||
    input.headers.has("cf-cache-status") ||
    nsJoined.includes(".ns.cloudflare.com") ||
    cnameJoined.includes("cloudflare")
  ) {
    hostingCdn.add("Cloudflare");
  }

  if (
    server.includes("vercel") ||
    input.headers.has("x-vercel-id") ||
    input.headers.has("x-vercel-cache") ||
    cnameJoined.includes("vercel-dns.com") ||
    cnameJoined.includes("vercel.app") ||
    nsJoined.includes("vercel-dns.com")
  ) {
    hostingCdn.add("Vercel");
  }

  if (
    server.includes("netlify") ||
    input.headers.has("x-nf-request-id") ||
    cnameJoined.includes("netlify.app") ||
    cnameJoined.includes("netlify.com")
  ) {
    hostingCdn.add("Netlify");
  }

  if (
    server.includes("amazons3") ||
    server.includes("cloudfront") ||
    server.includes("awselb") ||
    via.includes("cloudfront") ||
    input.headers.has("x-amz-cf-id") ||
    input.headers.has("x-amz-cf-pop") ||
    input.headers.has("x-amz-request-id") ||
    cnameJoined.includes("cloudfront.net") ||
    cnameJoined.includes("amazonaws.com") ||
    cnameJoined.includes("awsglobalaccelerator.com") ||
    nsJoined.includes("awsdns-")
  ) {
    hostingCdn.add("AWS");
  }

  if (
    input.headers.has("x-fastly-request-id") ||
    input.headers.has("fastly-restarts") ||
    (input.headers.get("x-served-by") ?? "").toLowerCase().includes("cache-") ||
    cnameJoined.includes("fastly.net") ||
    cnameJoined.includes("fastlylb.net")
  ) {
    hostingCdn.add("Fastly");
  }

  if (
    input.headers.has("x-shopify-stage") ||
    input.headers.has("x-shopid") ||
    input.headers.has("x-sorting-hat-shopid") ||
    htmlLower.includes("cdn.shopify.com") ||
    htmlLower.includes("shopify.theme") ||
    cnameJoined.includes("myshopify.com")
  ) {
    hostingCdn.add("Shopify");
  }

  if (
    generator.includes("webflow") ||
    htmlLower.includes("data-wf-site") ||
    htmlLower.includes("data-wf-page") ||
    htmlLower.includes("website-files.com") ||
    cnameJoined.includes("webflow.com")
  ) {
    hostingCdn.add("Webflow");
  }

  if (
    generator.includes("framer") ||
    htmlLower.includes("framerusercontent.com") ||
    htmlLower.includes("data-framer-")
  ) {
    hostingCdn.add("Framer");
  }

  if (
    generator.includes("wordpress") ||
    poweredBy.includes("wordpress") ||
    linkHeader.includes("wp-json") ||
    htmlLower.includes("/wp-content/") ||
    htmlLower.includes("/wp-includes/")
  ) {
    hostingCdn.add("WordPress");
  }

  if (
    generator.includes("ghost") ||
    poweredBy.includes("ghost") ||
    input.headers.has("x-ghost-cache-status") ||
    htmlLower.includes("/ghost/api/")
  ) {
    hostingCdn.add("Ghost");
  }

  // 2. Frameworks
  if (
    poweredBy.includes("next.js") ||
    input.headers.has("x-nextjs-cache") ||
    input.headers.has("x-nextjs-matched-path") ||
    htmlLower.includes("/_next/static/") ||
    htmlLower.includes("__next_data__") ||
    htmlLower.includes("next-head-count")
  ) {
    frameworks.add("Next.js");
  }

  if (
    htmlLower.includes("/_nuxt/") ||
    htmlLower.includes("__nuxt__") ||
    htmlLower.includes("data-n-head") ||
    generator.includes("nuxt")
  ) {
    frameworks.add("Nuxt");
  }

  if (
    frameworks.has("Next.js") ||
    htmlLower.includes("data-reactroot") ||
    htmlLower.includes("data-reactid") ||
    htmlLower.includes("react-dom") ||
    htmlLower.includes("react.production.min.js") ||
    htmlLower.includes("__react_devtools")
  ) {
    frameworks.add("React");
  }

  if (
    generator.includes("astro") ||
    htmlLower.includes("<astro-island") ||
    htmlLower.includes("data-astro-")
  ) {
    frameworks.add("Astro");
  }

  // 3. Email Providers (MX / SPF / TXT)
  if (
    mxJoined.includes("aspmx.l.google.com") ||
    mxJoined.includes("googlemail.com") ||
    mxJoined.includes("smtp.google.com") ||
    txtJoined.includes("_spf.google.com")
  ) {
    emailProviders.add("Google Workspace");
  }

  if (
    mxJoined.includes("mail.protection.outlook.com") ||
    mxJoined.includes("olc.protection.outlook.com") ||
    txtJoined.includes("spf.protection.outlook.com")
  ) {
    emailProviders.add("Microsoft 365");
  }

  if (
    mxJoined.includes("protonmail.ch") ||
    txtJoined.includes("_spf.protonmail.ch")
  ) {
    emailProviders.add("Proton");
  }

  if (
    mxJoined.includes("mx.zoho.") ||
    mxJoined.includes("mx2.zoho.") ||
    mxJoined.includes("zoho.com") ||
    txtJoined.includes("include:zoho.")
  ) {
    emailProviders.add("Zoho");
  }

  if (
    mxJoined.includes("messagingengine.com") ||
    txtJoined.includes("spf.messagingengine.com")
  ) {
    emailProviders.add("Fastmail");
  }

  if (
    mxJoined.includes("inbound-smtp.") &&
    mxJoined.includes(".amazonaws.com")
  ) {
    emailProviders.add("Amazon SES");
  } else if (txtJoined.includes("amazonses.com")) {
    emailProviders.add("Amazon SES");
  }

  if (
    emailDnsJoined.includes("spf.mtasv.net") ||
    emailDnsJoined.includes("postmarkapp.com")
  ) {
    emailProviders.add("Postmark");
  }

  if (emailDnsJoined.includes("sendgrid.net")) {
    emailProviders.add("SendGrid");
  }

  // 4. Marketing / CRM / Analytics / Payments
  if (
    htmlLower.includes("js.stripe.com") ||
    htmlLower.includes("checkout.stripe.com") ||
    htmlLower.includes("billing.stripe.com")
  ) {
    marketingAnalyticsPayments.add("Stripe");
  }

  if (
    htmlLower.includes("js.hs-scripts.com") ||
    htmlLower.includes("js.hsforms.net") ||
    htmlLower.includes("js.hubspot.com") ||
    htmlLower.includes("hs-analytics.net") ||
    txtJoined.includes("hubspot")
  ) {
    marketingAnalyticsPayments.add("HubSpot");
  }

  if (
    htmlLower.includes("widget.intercom.io") ||
    htmlLower.includes("intercomcdn.com") ||
    htmlLower.includes("intercomsettings")
  ) {
    marketingAnalyticsPayments.add("Intercom");
  }

  if (
    htmlLower.includes("posthog.com") ||
    htmlLower.includes("i.posthog.com") ||
    htmlLower.includes("posthog.init")
  ) {
    marketingAnalyticsPayments.add("PostHog");
  }

  if (
    htmlLower.includes("cdn.segment.com") ||
    htmlLower.includes("api.segment.io") ||
    (htmlLower.includes("analytics.js") && htmlLower.includes("segment"))
  ) {
    marketingAnalyticsPayments.add("Segment");
  }

  if (
    htmlLower.includes("client.crisp.chat") ||
    htmlLower.includes("crisp_website_id")
  ) {
    marketingAnalyticsPayments.add("Crisp");
  }

  if (
    htmlLower.includes("static.zdassets.com") ||
    htmlLower.includes("zopim.com") ||
    htmlLower.includes("zendesk.com/embeddable")
  ) {
    marketingAnalyticsPayments.add("Zendesk");
  }

  if (
    htmlLower.includes("cdn.mxpnl.com") ||
    htmlLower.includes("mixpanel.init") ||
    htmlLower.includes("api-js.mixpanel.com")
  ) {
    marketingAnalyticsPayments.add("Mixpanel");
  }

  if (
    htmlLower.includes("googletagmanager.com/gtag/js") ||
    htmlLower.includes("google-analytics.com/g/collect") ||
    /\bgtag\s*\(\s*['"]config['"]\s*,\s*['"]g-[a-z0-9]{6,}['"]/i.test(input.html)
  ) {
    marketingAnalyticsPayments.add("GA4");
  }

  if (htmlLower.includes("plausible.io/js/")) {
    marketingAnalyticsPayments.add("Plausible");
  }

  return {
    hostingCdn: Array.from(hostingCdn),
    frameworks: Array.from(frameworks),
    emailProviders: Array.from(emailProviders),
    marketingAnalyticsPayments: Array.from(marketingAnalyticsPayments),
  };
}

function extractAllHrefs(html: string): string[] {
  const hrefs: string[] = [];
  const tagRegex = /<a\b[^>]*>/gi;
  let match: RegExpExecArray | null;
  while ((match = tagRegex.exec(html)) !== null) {
    const href = getTagAttribute(match[0], "href");
    if (href) hrefs.push(href);
  }
  return hrefs;
}

function cleanSocialUrl(url: URL): string {
  const cleaned = new URL(url.toString());
  cleaned.hash = "";
  for (const key of Array.from(cleaned.searchParams.keys())) {
    if (
      key.toLowerCase().startsWith("utm_") ||
      key.toLowerCase() === "ref" ||
      key.toLowerCase() === "s"
    ) {
      cleaned.searchParams.delete(key);
    }
  }
  return cleaned.toString().replace(/\/+$/, "");
}

export function extractSocialProfiles(
  html: string,
  baseUrl: string,
  sameAsUrls: string[] = [],
): CompanySocialProfiles {
  const candidates: string[] = [...sameAsUrls];
  for (const href of extractAllHrefs(html)) {
    const resolved = resolveOptionalUrl(href, baseUrl);
    if (resolved) candidates.push(resolved);
  }

  let linkedin: string | null = null;
  let twitter: string | null = null;
  let github: string | null = null;
  let discord: string | null = null;
  let youtube: string | null = null;
  const all = new Set<string>();

  for (const raw of candidates) {
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      continue;
    }

    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    const path = parsed.pathname.replace(/\/+$/, "");
    const pathLower = path.toLowerCase();

    if (
      host === "linkedin.com" &&
      (pathLower.startsWith("/company/") || pathLower.startsWith("/in/")) &&
      path.split("/").filter(Boolean).length >= 2
    ) {
      const url = cleanSocialUrl(parsed);
      if (!linkedin) linkedin = url;
      all.add(url);
      continue;
    }

    if (host === "x.com" || host === "twitter.com") {
      const segs = path.split("/").filter(Boolean);
      const first = segs[0]?.toLowerCase() ?? "";
      if (
        segs.length >= 1 &&
        ![
          "intent",
          "share",
          "home",
          "search",
          "hashtag",
          "i",
          "explore",
          "login",
          "signup",
        ].includes(first)
      ) {
        const url = cleanSocialUrl(parsed);
        if (!twitter) twitter = url;
        all.add(url);
      }
      continue;
    }

    if (host === "github.com") {
      const segs = path.split("/").filter(Boolean);
      const first = segs[0]?.toLowerCase() ?? "";
      if (
        segs.length >= 1 &&
        ![
          "features",
          "pricing",
          "login",
          "signup",
          "sponsors",
          "marketplace",
          "topics",
          "explore",
          "about",
          "contact",
          "security",
        ].includes(first)
      ) {
        const url = cleanSocialUrl(parsed);
        if (!github) github = url;
        all.add(url);
      }
      continue;
    }

    if (
      host === "discord.gg" ||
      (host === "discord.com" && pathLower.startsWith("/invite/"))
    ) {
      const segs = path.split("/").filter(Boolean);
      if (segs.length >= 1) {
        const url = cleanSocialUrl(parsed);
        if (!discord) discord = url;
        all.add(url);
      }
      continue;
    }

    if (
      host === "youtube.com" &&
      (pathLower.startsWith("/@") ||
        pathLower.startsWith("/channel/") ||
        pathLower.startsWith("/c/") ||
        pathLower.startsWith("/user/"))
    ) {
      const url = cleanSocialUrl(parsed);
      if (!youtube) youtube = url;
      all.add(url);
    }
  }

  return {
    linkedin,
    twitter,
    github,
    discord,
    youtube,
    all: Array.from(all),
  };
}

const IGNORED_EMAIL_EXTENSIONS = [
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".svg",
  ".webp",
  ".ico",
  ".css",
  ".js",
  ".woff",
  ".woff2",
  ".ttf",
  ".map",
];

const IGNORED_EMAIL_DOMAINS = [
  "sentry.io",
  "ingest.sentry.io",
  "wixpress.com",
  "sentry-next.wixpress.com",
];

function isValidContactEmail(email: string): boolean {
  const lower = email.toLowerCase();
  const atIdx = lower.indexOf("@");
  if (atIdx <= 0 || atIdx === lower.length - 1) return false;
  const domainPart = lower.slice(atIdx + 1);
  if (!domainPart.includes(".")) return false;
  if (IGNORED_EMAIL_EXTENSIONS.some((ext) => domainPart.endsWith(ext))) {
    return false;
  }
  if (
    IGNORED_EMAIL_DOMAINS.some(
      (d) => domainPart === d || domainPart.endsWith(`.${d}`),
    )
  ) {
    return false;
  }
  return true;
}

export function extractContactEmails(html: string): string[] {
  const emails = new Set<string>();

  // 1. mailto: links
  for (const href of extractAllHrefs(html)) {
    if (!href.toLowerCase().startsWith("mailto:")) continue;
    const rawPart = href.slice(7).split("?")[0];
    let decoded = rawPart;
    try {
      decoded = decodeURIComponent(rawPart);
    } catch {
      // keep raw
    }
    for (const candidate of decoded.split(",")) {
      const cleaned = candidate.trim().toLowerCase();
      if (
        /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(cleaned) &&
        isValidContactEmail(cleaned)
      ) {
        emails.add(cleaned);
      }
    }
  }

  // 2. Visible text emails (strip scripts, styles, and tags)
  const visibleText = decodeHtmlEntities(
    html
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
      .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, " ")
      .replace(/<[^>]+>/g, " "),
  );

  const emailRegex = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b/g;
  let match: RegExpExecArray | null;
  while ((match = emailRegex.exec(visibleText)) !== null) {
    const candidate = match[0].toLowerCase();
    if (isValidContactEmail(candidate)) {
      emails.add(candidate);
    }
  }

  return Array.from(emails).slice(0, 20);
}

export function extractKeyLinks(
  html: string,
  baseUrl: string,
  domain: string,
): CompanyKeyLinks {
  const links: CompanyKeyLinks = {
    pricing: null,
    about: null,
    careers: null,
    docs: null,
    blog: null,
  };

  const lowerDomain = domain.toLowerCase();

  for (const href of extractAllHrefs(html)) {
    const resolved = resolveOptionalUrl(href, baseUrl);
    if (!resolved) continue;

    let parsed: URL;
    try {
      parsed = new URL(resolved);
    } catch {
      continue;
    }

    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    const isSameOrSubdomain =
      host === lowerDomain || host.endsWith(`.${lowerDomain}`);
    if (!isSameOrSubdomain) continue;

    const cleanUrl = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, "") || parsed.origin;
    const pathLower = parsed.pathname.toLowerCase().replace(/\/+$/, "");

    if (
      !links.pricing &&
      /^\/(pricing|plans|price)(\/|$)/.test(pathLower)
    ) {
      links.pricing = cleanUrl;
    } else if (
      !links.about &&
      /^\/(about|about-us|company|team)(\/|$)/.test(pathLower)
    ) {
      links.about = cleanUrl;
    } else if (
      !links.careers &&
      /^\/(careers|jobs|hiring|join-us)(\/|$)/.test(pathLower)
    ) {
      links.careers = cleanUrl;
    } else if (
      !links.docs &&
      (/^\/(docs|documentation|developers|api-docs)(\/|$)/.test(pathLower) ||
        host === `docs.${lowerDomain}` ||
        host === `developers.${lowerDomain}`)
    ) {
      links.docs = cleanUrl;
    } else if (
      !links.blog &&
      (/^\/(blog|news|articles|changelog)(\/|$)/.test(pathLower) ||
        host === `blog.${lowerDomain}`)
    ) {
      links.blog = cleanUrl;
    }
  }

  return links;
}

function deriveCompanyNameFromTitle(title: string | null, domain: string): string | null {
  if (title) {
    const primary = title.split(/\s+[|\-–—·:]\s+/)[0]?.trim();
    if (primary && primary.length >= 2 && primary.length <= 80) {
      return primary;
    }
    return title.slice(0, 80);
  }
  const firstLabel = domain.split(".")[0];
  if (!firstLabel) return null;
  return firstLabel.charAt(0).toUpperCase() + firstLabel.slice(1);
}

export async function runCompanyEnrich(
  rawInput: string,
  fetcher: FetchLike = fetch,
): Promise<CompanyEnrichReport> {
  const { domain, homepageUrl } = validateDomainOrUrl(rawInput);

  // Fetch homepage HTML and DNS records in parallel
  const homepagePromise = safeFetchPublicUrl(homepageUrl, {
    fetcher,
    timeoutMs: 8_000,
    maxBytes: MAX_REMOTE_BODY_BYTES,
    maxRedirects: 5,
  }).then(
    (res) => ({ ok: true as const, res }),
    (err: unknown) => {
      if (err instanceof ValidationError) {
        throw err;
      }
      return {
        ok: false as const,
        error: err instanceof Error ? err.message : String(err),
      };
    },
  );

  const [homepageOutcome, aRecs, cnameRecs, mxRecs, txtRecs, nsRecs] =
    await Promise.all([
      homepagePromise,
      queryDoh(domain, "A", fetcher),
      queryDoh(domain, "CNAME", fetcher),
      queryDoh(domain, "MX", fetcher),
      queryDoh(domain, "TXT", fetcher),
      queryDoh(domain, "NS", fetcher),
    ]);

  const html = homepageOutcome.ok ? homepageOutcome.res.bodyText : "";
  const headers = homepageOutcome.ok
    ? homepageOutcome.res.headers
    : new Headers();
  const finalUrl = homepageOutcome.ok
    ? homepageOutcome.res.finalUrl
    : homepageUrl;
  const httpStatus = homepageOutcome.ok ? homepageOutcome.res.status : null;
  const websiteReachable =
    homepageOutcome.ok && httpStatus !== null && httpStatus >= 200 && httpStatus < 400;

  const titleMatch = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch
    ? decodeHtmlEntities(titleMatch[1]).replace(/\s+/g, " ").trim() || null
    : null;
  const metaDescription = html
    ? extractMetaContent(html, "name", "description")
    : null;

  const openGraph = {
    title: html ? extractMetaContent(html, "property", "og:title") : null,
    description: html
      ? extractMetaContent(html, "property", "og:description")
      : null,
    siteName: html ? extractMetaContent(html, "property", "og:site_name") : null,
    image: html
      ? resolveOptionalUrl(extractMetaContent(html, "property", "og:image"), finalUrl)
      : null,
    type: html ? extractMetaContent(html, "property", "og:type") : null,
    url: html
      ? resolveOptionalUrl(extractMetaContent(html, "property", "og:url"), finalUrl)
      : null,
  };

  const favicon = html ? extractFavicon(html, finalUrl) : null;
  const jsonLdOrganization = html
    ? extractJsonLdOrganization(html, finalUrl)
    : null;

  const techStack = detectTechStack({
    html,
    headers,
    mx: mxRecs,
    txt: txtRecs,
    ns: nsRecs,
    cname: cnameRecs,
  });

  const socialProfiles = extractSocialProfiles(
    html,
    finalUrl,
    jsonLdOrganization?.sameAs ?? [],
  );
  const contactEmails = html ? extractContactEmails(html) : [];
  const keyLinks = html
    ? extractKeyLinks(html, finalUrl, domain)
    : { pricing: null, about: null, careers: null, docs: null, blog: null };

  const spfRecord =
    txtRecs.map((r) => r.trim()).find((r) => /^v=spf1(?:\s|$)/i.test(r)) ?? null;

  const companyName =
    jsonLdOrganization?.name ??
    openGraph.siteName ??
    deriveCompanyNameFromTitle(title, domain);
  const companyDescription =
    jsonLdOrganization?.description ??
    metaDescription ??
    openGraph.description ??
    null;
  const companyLogo =
    jsonLdOrganization?.logo ?? openGraph.image ?? favicon ?? null;

  const hasMetadata = Boolean(title || metaDescription || openGraph.title || openGraph.description);
  const hasJsonLdOrganization = Boolean(jsonLdOrganization);
  const hasDnsRecords =
    aRecs.length > 0 ||
    cnameRecs.length > 0 ||
    mxRecs.length > 0 ||
    nsRecs.length > 0 ||
    txtRecs.length > 0;
  const techStackCount =
    techStack.hostingCdn.length +
    techStack.frameworks.length +
    techStack.emailProviders.length +
    techStack.marketingAnalyticsPayments.length;
  const socialProfileCount = socialProfiles.all.length;
  const contactEmailCount = contactEmails.length;
  const keyLinkCount = Object.values(keyLinks).filter(Boolean).length;

  let score = 0;
  if (websiteReachable) score += 25;
  if (hasMetadata) score += 15;
  if (hasJsonLdOrganization) score += 15;
  if (hasDnsRecords) score += 15;
  if (techStackCount > 0) score += 10;
  if (socialProfileCount > 0) score += 10;
  if (contactEmailCount > 0 || keyLinkCount > 0) score += 10;

  const level: "high" | "medium" | "low" =
    score >= 70 ? "high" : score >= 40 ? "medium" : "low";

  return {
    domain,
    requestedInput: rawInput.trim(),
    company: {
      name: companyName,
      description: companyDescription,
      logo: companyLogo,
      foundingDate: jsonLdOrganization?.foundingDate ?? null,
      website: finalUrl,
    },
    website: {
      reachable: websiteReachable,
      finalUrl,
      status: httpStatus,
      ttfbMs: homepageOutcome.ok ? homepageOutcome.res.ttfbMs : null,
      title,
      metaDescription,
      favicon,
      openGraph,
      error: homepageOutcome.ok ? null : homepageOutcome.error,
    },
    jsonLdOrganization,
    techStack,
    socialProfiles,
    contactEmails,
    keyLinks,
    dns: {
      a: aRecs,
      cname: cnameRecs,
      mx: mxRecs,
      ns: nsRecs,
      spf: spfRecord,
    },
    confidence: {
      score,
      level,
    },
    signals: {
      websiteReachable,
      hasMetadata,
      hasJsonLdOrganization,
      hasDnsRecords,
      techStackCount,
      socialProfileCount,
      contactEmailCount,
      keyLinkCount,
    },
    enrichedAt: new Date().toISOString(),
  };
}
