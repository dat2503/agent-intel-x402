import { safeFetchPublicUrl, type FetchLike, type RedirectHop } from "../lib/fetch";
import { validatePublicHttpUrl } from "../lib/security";

export interface SecurityHeadersAudit {
  strictTransportSecurity: string | null;
  contentSecurityPolicy: string | null;
  xFrameOptions: string | null;
  xContentTypeOptions: string | null;
  referrerPolicy: string | null;
  permissionsPolicy: string | null;
}

export interface HtmlMetadataAudit {
  title: string | null;
  description: string | null;
  canonical: string | null;
  robotsMeta: string | null;
  lang: string | null;
  h1Count: number;
  openGraph: {
    title: string | null;
    description: string | null;
    image: string | null;
    type: string | null;
    url: string | null;
  };
  jsonLdTypes: string[];
}

export interface DiscoveryFilesAudit {
  robotsTxt: {
    present: boolean;
    status: number | null;
    blocksAllBots: boolean;
    blockedAiBots: string[];
    sitemaps: string[];
  };
  llmsTxt: {
    present: boolean;
    status: number | null;
    bytes: number;
  };
  sitemapXml: {
    present: boolean;
    status: number | null;
  };
}

export interface SiteAuditReport {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  contentType: string | null;
  ttfbMs: number;
  bytesRead: number;
  truncated: boolean;
  redirectChain: RedirectHop[];
  securityHeaders: SecurityHeadersAudit;
  securityScore: number;
  metadata: HtmlMetadataAudit;
  discoveryFiles: DiscoveryFilesAudit;
  aiCrawlerReadiness: {
    score: number;
    grade: "A" | "B" | "C" | "D" | "F";
    signals: {
      httpsReachable: boolean;
      hasTitleAndDescription: boolean;
      hasCanonicalOrOpenGraph: boolean;
      hasJsonLd: boolean;
      robotsAllowsAiCrawlers: boolean;
      hasLlmsTxt: boolean;
      hasSitemapXml: boolean;
      fastTtfb: boolean;
    };
  };
}

export function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, hex: string) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff
        ? String.fromCodePoint(cp)
        : "";
    })
    .replace(/&#(\d+);/g, (_, dec: string) => {
      const cp = parseInt(dec, 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff
        ? String.fromCodePoint(cp)
        : "";
    });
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

function extractCanonical(html: string): string | null {
  const linkTags = html.match(/<link\b[^>]*>/gi) ?? [];
  for (const tag of linkTags) {
    const rel = getTagAttribute(tag, "rel");
    if (rel && rel.toLowerCase().split(/\s+/).includes("canonical")) {
      return getTagAttribute(tag, "href");
    }
  }
  return null;
}

function collectJsonLdTypes(node: unknown, out: Set<string>): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectJsonLdTypes(item, out);
    return;
  }
  const obj = node as Record<string, unknown>;
  const typeVal = obj["@type"];
  if (typeof typeVal === "string" && typeVal.trim()) {
    out.add(typeVal.trim());
  } else if (Array.isArray(typeVal)) {
    for (const t of typeVal) {
      if (typeof t === "string" && t.trim()) out.add(t.trim());
    }
  }
  if (obj["@graph"]) {
    collectJsonLdTypes(obj["@graph"], out);
  }
}

export function extractHtmlMetadata(html: string): HtmlMetadataAudit {
  const titleMatch = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch
    ? decodeHtmlEntities(titleMatch[1]).replace(/\s+/g, " ").trim() || null
    : null;

  const htmlTagMatch = html.match(/<html\b[^>]*>/i);
  const lang = htmlTagMatch ? getTagAttribute(htmlTagMatch[0], "lang") : null;

  const h1Matches = html.match(/<h1\b[^>]*>/gi);
  const h1Count = h1Matches ? h1Matches.length : 0;

  const jsonLdTypes = new Set<string>();
  const jsonLdRegex =
    /<script\b[^>]*type\s*=\s*(?:"application\/ld\+json"|'application\/ld\+json'|application\/ld\+json)[^>]*>([\s\S]*?)<\/script>/gi;
  let scriptMatch: RegExpExecArray | null;
  while ((scriptMatch = jsonLdRegex.exec(html)) !== null) {
    const raw = scriptMatch[1].trim();
    if (!raw) continue;
    try {
      const parsed: unknown = JSON.parse(raw);
      collectJsonLdTypes(parsed, jsonLdTypes);
    } catch {
      // Ignore malformed JSON-LD blocks
    }
  }

  return {
    title,
    description: extractMetaContent(html, "name", "description"),
    canonical: extractCanonical(html),
    robotsMeta: extractMetaContent(html, "name", "robots"),
    lang,
    h1Count,
    openGraph: {
      title: extractMetaContent(html, "property", "og:title"),
      description: extractMetaContent(html, "property", "og:description"),
      image: extractMetaContent(html, "property", "og:image"),
      type: extractMetaContent(html, "property", "og:type"),
      url: extractMetaContent(html, "property", "og:url"),
    },
    jsonLdTypes: Array.from(jsonLdTypes),
  };
}

const AI_CRAWLER_AGENTS = [
  "gptbot",
  "oai-searchbot",
  "chatgpt-user",
  "claudebot",
  "anthropic-ai",
  "perplexitybot",
  "google-extended",
  "ccbot",
];

export function parseRobotsTxt(text: string): {
  blocksAllBots: boolean;
  blockedAiBots: string[];
  sitemaps: string[];
} {
  const lines = text.split(/\r?\n/);
  let currentAgents: string[] = [];
  let blocksAllBots = false;
  const blockedAiBots = new Set<string>();
  const sitemaps = new Set<string>();

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const colonIdx = line.indexOf(":");
    if (colonIdx === -1) continue;

    const directive = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();

    if (directive === "user-agent") {
      currentAgents = [value.toLowerCase()];
    } else if (directive === "disallow" && value === "/") {
      for (const agent of currentAgents) {
        if (agent === "*") {
          blocksAllBots = true;
        } else if (AI_CRAWLER_AGENTS.includes(agent)) {
          blockedAiBots.add(agent);
        }
      }
    } else if (directive === "sitemap" && value) {
      sitemaps.add(value);
    }
  }

  return {
    blocksAllBots,
    blockedAiBots: Array.from(blockedAiBots),
    sitemaps: Array.from(sitemaps).slice(0, 10),
  };
}

async function probeOptionalFile(
  url: string,
  fetcher: FetchLike,
  maxBytes = 64 * 1024,
): Promise<{ ok: boolean; status: number | null; text: string; bytesRead: number }> {
  try {
    const res = await safeFetchPublicUrl(url, {
      fetcher,
      timeoutMs: 5_000,
      maxBytes,
      maxRedirects: 3,
      accept: "text/plain,application/xml,text/xml,*/*;q=0.5",
    });
    return {
      ok: res.status >= 200 && res.status < 300,
      status: res.status,
      text: res.bodyText,
      bytesRead: res.bytesRead,
    };
  } catch {
    return { ok: false, status: null, text: "", bytesRead: 0 };
  }
}

function gradeScore(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score >= 85) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

export async function runSiteAudit(
  rawUrl: string,
  fetcher: FetchLike = fetch,
): Promise<SiteAuditReport> {
  validatePublicHttpUrl(rawUrl);

  const mainRes = await safeFetchPublicUrl(rawUrl, { fetcher });
  const finalOrigin = new URL(mainRes.finalUrl).origin;

  const [robotsProbe, llmsProbe, sitemapProbe] = await Promise.all([
    probeOptionalFile(`${finalOrigin}/robots.txt`, fetcher, 64 * 1024),
    probeOptionalFile(`${finalOrigin}/llms.txt`, fetcher, 64 * 1024),
    probeOptionalFile(`${finalOrigin}/sitemap.xml`, fetcher, 16 * 1024),
  ]);

  const securityHeaders: SecurityHeadersAudit = {
    strictTransportSecurity: mainRes.headers.get("strict-transport-security"),
    contentSecurityPolicy: mainRes.headers.get("content-security-policy"),
    xFrameOptions: mainRes.headers.get("x-frame-options"),
    xContentTypeOptions: mainRes.headers.get("x-content-type-options"),
    referrerPolicy: mainRes.headers.get("referrer-policy"),
    permissionsPolicy: mainRes.headers.get("permissions-policy"),
  };

  let securityScore = 0;
  if (securityHeaders.strictTransportSecurity) securityScore += 20;
  if (securityHeaders.contentSecurityPolicy) securityScore += 20;
  if (securityHeaders.xFrameOptions) securityScore += 20;
  if (securityHeaders.xContentTypeOptions) securityScore += 20;
  if (securityHeaders.referrerPolicy) securityScore += 20;

  const metadata = extractHtmlMetadata(mainRes.bodyText);

  const robotsParsed = robotsProbe.ok
    ? parseRobotsTxt(robotsProbe.text)
    : { blocksAllBots: false, blockedAiBots: [], sitemaps: [] };

  const discoveryFiles: DiscoveryFilesAudit = {
    robotsTxt: {
      present: robotsProbe.ok,
      status: robotsProbe.status,
      blocksAllBots: robotsParsed.blocksAllBots,
      blockedAiBots: robotsParsed.blockedAiBots,
      sitemaps: robotsParsed.sitemaps,
    },
    llmsTxt: {
      present: llmsProbe.ok && llmsProbe.bytesRead > 0,
      status: llmsProbe.status,
      bytes: llmsProbe.bytesRead,
    },
    sitemapXml: {
      present: sitemapProbe.ok || robotsParsed.sitemaps.length > 0,
      status: sitemapProbe.status,
    },
  };

  const httpsReachable =
    mainRes.finalUrl.startsWith("https://") &&
    mainRes.status >= 200 &&
    mainRes.status < 300;
  const hasTitleAndDescription = Boolean(metadata.title && metadata.description);
  const hasCanonicalOrOpenGraph = Boolean(
    metadata.canonical || metadata.openGraph.title || metadata.openGraph.description,
  );
  const hasJsonLd = metadata.jsonLdTypes.length > 0;
  const robotsMetaNoIndex =
    metadata.robotsMeta?.toLowerCase().includes("noindex") ?? false;
  const robotsAllowsAiCrawlers =
    !robotsMetaNoIndex &&
    !discoveryFiles.robotsTxt.blocksAllBots &&
    discoveryFiles.robotsTxt.blockedAiBots.length < 3;
  const hasLlmsTxt = discoveryFiles.llmsTxt.present;
  const hasSitemapXml = discoveryFiles.sitemapXml.present;
  const fastTtfb = mainRes.ttfbMs < 1500;

  let aiScore = 0;
  if (httpsReachable) aiScore += 15;
  if (hasTitleAndDescription) aiScore += 15;
  else if (metadata.title || metadata.description) aiScore += 8;
  if (hasCanonicalOrOpenGraph) aiScore += 10;
  if (hasJsonLd) aiScore += 15;
  if (robotsAllowsAiCrawlers) aiScore += 15;
  if (hasLlmsTxt) aiScore += 15;
  if (hasSitemapXml) aiScore += 10;
  if (fastTtfb) aiScore += 5;

  aiScore = Math.max(0, Math.min(100, aiScore));

  return {
    requestedUrl: mainRes.requestedUrl,
    finalUrl: mainRes.finalUrl,
    status: mainRes.status,
    contentType: mainRes.headers.get("content-type"),
    ttfbMs: mainRes.ttfbMs,
    bytesRead: mainRes.bytesRead,
    truncated: mainRes.truncated,
    redirectChain: mainRes.redirectChain,
    securityHeaders,
    securityScore,
    metadata,
    discoveryFiles,
    aiCrawlerReadiness: {
      score: aiScore,
      grade: gradeScore(aiScore),
      signals: {
        httpsReachable,
        hasTitleAndDescription,
        hasCanonicalOrOpenGraph,
        hasJsonLd,
        robotsAllowsAiCrawlers,
        hasLlmsTxt,
        hasSitemapXml,
        fastTtfb,
      },
    },
  };
}
