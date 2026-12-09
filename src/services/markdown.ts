import { safeFetchPublicUrl, type FetchLike } from "../lib/fetch";
import { validatePublicHttpUrl } from "../lib/security";
import { decodeHtmlEntities, extractHtmlMetadata } from "./siteAudit";

export interface MarkdownResult {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  title: string | null;
  description: string | null;
  markdown: string;
  wordCount: number;
  charCount: number;
  bytesRead: number;
  truncated: boolean;
  outboundLinks: string[];
}

function resolveHttpHref(rawHref: string, baseUrl: string): string | null {
  const trimmed = rawHref.trim();
  if (
    !trimmed ||
    trimmed.startsWith("#") ||
    trimmed.startsWith("javascript:") ||
    trimmed.startsWith("mailto:") ||
    trimmed.startsWith("tel:") ||
    trimmed.startsWith("data:")
  ) {
    return null;
  }
  try {
    const resolved = new URL(trimmed, baseUrl);
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
      return null;
    }
    return resolved.toString();
  } catch {
    return null;
  }
}

function stripBoilerplateTags(html: string): string {
  return html
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(
      /<(script|style|noscript|svg|template|iframe|nav|footer|aside|form|button)\b[^>]*>[\s\S]*?<\/\1>/gi,
      "",
    )
    .replace(/<(header)\b[^>]*>[\s\S]*?<\/\1>/gi, (match) => {
      // Keep header if it looks like an article header with h1; strip site nav headers
      return /<h1\b/i.test(match) ? match : "";
    });
}

function pickPrimaryContent(html: string): string {
  const mainMatch = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
  if (mainMatch && mainMatch[1].replace(/<[^>]+>/g, "").trim().length > 80) {
    return mainMatch[1];
  }

  const articleMatch = html.match(/<article\b[^>]*>([\s\S]*?)<\/article>/i);
  if (articleMatch && articleMatch[1].replace(/<[^>]+>/g, "").trim().length > 80) {
    return articleMatch[1];
  }

  const bodyMatch = html.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
  if (bodyMatch) {
    return bodyMatch[1];
  }

  return html;
}

export function htmlToMarkdown(
  html: string,
  baseUrl: string,
): { markdown: string; outboundLinks: string[]; wordCount: number; charCount: number } {
  const cleaned = stripBoilerplateTags(pickPrimaryContent(html));
  const outboundSet = new Set<string>();

  let text = cleaned;

  // Code blocks <pre><code>...</code></pre>
  text = text.replace(
    /<pre\b[^>]*>\s*(?:<code\b[^>]*>)?([\s\S]*?)(?:<\/code>)?\s*<\/pre>/gi,
    (_, code: string) => {
      const inner = decodeHtmlEntities(code.replace(/<[^>]+>/g, "")).trim();
      return `\n\n\`\`\`\n${inner}\n\`\`\`\n\n`;
    },
  );

  // Inline code
  text = text.replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, code: string) => {
    const inner = decodeHtmlEntities(code.replace(/<[^>]+>/g, "")).trim();
    return inner ? `\`${inner}\`` : "";
  });

  // Headings h1..h6
  for (let level = 1; level <= 6; level++) {
    const re = new RegExp(`<h${level}\\b[^>]*>([\\s\\S]*?)<\\/h${level}>`, "gi");
    const prefix = "#".repeat(level);
    text = text.replace(re, (_, inner: string) => {
      const heading = decodeHtmlEntities(inner.replace(/<[^>]+>/g, ""))
        .replace(/\s+/g, " ")
        .trim();
      return heading ? `\n\n${prefix} ${heading}\n\n` : "";
    });
  }

  // Links <a href="...">text</a>
  text = text.replace(
    /<a\b([^>]*)>([\s\S]*?)<\/a>/gi,
    (_, attrs: string, inner: string) => {
      const hrefMatch = attrs.match(
        /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i,
      );
      const rawHref = hrefMatch
        ? decodeHtmlEntities(hrefMatch[1] ?? hrefMatch[2] ?? hrefMatch[3] ?? "")
        : "";
      const resolved = resolveHttpHref(rawHref, baseUrl);
      if (resolved && outboundSet.size < 200) {
        outboundSet.add(resolved);
      }

      const label = decodeHtmlEntities(inner.replace(/<[^>]+>/g, ""))
        .replace(/\s+/g, " ")
        .trim();
      if (!label) return resolved ? `<${resolved}>` : "";
      if (!resolved) return label;
      return `[${label}](${resolved})`;
    },
  );

  // Images
  text = text.replace(/<img\b([^>]*)>/gi, (_, attrs: string) => {
    const altMatch = attrs.match(/\balt\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    const srcMatch = attrs.match(/\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    const alt = altMatch ? decodeHtmlEntities(altMatch[1] ?? altMatch[2] ?? "").trim() : "";
    const rawSrc = srcMatch ? decodeHtmlEntities(srcMatch[1] ?? srcMatch[2] ?? "").trim() : "";
    const resolved = rawSrc ? resolveHttpHref(rawSrc, baseUrl) : null;
    if (!resolved) return alt;
    return `![${alt}](${resolved})`;
  });

  // Bold and italic
  text = text.replace(/<(strong|b)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, _t: string, inner: string) => {
    const clean = inner.replace(/\s+/g, " ").trim();
    return clean ? `**${clean}**` : "";
  });
  text = text.replace(/<(em|i)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, _t: string, inner: string) => {
    const clean = inner.replace(/\s+/g, " ").trim();
    return clean ? `*${clean}*` : "";
  });

  // Blockquotes
  text = text.replace(/<blockquote\b[^>]*>([\s\S]*?)<\/blockquote>/gi, (_, inner: string) => {
    const lines = decodeHtmlEntities(inner.replace(/<[^>]+>/g, ""))
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) return "";
    return `\n\n${lines.map((l) => `> ${l}`).join("\n")}\n\n`;
  });

  // List items
  text = text.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_, inner: string) => {
    const clean = inner.replace(/\s+/g, " ").trim();
    return clean ? `\n- ${clean}` : "";
  });

  // Horizontal rule & line breaks & block boundaries
  text = text.replace(/<hr\b[^>]*\/?>/gi, "\n\n---\n\n");
  text = text.replace(/<br\b[^>]*\/?>/gi, "\n");
  text = text.replace(
    /<\/(p|div|section|article|ul|ol|table|tr|figure|figcaption|dl|dt|dd)>/gi,
    "\n\n",
  );
  text = text.replace(/<(td|th)\b[^>]*>/gi, " | ");

  // Strip remaining HTML tags
  text = text.replace(/<[^>]+>/g, "");
  text = decodeHtmlEntities(text);

  // Normalize whitespace & blank lines
  const markdown = text
    .replace(/\r\n/g, "\n")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n[ \t]+/g, "\n")
    .replace(/[ \t]{2,}/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  const words = markdown.split(/\s+/).filter(Boolean);

  return {
    markdown,
    outboundLinks: Array.from(outboundSet),
    wordCount: words.length,
    charCount: markdown.length,
  };
}

export async function runUrlToMarkdown(
  rawUrl: string,
  fetcher: FetchLike = fetch,
): Promise<MarkdownResult> {
  validatePublicHttpUrl(rawUrl);

  const res = await safeFetchPublicUrl(rawUrl, { fetcher });
  const meta = extractHtmlMetadata(res.bodyText);
  const converted = htmlToMarkdown(res.bodyText, res.finalUrl);

  return {
    requestedUrl: res.requestedUrl,
    finalUrl: res.finalUrl,
    status: res.status,
    title: meta.title,
    description: meta.description,
    markdown: converted.markdown,
    wordCount: converted.wordCount,
    charCount: converted.charCount,
    bytesRead: res.bytesRead,
    truncated: res.truncated,
    outboundLinks: converted.outboundLinks,
  };
}
