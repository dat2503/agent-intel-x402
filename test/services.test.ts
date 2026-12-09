import { describe, expect, it } from "vitest";
import { readBodyBounded } from "../src/lib/fetch";
import {
  computeEmailSecurityScore,
  parseDmarcRecords,
  parseSpfRecords,
} from "../src/services/dnsWhois";
import { htmlToMarkdown } from "../src/services/markdown";
import { parseRobotsTxt } from "../src/services/siteAudit";

describe("HTML-to-Markdown conversion", () => {
  it("strips scripts, styles, nav, and footer while preserving structure and deduplicating links", () => {
    const html = `
      <!doctype html>
      <html>
        <head>
          <style>body { color: red; }</style>
          <script>alert("xss")</script>
        </head>
        <body>
          <nav><a href="/home">Home</a></nav>
          <main>
            <h1>Agent Intel Guide</h1>
            <p>Pay with <strong>USDC</strong> on <em>Base</em>.</p>
            <h2>Endpoints</h2>
            <ul>
              <li><a href="/v1/site-audit">Site Audit</a></li>
              <li><a href="https://example.com/v1/site-audit">Duplicate Link</a></li>
              <li><a href="https://x402.org">x402 Protocol</a></li>
              <li><a href="javascript:void(0)">Ignored JS</a></li>
            </ul>
            <pre><code>curl https://example.com/health</code></pre>
            <blockquote>Machine-native micropayments.</blockquote>
          </main>
          <footer>© 2026 Noise Footer</footer>
        </body>
      </html>
    `;

    const result = htmlToMarkdown(html, "https://example.com/guide");

    expect(result.markdown).toContain("# Agent Intel Guide");
    expect(result.markdown).toContain("## Endpoints");
    expect(result.markdown).toContain("**USDC**");
    expect(result.markdown).toContain("*Base*");
    expect(result.markdown).toContain("[Site Audit](https://example.com/v1/site-audit)");
    expect(result.markdown).toContain("```\ncurl https://example.com/health\n```");
    expect(result.markdown).toContain("> Machine-native micropayments.");
    expect(result.markdown).not.toContain('alert("xss")');
    expect(result.markdown).not.toContain("color: red");
    expect(result.markdown).not.toContain("Noise Footer");

    // Deduplicated outbound links (ignoring nav and javascript:)
    expect(result.outboundLinks).toEqual([
      "https://example.com/v1/site-audit",
      "https://x402.org/",
    ]);
    expect(result.wordCount).toBeGreaterThan(10);
    expect(result.charCount).toBe(result.markdown.length);
  });
});

describe("DNS SPF / DMARC parsing & email security scoring", () => {
  it("scores a hardened domain (MX + SPF -all + DMARC p=reject + rua + CAA) as 100 / A", () => {
    const spf = parseSpfRecords(["v=spf1 include:_spf.google.com -all"]);
    const dmarc = parseDmarcRecords([
      "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@example.com",
    ]);

    expect(spf.present).toBe(true);
    expect(spf.valid).toBe(true);
    expect(spf.allQualifier).toBe("-all");

    expect(dmarc.present).toBe(true);
    expect(dmarc.valid).toBe(true);
    expect(dmarc.policy).toBe("reject");
    expect(dmarc.rua).toEqual(["mailto:dmarc@example.com"]);

    const scored = computeEmailSecurityScore({
      mx: ["10 mx1.example.com."],
      caa: ['0 issue "letsencrypt.org"'],
      spf,
      dmarc,
    });
    expect(scored.score).toBe(100);
    expect(scored.grade).toBe("A");
    expect(scored.breakdown.notes).toHaveLength(0);
  });

  it("penalizes missing DMARC, unsafe +all SPF, and multiple SPF records", () => {
    const unsafeSpf = parseSpfRecords(["v=spf1 +all"]);
    const missingDmarc = parseDmarcRecords([]);
    const unsafeScore = computeEmailSecurityScore({
      mx: ["10 mail.example.com."],
      caa: [],
      spf: unsafeSpf,
      dmarc: missingDmarc,
    });
    expect(unsafeSpf.allQualifier).toBe("+all");
    expect(unsafeScore.score).toBe(20);
    expect(unsafeScore.grade).toBe("F");

    const multiSpf = parseSpfRecords(["v=spf1 -all", "v=spf1 ~all"]);
    expect(multiSpf.multipleRecords).toBe(true);
    expect(multiSpf.valid).toBe(false);
    const multiScore = computeEmailSecurityScore({
      mx: ["10 mail.example.com."],
      caa: [],
      spf: multiSpf,
      dmarc: parseDmarcRecords(["v=DMARC1; p=none"]),
    });
    expect(multiScore.score).toBe(45);
    expect(multiScore.grade).toBe("D");
  });
});

describe("Robots.txt AI-crawler parsing & bounded response streaming", () => {
  it("detects blocked AI bots and sitemaps in robots.txt", () => {
    const parsed = parseRobotsTxt(`
      User-agent: GPTBot
      Disallow: /

      User-agent: ClaudeBot
      Disallow: /

      Sitemap: https://example.com/sitemap.xml
    `);
    expect(parsed.blocksAllBots).toBe(false);
    expect(parsed.blockedAiBots).toEqual(["gptbot", "claudebot"]);
    expect(parsed.sitemaps).toEqual(["https://example.com/sitemap.xml"]);
  });

  it("caps response body reading at maxBytes and marks truncated=true", async () => {
    const largeChunk = new Uint8Array(64 * 1024).fill(65); // 64 KB of 'A'
    let emitted = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (emitted >= 12) {
          controller.close();
          return;
        }
        emitted++;
        controller.enqueue(largeChunk);
      },
    });
    const response = new Response(stream);
    const { bytesRead, truncated, text } = await readBodyBounded(response, 100 * 1024);

    expect(bytesRead).toBe(100 * 1024);
    expect(truncated).toBe(true);
    expect(text.length).toBe(100 * 1024);
    expect(emitted).toBeLessThan(12); // Stopped early via reader.cancel()
  });
});
