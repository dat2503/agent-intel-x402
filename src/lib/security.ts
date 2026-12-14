export class ValidationError extends Error {
  readonly status = 400;
  readonly code: string;

  constructor(message: string, code = "INVALID_INPUT") {
    super(message);
    this.name = "ValidationError";
    this.code = code;
  }
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
]);

const BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".localdomain",
  ".home.arpa",
];

function isBlockedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (
    !Number.isInteger(a) ||
    !Number.isInteger(b) ||
    !Number.isInteger(c) ||
    !Number.isInteger(d) ||
    a < 0 ||
    a > 255 ||
    b < 0 ||
    b > 255 ||
    c < 0 ||
    c > 255 ||
    d < 0 ||
    d > 255
  ) {
    return true;
  }

  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast

  return false;
}

function parseDottedIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function parseIpv6Groups(rawHost: string): number[] | null {
  const host = rawHost.startsWith("[") && rawHost.endsWith("]")
    ? rawHost.slice(1, -1)
    : rawHost;

  // Strip zone index if present (e.g. fe80::1%eth0)
  const zoneIdx = host.indexOf("%");
  const clean = zoneIdx === -1 ? host : host.slice(0, zoneIdx);

  // Handle embedded IPv4 tail (e.g. ::ffff:127.0.0.1)
  let normalized = clean;
  const lastColon = clean.lastIndexOf(":");
  if (lastColon !== -1 && clean.slice(lastColon + 1).includes(".")) {
    const ipv4 = parseDottedIpv4(clean.slice(lastColon + 1));
    if (!ipv4) return null;
    const hi = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const lo = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    normalized = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) return null;

  const parseHalf = (half: string): number[] | null => {
    if (half === "") return [];
    const parts = half.split(":");
    const out: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
      out.push(parseInt(part, 16));
    }
    return out;
  };

  const left = parseHalf(halves[0]);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseHalf(halves[1]);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedIpv6(groups: number[]): boolean {
  const allZero = groups.every((g) => g === 0);
  if (allZero) return true; // ::

  // ::1 loopback
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) {
    return true;
  }

  // fc00::/7 Unique Local Address
  if ((groups[0] & 0xfe00) === 0xfc00) return true;

  // fe80::/10 Link-Local
  if ((groups[0] & 0xffc0) === 0xfe80) return true;

  // fec0::/10 Deprecated Site-Local
  if ((groups[0] & 0xffc0) === 0xfec0) return true;

  // ff00::/8 Multicast
  if ((groups[0] & 0xff00) === 0xff00) return true;

  // 2001:db8::/32 Documentation
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;

  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    return isBlockedIpv4Octets(
      (groups[6] >> 8) & 0xff,
      groups[6] & 0xff,
      (groups[7] >> 8) & 0xff,
      groups[7] & 0xff,
    );
  }

  // ::/96 IPv4-compatible IPv6
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0
  ) {
    return isBlockedIpv4Octets(
      (groups[6] >> 8) & 0xff,
      groups[6] & 0xff,
      (groups[7] >> 8) & 0xff,
      groups[7] & 0xff,
    );
  }

  // 2002::/16 6to4
  if (groups[0] === 0x2002) {
    return isBlockedIpv4Octets(
      (groups[1] >> 8) & 0xff,
      groups[1] & 0xff,
      (groups[2] >> 8) & 0xff,
      groups[2] & 0xff,
    );
  }

  // 64:ff9b::/96 NAT64
  if (
    groups[0] === 0x0064 &&
    groups[1] === 0xff9b &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0
  ) {
    return isBlockedIpv4Octets(
      (groups[6] >> 8) & 0xff,
      groups[6] & 0xff,
      (groups[7] >> 8) & 0xff,
      groups[7] & 0xff,
    );
  }

  return false;
}

export function assertPublicHostname(hostname: string): void {
  const normalized = hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (!normalized) {
    throw new ValidationError("URL hostname is empty.", "SSRF_BLOCKED");
  }

  if (BLOCKED_HOSTNAMES.has(normalized)) {
    throw new ValidationError(
      `Host "${normalized}" is blocked by SSRF policy.`,
      "SSRF_BLOCKED",
    );
  }

  for (const suffix of BLOCKED_SUFFIXES) {
    if (normalized.endsWith(suffix)) {
      throw new ValidationError(
        `Host "${normalized}" is blocked by SSRF policy.`,
        "SSRF_BLOCKED",
      );
    }
  }

  // Check IPv6 literal
  if (normalized.includes(":") || normalized.startsWith("[")) {
    const groups = parseIpv6Groups(normalized);
    if (!groups || isBlockedIpv6(groups)) {
      throw new ValidationError(
        `IPv6 host "${normalized}" is blocked by SSRF policy.`,
        "SSRF_BLOCKED",
      );
    }
    return;
  }

  // Reject purely numeric or hex-literal hosts (e.g. 2130706433 or 0x7f000001)
  if (/^\d+$/.test(normalized) || /^0x[0-9a-f]+$/i.test(normalized)) {
    throw new ValidationError(
      `Numeric IP host "${normalized}" is blocked by SSRF policy.`,
      "SSRF_BLOCKED",
    );
  }

  // Check dotted IPv4
  const ipv4 = parseDottedIpv4(normalized);
  if (ipv4) {
    if (isBlockedIpv4Octets(ipv4[0], ipv4[1], ipv4[2], ipv4[3])) {
      throw new ValidationError(
        `IPv4 host "${normalized}" is in a private or reserved range.`,
        "SSRF_BLOCKED",
      );
    }
    return;
  }

  // Reject octal/hex dotted IPv4 obfuscation (e.g., 0177.0.0.1)
  const dotParts = normalized.split(".");
  if (dotParts.every((p) => /^(0x[0-9a-f]+|\d+)$/i.test(p))) {
    throw new ValidationError(
      `Non-standard numeric IP host "${normalized}" is blocked by SSRF policy.`,
      "SSRF_BLOCKED",
    );
  }

  // Require public FQDN with at least one dot
  if (!normalized.includes(".")) {
    throw new ValidationError(
      `Single-label host "${normalized}" is not allowed.`,
      "SSRF_BLOCKED",
    );
  }
}

export function validatePublicHttpUrl(rawUrl: string): URL {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new ValidationError(
      "Query parameter `url` must be a valid http/https URL (max 2048 chars).",
      "INVALID_URL",
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new ValidationError(
      "Query parameter `url` is not a valid URL.",
      "INVALID_URL",
    );
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ValidationError(
      `URL scheme "${parsed.protocol}" is not allowed; only http and https are supported.`,
      "SSRF_BLOCKED",
    );
  }

  if (parsed.username || parsed.password) {
    throw new ValidationError(
      "URLs containing embedded credentials are not allowed.",
      "SSRF_BLOCKED",
    );
  }

  assertPublicHostname(parsed.hostname);
  return parsed;
}

export function validateDomain(rawDomain: string): string {
  const domain = rawDomain.trim().toLowerCase().replace(/\.+$/, "");
  if (!domain || domain.length > 253) {
    throw new ValidationError(
      "Query parameter `domain` must be a valid public domain name.",
      "INVALID_DOMAIN",
    );
  }

  if (domain.includes("://") || domain.includes("/") || domain.includes(":")) {
    throw new ValidationError(
      "Query parameter `domain` must be a bare domain (e.g. example.com), not a URL.",
      "INVALID_DOMAIN",
    );
  }

  const labelRegex = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const labels = domain.split(".");
  if (labels.length < 2 || !labels.every((l) => labelRegex.test(l))) {
    throw new ValidationError(
      `Invalid domain name "${rawDomain}".`,
      "INVALID_DOMAIN",
    );
  }

  // Reject pure IPv4 strings passed as domain
  if (parseDottedIpv4(domain)) {
    throw new ValidationError(
      "Query parameter `domain` must be a domain name, not an IP address.",
      "INVALID_DOMAIN",
    );
  }

  // Block TLD of pure digits
  if (/^\d+$/.test(labels[labels.length - 1])) {
    throw new ValidationError(
      `Invalid TLD in domain "${rawDomain}".`,
      "INVALID_DOMAIN",
    );
  }

  assertPublicHostname(domain);
  return domain;
}

export function validateDomainOrUrl(rawInput: string): {
  domain: string;
  homepageUrl: string;
} {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new ValidationError(
      "Query parameter `domain` (or `url`) must be a valid public domain or http/https URL.",
      "INVALID_DOMAIN",
    );
  }

  let hostname: string;

  if (trimmed.includes("://")) {
    const parsed = validatePublicHttpUrl(trimmed);
    hostname = parsed.hostname;
  } else if (/^(javascript|data|file|ftp|gopher|ws|wss|mailto):/i.test(trimmed)) {
    throw new ValidationError(
      `Unsupported URL scheme in "${rawInput}".`,
      "SSRF_BLOCKED",
    );
  } else if (/[/?#:\s@]/.test(trimmed)) {
    if (/\s/.test(trimmed)) {
      throw new ValidationError(
        `Invalid domain or URL "${rawInput}".`,
        "INVALID_DOMAIN",
      );
    }
    const parsed = validatePublicHttpUrl(`https://${trimmed}`);
    hostname = parsed.hostname;
  } else {
    assertPublicHostname(trimmed);
    hostname = trimmed;
  }

  let cleanHost = hostname.trim().toLowerCase().replace(/\.+$/, "");
  const labels = cleanHost.split(".");
  if (labels.length >= 3 && labels[0] === "www") {
    cleanHost = labels.slice(1).join(".");
  }

  const domain = validateDomain(cleanHost);
  return {
    domain,
    homepageUrl: `https://${domain}/`,
  };
}

export function validateGithubRepo(rawRepo: string): { owner: string; repo: string; fullName: string } {
  const cleaned = rawRepo.trim().replace(/^\/+|\/+$/g, "");
  const parts = cleaned.split("/");
  if (parts.length !== 2) {
    throw new ValidationError(
      "Query parameter `repo` must be in `owner/repo` format (e.g. cloudflare/workers-sdk).",
      "INVALID_REPO",
    );
  }

  const [owner, repo] = parts;
  const ownerRe = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
  const repoRe = /^[A-Za-z0-9._-]{1,100}$/;

  if (
    !ownerRe.test(owner) ||
    !repoRe.test(repo) ||
    repo === "." ||
    repo === ".." ||
    repo.includes("..")
  ) {
    throw new ValidationError(
      `Invalid GitHub repository identifier "${rawRepo}".`,
      "INVALID_REPO",
    );
  }

  return { owner, repo, fullName: `${owner}/${repo}` };
}

export function validateEvmAddress(rawAddress: string): string {
  const trimmed = rawAddress.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
    throw new ValidationError(
      "Query parameter `address` must be a valid 20-byte hex EVM address (0x...).",
      "INVALID_ADDRESS",
    );
  }
  return trimmed;
}

export function validateTokenChain(rawChain: string | undefined): "base" {
  const chain = (rawChain ?? "base").trim().toLowerCase();
  if (chain !== "base") {
    throw new ValidationError(
      `Unsupported chain "${chain}". Supported chains: base.`,
      "INVALID_CHAIN",
    );
  }
  return "base";
}

export function validateTxHash(rawTx: string): string {
  const trimmed = rawTx.trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(trimmed)) {
    throw new ValidationError(
      "Query parameter `tx` must be a valid 32-byte hex transaction hash (0x + 64 hex chars).",
      "INVALID_TX_HASH",
    );
  }
  return trimmed.toLowerCase();
}

export function validateNonNegativeNumber(
  raw: string | number,
  paramName: string,
): number {
  const parsed = typeof raw === "number" ? raw : Number(raw.trim());
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new ValidationError(
      `Parameter \`${paramName}\` must be a finite non-negative number.`,
      "INVALID_NUMBER",
    );
  }
  return parsed;
}

export const MAX_PROMPT_GUARD_CHARS = 100_000;

export function validatePromptText(rawText: string): string {
  if (rawText.length === 0) {
    throw new ValidationError(
      "Parameter `text` must be a non-empty string.",
      "MISSING_PARAM",
    );
  }
  if (rawText.length > MAX_PROMPT_GUARD_CHARS) {
    throw new ValidationError(
      `Parameter \`text\` exceeds maximum length of ${MAX_PROMPT_GUARD_CHARS} characters.`,
      "TEXT_TOO_LONG",
    );
  }
  return rawText;
}

export const MAX_POLYMARKET_QUERY_CHARS = 200;
export const MAX_POLYMARKET_SLUG_CHARS = 200;
export const DEFAULT_POLYMARKET_LIMIT = 5;
export const MAX_POLYMARKET_LIMIT = 10;

export function validatePolymarketQuery(rawQuery: string): string {
  const trimmed = rawQuery.trim();
  if (!trimmed) {
    throw new ValidationError(
      "Parameter `q` must be a non-empty search string.",
      "INVALID_QUERY",
    );
  }
  if (trimmed.length > MAX_POLYMARKET_QUERY_CHARS) {
    throw new ValidationError(
      `Parameter \`q\` exceeds maximum length of ${MAX_POLYMARKET_QUERY_CHARS} characters.`,
      "INVALID_QUERY",
    );
  }
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new ValidationError(
      "Parameter `q` contains invalid control characters.",
      "INVALID_QUERY",
    );
  }
  return trimmed;
}

export function validatePolymarketSlug(rawSlug: string): string {
  const trimmed = rawSlug.trim().toLowerCase();
  if (!trimmed || trimmed.length > MAX_POLYMARKET_SLUG_CHARS) {
    throw new ValidationError(
      "Parameter `slug` must be a valid Polymarket market or event slug.",
      "INVALID_SLUG",
    );
  }
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(trimmed)) {
    throw new ValidationError(
      `Invalid Polymarket slug "${rawSlug}". Expected lowercase letters, numbers, hyphens, or underscores.`,
      "INVALID_SLUG",
    );
  }
  return trimmed;
}

export function validatePolymarketLimit(rawLimit: string | number | undefined): number {
  if (rawLimit === undefined || rawLimit === null || rawLimit === "") {
    return DEFAULT_POLYMARKET_LIMIT;
  }
  const parsed =
    typeof rawLimit === "number" ? rawLimit : Number(String(rawLimit).trim());
  if (
    !Number.isInteger(parsed) ||
    parsed < 1 ||
    parsed > MAX_POLYMARKET_LIMIT
  ) {
    throw new ValidationError(
      `Parameter \`limit\` must be an integer between 1 and ${MAX_POLYMARKET_LIMIT}.`,
      "INVALID_LIMIT",
    );
  }
  return parsed;
}

export const MAX_X402_HEADER_CHARS = 32_768;

export function validateX402HeaderInput(rawHeader: string): string {
  const trimmed = rawHeader.trim();
  if (!trimmed) {
    throw new ValidationError(
      "Parameter `header` must be a non-empty base64 or JSON x402 header string.",
      "MISSING_PARAM",
    );
  }
  if (trimmed.length > MAX_X402_HEADER_CHARS) {
    throw new ValidationError(
      `Parameter \`header\` exceeds maximum length of ${MAX_X402_HEADER_CHARS} characters.`,
      "HEADER_TOO_LONG",
    );
  }
  return trimmed;
}
