import {
  DEFAULT_TIMEOUT_MS,
  fetchBoundedJson,
  MAX_REMOTE_BODY_BYTES,
  type FetchLike,
} from "../lib/fetch";
import {
  validatePolymarketLimit,
  validatePolymarketQuery,
  validatePolymarketSlug,
  ValidationError,
} from "../lib/security";

export const POLYMARKET_GAMMA_BASE = "https://gamma-api.polymarket.com";
export const POLYMARKET_WEB_BASE = "https://polymarket.com";

export interface PolymarketOutcome {
  outcome: string;
  price: number | null;
  probabilityPct: number | null;
}

export interface PolymarketMarketSnapshot {
  id: string | null;
  title: string;
  slug: string;
  eventSlug: string | null;
  active: boolean;
  closed: boolean;
  status: "active" | "closed" | "inactive";
  outcomes: PolymarketOutcome[];
  volume24hUsd: number | null;
  totalVolumeUsd: number | null;
  liquidityUsd: number | null;
  spread: number | null;
  bestBid: number | null;
  bestAsk: number | null;
  endDate: string | null;
  url: string;
}

export interface PolymarketSnapshotReport {
  query: {
    q: string | null;
    slug: string | null;
    limit: number;
  };
  source: string;
  count: number;
  markets: PolymarketMarketSnapshot[];
  fetchedAt: string;
}

interface GammaEventRef {
  slug?: unknown;
  title?: unknown;
}

interface GammaMarketRaw {
  id?: unknown;
  question?: unknown;
  title?: unknown;
  slug?: unknown;
  description?: unknown;
  groupItemTitle?: unknown;
  active?: unknown;
  closed?: unknown;
  outcomes?: unknown;
  outcomePrices?: unknown;
  volume24hr?: unknown;
  volume24hrClob?: unknown;
  volumeNum?: unknown;
  volume?: unknown;
  liquidityNum?: unknown;
  liquidity?: unknown;
  liquidityClob?: unknown;
  spread?: unknown;
  bestBid?: unknown;
  bestAsk?: unknown;
  endDate?: unknown;
  endDateIso?: unknown;
  events?: unknown;
}

interface GammaEventRaw {
  slug?: unknown;
  title?: unknown;
  active?: unknown;
  closed?: unknown;
  markets?: unknown;
}

interface GammaPublicSearchResponse {
  events?: unknown;
  markets?: unknown;
}

function toFiniteNumber(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const parsed = Number(trimmed);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return null;
}

function roundTo(value: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function parseStringArrayField(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return parsed.map((item) => String(item).trim()).filter(Boolean);
      }
    } catch {
      return trimmed
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    }
  }
  return [];
}

function parseOutcomes(rawOutcomes: unknown, rawPrices: unknown): PolymarketOutcome[] {
  const labels = parseStringArrayField(rawOutcomes);
  const priceStrings = parseStringArrayField(rawPrices);
  const count = Math.max(labels.length, priceStrings.length);
  const result: PolymarketOutcome[] = [];

  for (let i = 0; i < count; i++) {
    const outcome = labels[i] ?? `Outcome ${i + 1}`;
    const price = toFiniteNumber(priceStrings[i]);
    const normalizedPrice = price !== null ? roundTo(price, 4) : null;
    const probabilityPct =
      price !== null && price >= 0 && price <= 1
        ? roundTo(price * 100, 2)
        : null;
    result.push({
      outcome,
      price: normalizedPrice,
      probabilityPct,
    });
  }

  return result;
}

function extractEventSlug(
  raw: GammaMarketRaw,
  parentEventSlug?: string | null,
): string | null {
  if (parentEventSlug && parentEventSlug.trim()) {
    return parentEventSlug.trim();
  }
  if (Array.isArray(raw.events)) {
    for (const ev of raw.events) {
      if (ev && typeof ev === "object") {
        const slug = (ev as GammaEventRef).slug;
        if (typeof slug === "string" && slug.trim()) {
          return slug.trim();
        }
      }
    }
  }
  return null;
}

function buildCanonicalPolymarketUrl(slug: string, eventSlug: string | null): string {
  if (eventSlug) {
    return `${POLYMARKET_WEB_BASE}/event/${encodeURIComponent(eventSlug)}`;
  }
  return `${POLYMARKET_WEB_BASE}/market/${encodeURIComponent(slug)}`;
}

export function normalizeGammaMarket(
  raw: GammaMarketRaw,
  parentEventSlug?: string | null,
  parentEventTitle?: string | null,
): PolymarketMarketSnapshot | null {
  const slug = typeof raw.slug === "string" ? raw.slug.trim() : "";
  const title =
    (typeof raw.question === "string" && raw.question.trim()) ||
    (typeof raw.title === "string" && raw.title.trim()) ||
    (typeof raw.groupItemTitle === "string" && raw.groupItemTitle.trim()) ||
    (parentEventTitle && parentEventTitle.trim()) ||
    "";

  if (!slug && !title) {
    return null;
  }

  const resolvedSlug = slug || title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  const eventSlug = extractEventSlug(raw, parentEventSlug);
  const active = Boolean(raw.active);
  const closed = Boolean(raw.closed);
  const status: PolymarketMarketSnapshot["status"] = closed
    ? "closed"
    : active
      ? "active"
      : "inactive";

  const volume24h = toFiniteNumber(raw.volume24hr ?? raw.volume24hrClob);
  const totalVolume = toFiniteNumber(raw.volumeNum ?? raw.volume);
  const liquidity = toFiniteNumber(
    raw.liquidityNum ?? raw.liquidity ?? raw.liquidityClob,
  );
  const bestBid = toFiniteNumber(raw.bestBid);
  const bestAsk = toFiniteNumber(raw.bestAsk);

  let spread = toFiniteNumber(raw.spread);
  if (spread === null && bestBid !== null && bestAsk !== null && bestAsk >= bestBid) {
    spread = roundTo(bestAsk - bestBid, 4);
  } else if (spread !== null) {
    spread = roundTo(spread, 4);
  }

  const endDate =
    (typeof raw.endDate === "string" && raw.endDate.trim()) ||
    (typeof raw.endDateIso === "string" && raw.endDateIso.trim()) ||
    null;

  return {
    id:
      typeof raw.id === "string" || typeof raw.id === "number"
        ? String(raw.id)
        : null,
    title: title || resolvedSlug,
    slug: resolvedSlug,
    eventSlug,
    active,
    closed,
    status,
    outcomes: parseOutcomes(raw.outcomes, raw.outcomePrices),
    volume24hUsd: volume24h !== null ? roundTo(volume24h, 2) : null,
    totalVolumeUsd: totalVolume !== null ? roundTo(totalVolume, 2) : null,
    liquidityUsd: liquidity !== null ? roundTo(liquidity, 2) : null,
    spread,
    bestBid: bestBid !== null ? roundTo(bestBid, 4) : null,
    bestAsk: bestAsk !== null ? roundTo(bestAsk, 4) : null,
    endDate,
    url: buildCanonicalPolymarketUrl(resolvedSlug, eventSlug),
  };
}

function flattenEventsToMarkets(events: unknown): PolymarketMarketSnapshot[] {
  if (!Array.isArray(events)) return [];
  const results: PolymarketMarketSnapshot[] = [];

  for (const item of events) {
    if (!item || typeof item !== "object") continue;
    const ev = item as GammaEventRaw;
    const eventSlug = typeof ev.slug === "string" ? ev.slug.trim() : null;
    const eventTitle = typeof ev.title === "string" ? ev.title.trim() : null;
    if (!Array.isArray(ev.markets)) continue;

    for (const m of ev.markets) {
      if (!m || typeof m !== "object") continue;
      const normalized = normalizeGammaMarket(
        m as GammaMarketRaw,
        eventSlug,
        eventTitle,
      );
      if (normalized) results.push(normalized);
    }
  }

  return results;
}

function matchesSearchQuery(market: PolymarketMarketSnapshot, query: string): boolean {
  const haystack = `${market.title} ${market.slug} ${market.eventSlug ?? ""}`.toLowerCase();
  const tokens = query
    .toLowerCase()
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length === 0) return true;
  return tokens.every((token) => haystack.includes(token));
}

function deduplicateMarkets(
  markets: PolymarketMarketSnapshot[],
): PolymarketMarketSnapshot[] {
  const seen = new Set<string>();
  const out: PolymarketMarketSnapshot[] = [];
  for (const m of markets) {
    const key = m.id ? `id:${m.id}` : `slug:${m.slug}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(m);
  }
  return out;
}

export async function runPolymarketSnapshot(
  options: {
    q?: string;
    slug?: string;
    limit?: string | number;
  },
  fetcher: FetchLike = fetch,
): Promise<PolymarketSnapshotReport> {
  const slug =
    options.slug !== undefined && options.slug.trim() !== ""
      ? validatePolymarketSlug(options.slug)
      : null;
  const q =
    options.q !== undefined && options.q.trim() !== ""
      ? validatePolymarketQuery(options.q)
      : null;
  const limit = validatePolymarketLimit(options.limit);

  if (!slug && !q) {
    throw new ValidationError(
      "Provide at least one query parameter: `q` (search term) or `slug` (Polymarket market/event slug).",
      "MISSING_PARAM",
    );
  }

  let collected: PolymarketMarketSnapshot[] = [];
  let source = `${POLYMARKET_GAMMA_BASE}/markets`;

  if (slug) {
    // 1. Try direct market lookup by slug
    const marketUrl = new URL("/markets", POLYMARKET_GAMMA_BASE);
    marketUrl.searchParams.set("slug", slug);

    const marketRes = await fetchBoundedJson<GammaMarketRaw[]>(marketUrl.toString(), {
      fetcher,
      timeoutMs: DEFAULT_TIMEOUT_MS,
      maxBytes: MAX_REMOTE_BODY_BYTES,
    });

    if (!marketRes.ok) {
      throw new Error(
        `Polymarket Gamma API /markets returned HTTP ${marketRes.status}.`,
      );
    }

    if (Array.isArray(marketRes.data) && marketRes.data.length > 0) {
      collected = marketRes.data
        .map((m) => normalizeGammaMarket(m))
        .filter((m): m is PolymarketMarketSnapshot => m !== null);
      source = `${POLYMARKET_GAMMA_BASE}/markets`;
    } else {
      // 2. Fallback to event lookup by slug (events contain nested markets)
      const eventUrl = new URL("/events", POLYMARKET_GAMMA_BASE);
      eventUrl.searchParams.set("slug", slug);

      const eventRes = await fetchBoundedJson<GammaEventRaw[]>(eventUrl.toString(), {
        fetcher,
        timeoutMs: DEFAULT_TIMEOUT_MS,
        maxBytes: MAX_REMOTE_BODY_BYTES,
      });

      if (!eventRes.ok) {
        throw new Error(
          `Polymarket Gamma API /events returned HTTP ${eventRes.status}.`,
        );
      }

      collected = flattenEventsToMarkets(eventRes.data);
      source = `${POLYMARKET_GAMMA_BASE}/events`;
    }

    if (q) {
      collected = collected.filter((m) => matchesSearchQuery(m, q));
    }
  } else if (q) {
    // 1. Try Gamma public-search endpoint first for full-catalog search
    const searchUrl = new URL("/public-search", POLYMARKET_GAMMA_BASE);
    searchUrl.searchParams.set("q", q);
    searchUrl.searchParams.set("limit_per_type", String(limit));

    let searchSucceeded = false;
    try {
      const searchRes = await fetchBoundedJson<GammaPublicSearchResponse>(
        searchUrl.toString(),
        {
          fetcher,
          timeoutMs: DEFAULT_TIMEOUT_MS,
          maxBytes: MAX_REMOTE_BODY_BYTES,
        },
      );

      if (searchRes.ok && searchRes.data && typeof searchRes.data === "object") {
        const fromEvents = flattenEventsToMarkets(searchRes.data.events);
        const fromMarkets = Array.isArray(searchRes.data.markets)
          ? searchRes.data.markets
              .map((m) => normalizeGammaMarket(m as GammaMarketRaw))
              .filter((m): m is PolymarketMarketSnapshot => m !== null)
          : [];
        collected = deduplicateMarkets([...fromMarkets, ...fromEvents]);
        source = `${POLYMARKET_GAMMA_BASE}/public-search`;
        searchSucceeded = true;
      }
    } catch {
      // Fall through to /markets scan fallback
    }

    // 2. Fallback to /markets sorted by 24h volume with token matching
    if (!searchSucceeded || collected.length === 0) {
      const marketsUrl = new URL("/markets", POLYMARKET_GAMMA_BASE);
      marketsUrl.searchParams.set("active", "true");
      marketsUrl.searchParams.set("closed", "false");
      marketsUrl.searchParams.set("limit", "100");
      marketsUrl.searchParams.set("order", "volume24hr");
      marketsUrl.searchParams.set("ascending", "false");

      const marketsRes = await fetchBoundedJson<GammaMarketRaw[]>(
        marketsUrl.toString(),
        {
          fetcher,
          timeoutMs: DEFAULT_TIMEOUT_MS,
          maxBytes: MAX_REMOTE_BODY_BYTES,
        },
      );

      if (!marketsRes.ok) {
        if (!searchSucceeded) {
          throw new Error(
            `Polymarket Gamma API /markets returned HTTP ${marketsRes.status}.`,
          );
        }
      } else if (Array.isArray(marketsRes.data)) {
        const normalized = marketsRes.data
          .map((m) => normalizeGammaMarket(m))
          .filter((m): m is PolymarketMarketSnapshot => m !== null)
          .filter((m) => matchesSearchQuery(m, q));

        if (normalized.length > 0) {
          collected = normalized;
          source = `${POLYMARKET_GAMMA_BASE}/markets`;
        }
      }
    }
  }

  const deduped = deduplicateMarkets(collected);
  deduped.sort((a, b) => (b.volume24hUsd ?? -1) - (a.volume24hUsd ?? -1));
  const markets = deduped.slice(0, limit);

  return {
    query: { q, slug, limit },
    source,
    count: markets.length,
    markets,
    fetchedAt: new Date().toISOString(),
  };
}
