import { validatePublicHttpUrl, ValidationError } from "./security";

export const MAX_REMOTE_BODY_BYTES = 512 * 1024; // 512 KB
export const DEFAULT_TIMEOUT_MS = 10_000;
export const MAX_REDIRECTS = 5;
export const USER_AGENT =
  "agent-intel-x402/1.0 (+https://github.com/dat2503/agent-intel-x402)";

export type FetchLike = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

export interface RedirectHop {
  url: string;
  status: number;
}

export interface SafeFetchResult {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  statusText: string;
  headers: Headers;
  bodyText: string;
  bytesRead: number;
  truncated: boolean;
  ttfbMs: number;
  redirectChain: RedirectHop[];
}

export async function readBodyBounded(
  response: Response,
  maxBytes = MAX_REMOTE_BODY_BYTES,
): Promise<{ text: string; bytesRead: number; truncated: boolean }> {
  if (!response.body) {
    return { text: "", bytesRead: 0, truncated: false };
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let bytesRead = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      const remaining = maxBytes - bytesRead;
      if (value.byteLength > remaining) {
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          bytesRead += remaining;
        }
        truncated = true;
        await reader.cancel();
        break;
      }

      chunks.push(value);
      bytesRead += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(bytesRead);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder("utf-8").decode(combined);
  return { text, bytesRead, truncated };
}

export async function safeFetchPublicUrl(
  rawUrl: string,
  options: {
    fetcher?: FetchLike;
    timeoutMs?: number;
    maxBytes?: number;
    maxRedirects?: number;
    accept?: string;
    method?: "GET" | "HEAD";
  } = {},
): Promise<SafeFetchResult> {
  const fetcher = options.fetcher ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? MAX_REMOTE_BODY_BYTES;
  const maxRedirects = options.maxRedirects ?? MAX_REDIRECTS;
  const method = options.method ?? "GET";

  const initialUrl = validatePublicHttpUrl(rawUrl);
  let currentUrl = initialUrl;
  const redirectChain: RedirectHop[] = [];
  const startMs = Date.now();

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let response: Response;
    try {
      response = await fetcher(currentUrl.toString(), {
        method,
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": USER_AGENT,
          Accept:
            options.accept ??
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
      });
    } catch (err) {
      clearTimeout(timer);
      if (err instanceof Error && err.name === "AbortError") {
        throw new Error(`Upstream request timed out after ${timeoutMs}ms`);
      }
      throw new Error(
        `Upstream fetch failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    const ttfbMs = Math.max(0, Date.now() - startMs);

    if (
      response.status >= 300 &&
      response.status < 400 &&
      response.headers.get("location")
    ) {
      clearTimeout(timer);
      // Drain/cancel body to avoid resource leaks
      await response.body?.cancel().catch(() => {});

      const location = response.headers.get("location")!;
      redirectChain.push({ url: currentUrl.toString(), status: response.status });

      if (hop === maxRedirects) {
        throw new Error(`Exceeded maximum redirects (${maxRedirects})`);
      }

      let nextUrl: URL;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new ValidationError(
          `Invalid redirect location "${location}"`,
          "INVALID_REDIRECT",
        );
      }

      currentUrl = validatePublicHttpUrl(nextUrl.toString());
      continue;
    }

    try {
      const { text, bytesRead, truncated } =
        method === "HEAD"
          ? { text: "", bytesRead: 0, truncated: false }
          : await readBodyBounded(response, maxBytes);

      return {
        requestedUrl: initialUrl.toString(),
        finalUrl: currentUrl.toString(),
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
        bodyText: text,
        bytesRead,
        truncated,
        ttfbMs,
        redirectChain,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error(`Exceeded maximum redirects (${maxRedirects})`);
}

export async function fetchBoundedJson<T>(
  url: string,
  options: {
    fetcher?: FetchLike;
    method?: "GET" | "POST";
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
    maxBytes?: number;
  } = {},
): Promise<{ ok: boolean; status: number; data: T | null; rawText: string }> {
  const fetcher = options.fetcher ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? MAX_REMOTE_BODY_BYTES;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetcher(url, {
      method: options.method ?? "GET",
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        Accept: "application/json",
        ...options.headers,
      },
      body: options.body,
    });

    const { text } = await readBodyBounded(response, maxBytes);
    let data: T | null = null;
    if (text.trim()) {
      try {
        data = JSON.parse(text) as T;
      } catch {
        data = null;
      }
    }

    return { ok: response.ok, status: response.status, data, rawText: text };
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new Error(`Upstream API timed out after ${timeoutMs}ms`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
