import { fetchBoundedJson, type FetchLike } from "../lib/fetch";
import { validateGithubRepo } from "../lib/security";

interface GithubRepoApi {
  full_name: string;
  html_url: string;
  description: string | null;
  homepage: string | null;
  default_branch: string;
  visibility?: string;
  archived: boolean;
  disabled: boolean;
  fork: boolean;
  stargazers_count: number;
  forks_count: number;
  subscribers_count?: number;
  watchers_count: number;
  open_issues_count: number;
  size: number;
  language: string | null;
  topics?: string[];
  license: { spdx_id?: string; name?: string } | null;
  created_at: string;
  updated_at: string;
  pushed_at: string;
}

interface GithubCommitApi {
  sha: string;
  commit?: {
    message?: string;
    author?: { name?: string; date?: string };
  };
  author?: { login?: string } | null;
}

interface GithubReleaseApi {
  tag_name: string;
  name: string | null;
  published_at: string | null;
  prerelease: boolean;
  draft: boolean;
}

export class UpstreamHttpError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "UpstreamHttpError";
    this.status = status;
  }
}

export interface GithubRepoIntelReport {
  repo: string;
  url: string;
  description: string | null;
  homepage: string | null;
  defaultBranch: string;
  archived: boolean;
  disabled: boolean;
  isFork: boolean;
  metrics: {
    stars: number;
    forks: number;
    watchers: number;
    openIssues: number;
    sizeKb: number;
    primaryLanguage: string | null;
    topics: string[];
    license: string | null;
  };
  timestamps: {
    createdAt: string;
    updatedAt: string;
    pushedAt: string;
    daysSinceLastPush: number;
  };
  activityTier: "active" | "maintained" | "stale" | "dormant" | "archived";
  recentCommits: Array<{
    sha: string;
    message: string;
    author: string | null;
    date: string | null;
  }>;
  recentReleases: Array<{
    tag: string;
    name: string | null;
    publishedAt: string | null;
    prerelease: boolean;
  }>;
  riskSignals: string[];
}

export async function runGithubRepoIntel(
  rawRepo: string,
  fetcher: FetchLike = fetch,
  nowMs = Date.now(),
): Promise<GithubRepoIntelReport> {
  const { owner, repo, fullName } = validateGithubRepo(rawRepo);
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  };

  const base = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const [repoRes, commitsRes, releasesRes] = await Promise.all([
    fetchBoundedJson<GithubRepoApi>(base, { fetcher, headers, timeoutMs: 8_000 }),
    fetchBoundedJson<GithubCommitApi[]>(`${base}/commits?per_page=8`, {
      fetcher,
      headers,
      timeoutMs: 8_000,
    }).catch(() => ({ ok: false, status: 0, data: null, rawText: "" })),
    fetchBoundedJson<GithubReleaseApi[]>(`${base}/releases?per_page=5`, {
      fetcher,
      headers,
      timeoutMs: 8_000,
    }).catch(() => ({ ok: false, status: 0, data: null, rawText: "" })),
  ]);

  if (repoRes.status === 404) {
    throw new UpstreamHttpError(
      404,
      `GitHub repository "${fullName}" was not found or is private.`,
    );
  }
  if (repoRes.status === 403 || repoRes.status === 429) {
    throw new UpstreamHttpError(
      502,
      "GitHub API rate limit reached; please retry shortly.",
    );
  }
  if (!repoRes.ok || !repoRes.data) {
    throw new UpstreamHttpError(
      502,
      `GitHub API returned HTTP ${repoRes.status} for "${fullName}".`,
    );
  }

  const data = repoRes.data;
  const pushedMs = Date.parse(data.pushed_at);
  const daysSinceLastPush = Number.isFinite(pushedMs)
    ? Math.max(0, Math.floor((nowMs - pushedMs) / (1000 * 60 * 60 * 24)))
    : 0;

  let activityTier: GithubRepoIntelReport["activityTier"];
  if (data.archived) {
    activityTier = "archived";
  } else if (daysSinceLastPush <= 30) {
    activityTier = "active";
  } else if (daysSinceLastPush <= 180) {
    activityTier = "maintained";
  } else if (daysSinceLastPush <= 365) {
    activityTier = "stale";
  } else {
    activityTier = "dormant";
  }

  const recentCommits = Array.isArray(commitsRes.data)
    ? commitsRes.data.slice(0, 8).map((c) => ({
        sha: c.sha.slice(0, 7),
        message: (c.commit?.message ?? "").split("\n")[0].slice(0, 140),
        author: c.author?.login ?? c.commit?.author?.name ?? null,
        date: c.commit?.author?.date ?? null,
      }))
    : [];

  const recentReleases = Array.isArray(releasesRes.data)
    ? releasesRes.data
        .filter((r) => !r.draft)
        .slice(0, 5)
        .map((r) => ({
          tag: r.tag_name,
          name: r.name,
          publishedAt: r.published_at,
          prerelease: r.prerelease,
        }))
    : [];

  const license =
    data.license?.spdx_id && data.license.spdx_id !== "NOASSERTION"
      ? data.license.spdx_id
      : data.license?.name ?? null;

  const riskSignals: string[] = [];
  if (data.archived) riskSignals.push("ARCHIVED");
  if (data.disabled) riskSignals.push("DISABLED");
  if (data.fork) riskSignals.push("FORKED_REPO");
  if (!license) riskSignals.push("NO_LICENSE");
  if (daysSinceLastPush > 365) {
    riskSignals.push("DORMANT_OVER_365D");
  } else if (daysSinceLastPush > 180) {
    riskSignals.push("STALE_PUSH_OVER_180D");
  }
  if (recentReleases.length === 0) riskSignals.push("NO_RELEASES");
  if (
    data.stargazers_count >= 50 &&
    data.open_issues_count > Math.max(100, data.stargazers_count * 0.25)
  ) {
    riskSignals.push("HIGH_OPEN_ISSUE_RATIO");
  }

  return {
    repo: data.full_name,
    url: data.html_url,
    description: data.description,
    homepage: data.homepage || null,
    defaultBranch: data.default_branch,
    archived: data.archived,
    disabled: data.disabled,
    isFork: data.fork,
    metrics: {
      stars: data.stargazers_count,
      forks: data.forks_count,
      watchers: data.subscribers_count ?? data.watchers_count,
      openIssues: data.open_issues_count,
      sizeKb: data.size,
      primaryLanguage: data.language,
      topics: data.topics ?? [],
      license,
    },
    timestamps: {
      createdAt: data.created_at,
      updatedAt: data.updated_at,
      pushedAt: data.pushed_at,
      daysSinceLastPush,
    },
    activityTier,
    recentCommits,
    recentReleases,
    riskSignals,
  };
}
