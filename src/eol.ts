import { fetchCachedJson } from "./cache.js";
import type {
  EolCheckResult,
  EolProductResponse,
  EolProductsResponse,
  EolProductSummary,
  EolRelease,
  FetchLike,
  NormalizedCycle,
  ProductSearchResult,
  SupportStatus,
} from "./types.js";

export const ENDOFLIFE_API_BASE = "https://endoflife.date/api/v1";
export const USER_AGENT = "eol.2-38.com/1.0";
export const EOL_CACHE_TTL_SECONDS = 21600; // 6 hours

export const BUILTIN_PRODUCT_ALIASES: Record<string, string> = {
  node: "nodejs",
  "node.js": "nodejs",
  nodejs: "nodejs",
  next: "nextjs",
  "next.js": "nextjs",
  nextjs: "nextjs",
  postgres: "postgresql",
  pg: "postgresql",
  psql: "postgresql",
  pgsql: "postgresql",
  py: "python",
  python3: "python",
  python2: "python",
  ts: "typescript",
  cf: "cloudflare",
  k8s: "kubernetes",
  kube: "kubernetes",
  golang: "go",
  reactjs: "react",
  "react.js": "react",
  vuejs: "vue",
  "vue.js": "vue",
  nuxtjs: "nuxt",
  "nuxt.js": "nuxt",
  sveltejs: "svelte",
  "svelte.js": "svelte",
  ror: "rails",
  "ruby-on-rails": "rails",
  rubyonrails: "rails",
  rustlang: "rust",
  "rust-lang": "rust",
  ".net": "dotnet",
  dotnetcore: "dotnet",
  alpine: "alpine-linux",
  alpinelinux: "alpine-linux",
  docker: "docker-engine",
  mongo: "mongodb",
  tailwind: "tailwind-css",
  tailwindcss: "tailwind-css",
  springboot: "spring-boot",
  kafka: "apache-kafka",
  temurin: "eclipse-temurin",
  java: "eclipse-temurin",
  openjdk: "eclipse-temurin",
};

export interface NormalizedVersion {
  normalized: string;
  rangeNormalized: boolean;
}

/**
 * Normalize semver ranges and prefixes from package.json / lockfiles / CLI output.
 * Examples:
 * - "v20.18.1" -> { normalized: "20.18.1", rangeNormalized: false }
 * - "^20.11.0" -> { normalized: "20.11.0", rangeNormalized: true }
 * - "~3.12.7"  -> { normalized: "3.12.7", rangeNormalized: true }
 * - ">=18.0.0 <20.0.0" -> { normalized: "18.0.0", rangeNormalized: true }
 * - "20.x" -> { normalized: "20", rangeNormalized: true }
 */
export function normalizeVersion(raw: string): NormalizedVersion {
  const trimmed = raw.trim();
  if (!trimmed) return { normalized: "", rangeNormalized: false };

  let s = trimmed;
  let rangeNormalized = false;

  // Handle OR / space-separated ranges like ">=18.0.0 <20.0.0" or "18.x || 20.x"
  if (s.includes("||")) {
    const parts = s
      .split("||")
      .map((p) => p.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      s = parts[parts.length - 1]; // latest branch in union range
      rangeNormalized = true;
    }
  }

  // Handle hyphen ranges like "18.0.0 - 20.0.0" by taking the inclusive lower bound
  if (/\s+-\s+/.test(s)) {
    const hyphenParts = s
      .split(/\s+-\s+/)
      .map((p) => p.trim())
      .filter(Boolean);
    if (hyphenParts.length > 0) {
      s = hyphenParts[0];
      rangeNormalized = true;
    }
  }

  // Parse comma- or space-separated comparator clauses (e.g. "!= 1.0.0, >= 1.2.0",
  // "< 2.0.0, >= 1.2.0", ">=18.0.0 <20.0.0", "=== 1.2.3", "~= 3.11.2")
  if (s.includes(",")) {
    rangeNormalized = true;
  }

  const clauseRe = /(===|>=|<=|==|~=|!=|[~^><=])\s*([^\s,]+)|([^\s,]+)/g;
  const clauses: Array<{ op: string; version: string }> = [];
  for (const match of s.matchAll(clauseRe)) {
    const rawOp = match[1] ?? "";
    const rawToken = match[2] ?? match[3] ?? "";
    const cleanedToken = rawToken.replace(/^(?:===|>=|<=|==|~=|!=|[~^><=])+/, "");
    if (rawOp || cleanedToken !== rawToken) {
      rangeNormalized = true;
    }
    if (cleanedToken) {
      clauses.push({ op: rawOp, version: cleanedToken });
    }
  }

  if (clauses.length > 1) {
    rangeNormalized = true;
  }

  if (clauses.length > 0) {
    // Prefer exact pins (without wildcards), then lower-bound/compatible clauses that fall
    // within any wildcard equality series (e.g. "==3.12.*, >=3.12.1" -> "3.12.1" while
    // "==3.12.*, >=3.11.0" -> "3.12"), then the most specific wildcard equality clause,
    // then remaining lower-bound/compatible, upper-bound (<, <=), and exclusion (!=) clauses.
    const stripVersionPrefix = (v: string) => (/^[vV]\d/.test(v) ? v.slice(1) : v);
    const stripWildcardSuffix = (v: string) =>
      stripVersionPrefix(v).replace(/^(?:[xX*]+)$|(?:\.[xX*])+$/, "");
    const isWildcardVersion = (v: string) => /^[xX*]+$|(?:\.[xX*])+$/.test(v);
    const isEqualityOp = (op: string) =>
      op === "" || op === "===" || op === "==" || op === "=";
    const isExactPin = (c: { op: string; version: string }) =>
      isEqualityOp(c.op) && !isWildcardVersion(c.version);
    const isLowerOrCompatible = (c: { op: string; version: string }) =>
      !isEqualityOp(c.op) && c.op !== "!=" && c.op !== "<" && c.op !== "<=";
    const isWildcardEquality = (c: { op: string; version: string }) =>
      isEqualityOp(c.op) && isWildcardVersion(c.version);

    const wildcardClauses = clauses.filter(isWildcardEquality);
    const wildcardPrefixes = wildcardClauses
      .map((c) => stripWildcardSuffix(c.version))
      .filter((p) => p.length > 0);
    const matchesWildcardSeries = (c: { op: string; version: string }) => {
      if (wildcardPrefixes.length === 0) return true;
      const base = stripWildcardSuffix(c.version);
      return wildcardPrefixes.every(
        (prefix) => base === prefix || base.startsWith(`${prefix}.`),
      );
    };
    const bestWildcardClause = wildcardClauses.reduce<
      { op: string; version: string } | undefined
    >(
      (best, cur) =>
        !best ||
        stripWildcardSuffix(cur.version).length >
          stripWildcardSuffix(best.version).length
          ? cur
          : best,
      undefined,
    );

    const picked =
      clauses.find(isExactPin) ??
      clauses.find((c) => isLowerOrCompatible(c) && matchesWildcardSeries(c)) ??
      bestWildcardClause ??
      clauses.find(isLowerOrCompatible) ??
      clauses.find((c) => c.op !== "!=") ??
      clauses[0];
    s = picked.version;
  } else {
    s = "";
  }

  // Strip leading v/V prefix if followed by a digit (e.g. v20.18.1 -> 20.18.1)
  if (/^[vV]\d/.test(s)) {
    s = s.slice(1);
  }

  // Strip wildcard suffixes like ".x", ".*", ".X"
  const afterWildcard = s.replace(/(?:\.[xX*])+$/, "");
  if (afterWildcard !== s) {
    s = afterWildcard;
    rangeNormalized = true;
  }

  return { normalized: s.trim(), rangeNormalized };
}

/**
 * Compute integer days from UTC today to YYYY-MM-DD date string.
 * Positive = days remaining, 0 = today, negative = days past.
 */
export function computeDaysRemaining(
  dateStr: string | null | undefined,
  now: Date = new Date(),
): number | null {
  if (!dateStr || typeof dateStr !== "string") return null;
  const match = dateStr.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (!Number.isFinite(year) || !Number.isFinite(month) || !Number.isFinite(day)) {
    return null;
  }
  const targetUtc = Date.UTC(year, month - 1, day);
  const todayUtc = Date.UTC(
    now.getUTCFullYear(),
    now.getUTCMonth(),
    now.getUTCDate(),
  );
  return Math.round((targetUtc - todayUtc) / 86_400_000);
}

export function classifyRelease(
  release: EolRelease,
  now: Date = new Date(),
): NormalizedCycle {
  const eolFrom = release.eolFrom ?? release.discontinuedFrom ?? null;
  const eoasFrom = release.eoasFrom ?? null;
  const eolDaysRemaining = computeDaysRemaining(eolFrom, now);
  const eoasDaysRemaining = computeDaysRemaining(eoasFrom, now);

  const isEol =
    release.isEol === true ||
    release.isDiscontinued === true ||
    (eolDaysRemaining !== null && eolDaysRemaining < 0);

  const isEoas =
    !isEol &&
    (release.isEoas === true ||
      (eoasDaysRemaining !== null && eoasDaysRemaining < 0));

  let status: SupportStatus = "UNKNOWN";
  if (isEol) {
    status = "EOL";
  } else if (isEoas) {
    status = "EOAS";
  } else if (
    release.isMaintained === true ||
    release.isEol === false ||
    (eolDaysRemaining !== null && eolDaysRemaining >= 0)
  ) {
    status = "ACTIVE";
  }

  return {
    cycle: release.name,
    label: release.label || release.name,
    codename: release.codename ?? null,
    status,
    isLts: Boolean(release.isLts),
    ltsFrom: release.ltsFrom ?? null,
    releaseDate: release.releaseDate ?? null,
    eoasFrom,
    eoasDaysRemaining,
    eolFrom,
    eolDaysRemaining,
    isEol,
    isEoas,
    isMaintained: release.isMaintained ?? !isEol,
    latest: release.latest?.name ?? null,
    latestDate: release.latest?.date ?? null,
  };
}

/**
 * Match a normalized version string (e.g. "20.18.1", "3.12.7", "14.2.5", "bookworm")
 * to the most specific release cycle.
 */
export function matchReleaseCycle(
  releases: EolRelease[],
  rawVersion: string,
): EolRelease | null {
  const { normalized } = normalizeVersion(rawVersion);
  if (!normalized) return null;
  const target = normalized.toLowerCase();

  // 1. Exact cycle name or codename match
  for (const r of releases) {
    if (r.name.toLowerCase() === target) return r;
    if (r.codename && r.codename.toLowerCase() === target) return r;
  }

  // 2. Exact latest patch match
  for (const r of releases) {
    if (r.latest?.name && r.latest.name.toLowerCase() === target) return r;
  }

  // 3. Longest dot/hyphen-boundary prefix match (e.g. "3.12.7" -> "3.12", "20.18.1" -> "20")
  let bestPrefix: EolRelease | null = null;
  let bestLen = -1;
  for (const r of releases) {
    const cycleLower = r.name.toLowerCase().replace(/^v(?=\d)/, "");
    if (
      target === cycleLower ||
      target.startsWith(`${cycleLower}.`) ||
      target.startsWith(`${cycleLower}-`)
    ) {
      if (cycleLower.length > bestLen) {
        bestLen = cycleLower.length;
        bestPrefix = r;
      }
    }
  }
  if (bestPrefix) return bestPrefix;

  // 4. Reverse prefix if user gave major like "3" and cycles are "3.12", etc. -> prefer newest matching cycle
  const reverseMatches = releases.filter((r) => {
    const cycleLower = r.name.toLowerCase().replace(/^v(?=\d)/, "");
    return (
      cycleLower.startsWith(`${target}.`) || cycleLower.startsWith(`${target}-`)
    );
  });
  if (reverseMatches.length > 0) return reverseMatches[0];

  return null;
}

function stripPunctuation(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]/g, "");
}

export async function fetchProductsIndex(
  fetcher?: FetchLike,
): Promise<EolProductSummary[]> {
  const res = await fetchCachedJson<EolProductsResponse>(
    `${ENDOFLIFE_API_BASE}/products`,
    {
      ttlSeconds: EOL_CACHE_TTL_SECONDS,
      headers: { "User-Agent": USER_AGENT },
      fetcher,
    },
  );
  if (!res.ok || !res.data?.result) {
    throw new Error(
      `Failed to fetch endoflife.date products (${res.status}: ${res.errorText ?? "unknown"})`,
    );
  }
  return res.data.result;
}

export async function resolveProductSlug(
  input: string,
  fetcher?: FetchLike,
): Promise<string> {
  const cleaned = input.trim().toLowerCase();
  if (!cleaned) return "";

  const builtin = BUILTIN_PRODUCT_ALIASES[cleaned];
  if (builtin) return builtin;

  // Try cached products index for alias/label resolution
  try {
    const products = await fetchProductsIndex(fetcher);
    const exactName = products.find((p) => p.name.toLowerCase() === cleaned);
    if (exactName) return exactName.name;

    const exactAlias = products.find((p) =>
      (p.aliases ?? []).some((a) => a.toLowerCase() === cleaned),
    );
    if (exactAlias) return exactAlias.name;

    const stripped = stripPunctuation(cleaned);
    const fuzzy = products.find(
      (p) =>
        stripPunctuation(p.name) === stripped ||
        stripPunctuation(p.label) === stripped ||
        (p.aliases ?? []).some((a) => stripPunctuation(a) === stripped),
    );
    if (fuzzy) return fuzzy.name;
  } catch {
    // Fall back to direct slug lookup if index fails
  }

  return cleaned;
}

export async function searchProducts(options: {
  query?: string;
  category?: string;
  tag?: string;
  limit?: number;
  fetcher?: FetchLike;
}): Promise<ProductSearchResult> {
  const products = await fetchProductsIndex(options.fetcher);
  const q = options.query?.trim().toLowerCase() || null;
  const category = options.category?.trim().toLowerCase() || null;
  const tag = options.tag?.trim().toLowerCase() || null;
  const limit = Math.max(1, Math.min(options.limit ?? 20, 50));

  let filtered = products;

  if (category) {
    filtered = filtered.filter((p) => p.category.toLowerCase() === category);
  }
  if (tag) {
    filtered = filtered.filter((p) =>
      (p.tags ?? []).some((t) => t.toLowerCase().includes(tag)),
    );
  }

  if (q) {
    const resolvedBuiltin = BUILTIN_PRODUCT_ALIASES[q] ?? q;
    const scored = filtered
      .map((p) => {
        const name = p.name.toLowerCase();
        const label = p.label.toLowerCase();
        const aliases = (p.aliases ?? []).map((a) => a.toLowerCase());
        const tags = (p.tags ?? []).map((t) => t.toLowerCase());
        let score = 0;
        if (name === q || name === resolvedBuiltin) score = 100;
        else if (aliases.includes(q)) score = 95;
        else if (label === q) score = 90;
        else if (name.startsWith(q) || name.startsWith(resolvedBuiltin)) score = 75;
        else if (aliases.some((a) => a.startsWith(q))) score = 70;
        else if (label.startsWith(q)) score = 65;
        else if (name.includes(q) || label.includes(q)) score = 50;
        else if (aliases.some((a) => a.includes(q))) score = 45;
        else if (tags.some((t) => t.includes(q))) score = 30;
        return { p, score };
      })
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score || a.p.name.localeCompare(b.p.name));

    return {
      query: options.query ?? null,
      category: options.category ?? null,
      tag: options.tag ?? null,
      totalTracked: products.length,
      matched: scored.length,
      products: scored.slice(0, limit).map(({ p }) => ({
        name: p.name,
        label: p.label,
        category: p.category,
        aliases: p.aliases ?? [],
        tags: p.tags ?? [],
      })),
    };
  }

  return {
    query: null,
    category: options.category ?? null,
    tag: options.tag ?? null,
    totalTracked: products.length,
    matched: filtered.length,
    products: filtered.slice(0, limit).map((p) => ({
      name: p.name,
      label: p.label,
      category: p.category,
      aliases: p.aliases ?? [],
      tags: p.tags ?? [],
    })),
  };
}

export async function checkEol(options: {
  product: string;
  version?: string;
  includeEol?: boolean;
  limit?: number;
  now?: Date;
  fetcher?: FetchLike;
}): Promise<EolCheckResult> {
  const requestedProduct = options.product.trim();
  if (!requestedProduct) {
    throw new Error("product is required");
  }

  const slug = await resolveProductSlug(requestedProduct, options.fetcher);
  const res = await fetchCachedJson<EolProductResponse>(
    `${ENDOFLIFE_API_BASE}/products/${encodeURIComponent(slug)}`,
    {
      ttlSeconds: EOL_CACHE_TTL_SECONDS,
      headers: { "User-Agent": USER_AGENT },
      fetcher: options.fetcher,
    },
  );

  if (!res.ok || !res.data?.result) {
    const err = new Error(
      res.status === 404
        ? `Product not found on endoflife.date: "${requestedProduct}" (resolved: "${slug}"). Use search_products to find exact slugs.`
        : `endoflife.date error (${res.status}): ${res.errorText ?? "unknown"}`,
    ) as Error & { status?: number };
    err.status = res.status;
    throw err;
  }

  const detail = res.data.result;
  const now = options.now ?? new Date();
  const allCycles = (detail.releases ?? []).map((r) => classifyRelease(r, now));
  const activeCycles = allCycles.filter((c) => !c.isEol).length;
  const eolCycles = allCycles.length - activeCycles;

  let normalizedVersion: string | null = null;
  let rangeNormalized = false;
  let matchedCycle: NormalizedCycle | null = null;

  if (options.version && options.version.trim()) {
    const norm = normalizeVersion(options.version);
    normalizedVersion = norm.normalized;
    rangeNormalized = norm.rangeNormalized;
    const rawMatch = matchReleaseCycle(detail.releases ?? [], options.version);
    if (rawMatch) {
      matchedCycle = classifyRelease(rawMatch, now);
    }
  }

  const includeEol = options.includeEol ?? false;
  const limit = Math.max(1, Math.min(options.limit ?? 10, 30));
  const visibleCycles = (
    includeEol ? allCycles : allCycles.filter((c) => !c.isEol)
  ).slice(0, limit);

  // If all cycles are EOL and includeEol was false, still show recent cycles so response isn't empty
  const cycles =
    visibleCycles.length > 0 ? visibleCycles : allCycles.slice(0, Math.min(limit, 5));

  return {
    product: detail.name,
    requestedProduct,
    label: detail.label,
    category: detail.category,
    tags: detail.tags ?? [],
    url: detail.links?.html || `https://endoflife.date/${detail.name}`,
    versionCommand: detail.versionCommand ?? null,
    requestedVersion: options.version?.trim() || null,
    normalizedVersion,
    rangeNormalized,
    matchedCycle,
    cycles,
    totalCycles: allCycles.length,
    activeCycles,
    eolCycles,
    checkedAt: now.toISOString().slice(0, 10),
  };
}
