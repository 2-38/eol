import { fetchCachedJson } from "./cache.js";
import { normalizeVersion, USER_AGENT } from "./eol.js";
import {
  computeSafeFix,
  extractVulnFixInfo,
  pickFixedVersionForVuln,
} from "./semver.js";
import type {
  FetchLike,
  NormalizedVuln,
  OsvVuln,
  SeverityCounts,
  SeverityLevel,
  VulnCheckResult,
} from "./types.js";

export const OSV_API_BASE = "https://api.osv.dev/v1";
export const OSV_VULN_CACHE_TTL_SECONDS = 3600; // 1 hour

const ECOSYSTEM_ALIASES: Record<string, string> = {
  npm: "npm",
  node: "npm",
  nodejs: "npm",
  js: "npm",
  javascript: "npm",
  ts: "npm",
  typescript: "npm",
  pypi: "PyPI",
  python: "PyPI",
  py: "PyPI",
  pip: "PyPI",
  go: "Go",
  golang: "Go",
  crates: "crates.io",
  "crates.io": "crates.io",
  cargo: "crates.io",
  rust: "crates.io",
  rubygems: "RubyGems",
  ruby: "RubyGems",
  gem: "RubyGems",
  gems: "RubyGems",
  maven: "Maven",
  java: "Maven",
  jvm: "Maven",
  gradle: "Maven",
  nuget: "NuGet",
  dotnet: "NuGet",
  ".net": "NuGet",
  csharp: "NuGet",
  "c#": "NuGet",
  packagist: "Packagist",
  php: "Packagist",
  composer: "Packagist",
  pub: "Pub",
  dart: "Pub",
  flutter: "Pub",
  hex: "Hex",
  elixir: "Hex",
  erlang: "Hex",
  "github actions": "GitHub Actions",
  "github-actions": "GitHub Actions",
  actions: "GitHub Actions",
  gha: "GitHub Actions",
  debian: "Debian",
  ubuntu: "Ubuntu",
  alpine: "Alpine",
  "rocky linux": "Rocky Linux",
  almalinux: "AlmaLinux",
  swifturl: "SwiftURL",
  swift: "SwiftURL",
  cran: "CRAN",
  hackage: "Hackage",
  conan: "ConanCenter",
  linux: "Linux",
  wolfi: "Wolfi",
  chainguard: "Chainguard",
  bitnami: "Bitnami",
};

export const SEVERITY_RANK: Record<SeverityLevel, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MODERATE: 2,
  LOW: 1,
  UNKNOWN: 0,
};

export function normalizeEcosystem(input: string): string {
  const cleaned = input.trim();
  if (!cleaned) return "";
  const key = cleaned.toLowerCase();
  return ECOSYSTEM_ALIASES[key] ?? cleaned;
}

export function emptySeverityCounts(): SeverityCounts {
  return { CRITICAL: 0, HIGH: 0, MODERATE: 0, LOW: 0, UNKNOWN: 0 };
}

/**
 * Compute CVSS v3.0 / v3.1 Base Score from a vector string (e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").
 */
export function computeCvssV3Score(vector: string): number | null {
  if (!vector.startsWith("CVSS:3.")) return null;
  const metrics: Record<string, string> = {};
  for (const part of vector.split("/").slice(1)) {
    const [k, v] = part.split(":");
    if (k && v) metrics[k] = v;
  }

  const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const AC: Record<string, number> = { L: 0.77, H: 0.44 };
  const UI: Record<string, number> = { N: 0.85, R: 0.62 };
  const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
  const scopeChanged = metrics.S === "C";
  const PR: Record<string, number> = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 };

  const av = AV[metrics.AV];
  const ac = AC[metrics.AC];
  const pr = PR[metrics.PR];
  const ui = UI[metrics.UI];
  const c = CIA[metrics.C];
  const i = CIA[metrics.I];
  const a = CIA[metrics.A];

  if (
    av === undefined ||
    ac === undefined ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined ||
    (metrics.S !== "U" && metrics.S !== "C")
  ) {
    return null;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;

  if (impact <= 0) return 0;

  const exploitability = 8.22 * av * ac * pr * ui;
  const raw = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);

  // CVSS 3.1 Roundup to 1 decimal place
  return Math.ceil(Math.round(raw * 100000) / 10000) / 10;
}

export function scoreToSeverity(score: number): SeverityLevel {
  if (score >= 9.0) return "CRITICAL";
  if (score >= 7.0) return "HIGH";
  if (score >= 4.0) return "MODERATE";
  if (score > 0) return "LOW";
  return "UNKNOWN";
}

export function extractSeverity(vuln: OsvVuln): {
  severity: SeverityLevel;
  cvss: number | null;
} {
  let cvss: number | null = null;
  for (const s of vuln.severity ?? []) {
    if (!s?.score) continue;
    const numeric = Number(s.score);
    if (Number.isFinite(numeric) && numeric >= 0 && numeric <= 10) {
      cvss = Math.max(cvss ?? 0, numeric);
      continue;
    }
    if (s.score.startsWith("CVSS:3.")) {
      const computed = computeCvssV3Score(s.score);
      if (computed !== null) {
        cvss = Math.max(cvss ?? 0, computed);
      }
    }
  }

  const dbSev = vuln.database_specific?.severity?.toUpperCase().trim();
  if (dbSev === "CRITICAL") return { severity: "CRITICAL", cvss };
  if (dbSev === "HIGH") return { severity: "HIGH", cvss };
  if (dbSev === "MODERATE" || dbSev === "MEDIUM") {
    return { severity: "MODERATE", cvss };
  }
  if (dbSev === "LOW") return { severity: "LOW", cvss };

  if (cvss !== null) {
    return { severity: scoreToSeverity(cvss), cvss };
  }

  return { severity: "UNKNOWN", cvss: null };
}

export function extractCve(vuln: OsvVuln): string | null {
  if (vuln.id.startsWith("CVE-")) return vuln.id;
  for (const alias of vuln.aliases ?? []) {
    if (alias.startsWith("CVE-")) return alias;
  }
  for (const ref of vuln.references ?? []) {
    const match = ref.url?.match(/\b(CVE-\d{4}-\d{4,})\b/);
    if (match) return match[1];
  }
  return null;
}

export function trimSummary(vuln: OsvVuln, maxLen = 120): string {
  let text = vuln.summary?.trim() || "";
  if (!text && vuln.details) {
    const lines = vuln.details
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#") && !l.startsWith("```"));
    text = lines[0] || "";
  }
  text = text.replace(/\s+/g, " ").trim();
  if (!text) return "No summary available";
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 1).trimEnd()}…`;
}

export function extractFixedVersions(
  vuln: OsvVuln,
  packageName: string,
  ecosystem: string,
  currentVersion?: string | null,
): { fixed: string | null; fixedVersions: string[] } {
  const { fixedVersions } = extractVulnFixInfo(vuln, packageName, ecosystem);
  if (fixedVersions.length === 0) {
    return { fixed: null, fixedVersions: [] };
  }

  const fixed = pickFixedVersionForVuln(fixedVersions, currentVersion);
  return { fixed, fixedVersions };
}

export function normalizeVuln(
  vuln: OsvVuln,
  packageName: string,
  ecosystem: string,
  currentVersion?: string | null,
): NormalizedVuln {
  const { severity, cvss } = extractSeverity(vuln);
  const cve = extractCve(vuln);
  const { fixed, fixedVersions } = extractFixedVersions(
    vuln,
    packageName,
    ecosystem,
    currentVersion,
  );
  const summary = trimSummary(vuln, 120);
  const url = `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`;

  return {
    id: vuln.id,
    cve,
    severity,
    cvss,
    summary,
    fixed,
    fixedVersions: fixedVersions.slice(0, 5),
    published: vuln.published?.slice(0, 10) ?? null,
    modified: vuln.modified?.slice(0, 10) ?? null,
    url,
  };
}

export function summarizeVulns(
  rawVulns: OsvVuln[],
  packageName: string,
  ecosystem: string,
  currentVersion: string | null,
  limit: number,
  options?: { skipSafeFixIds?: Set<string> },
): {
  total: number;
  counts: SeverityCounts;
  safeFix: string | null;
  unfixedCount: number;
  vulns: NormalizedVuln[];
  truncated: boolean;
} {
  const normalized = rawVulns.map((v) =>
    normalizeVuln(v, packageName, ecosystem, currentVersion),
  );

  const counts = emptySeverityCounts();
  for (const v of normalized) {
    counts[v.severity] += 1;
  }

  const { safeFix, unfixedCount } = computeSafeFix(
    rawVulns,
    packageName,
    ecosystem,
    currentVersion,
    { skipIds: options?.skipSafeFixIds },
  );

  normalized.sort((a, b) => {
    const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (rankDiff !== 0) return rankDiff;
    const modA = a.modified ?? "";
    const modB = b.modified ?? "";
    if (modA !== modB) return modB.localeCompare(modA);
    return a.id.localeCompare(b.id);
  });

  const sliced = normalized.slice(0, limit);
  return {
    total: normalized.length,
    counts,
    safeFix,
    unfixedCount,
    vulns: sliced,
    truncated: normalized.length > sliced.length,
  };
}

interface OsvBatchVulnRef {
  id: string;
  modified?: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function isValidOsvVuln(value: unknown): value is OsvVuln {
  return (
    isPlainObject(value) &&
    typeof value.id === "string" &&
    value.id.trim().length > 0
  );
}

function isValidOsvBatchRef(value: unknown): value is OsvBatchVulnRef {
  return (
    isPlainObject(value) &&
    typeof value.id === "string" &&
    value.id.trim().length > 0 &&
    (value.modified === undefined || typeof value.modified === "string")
  );
}

export async function fetchVulnById(
  id: string,
  fetcher?: FetchLike,
): Promise<OsvVuln | null> {
  const res = await fetchCachedJson<unknown>(
    `${OSV_API_BASE}/vulns/${encodeURIComponent(id)}`,
    {
      ttlSeconds: OSV_VULN_CACHE_TTL_SECONDS,
      headers: { "User-Agent": USER_AGENT },
      fetcher,
    },
  );
  if (!res.ok || !isValidOsvVuln(res.data)) {
    return null;
  }
  return res.data;
}

export async function checkVulns(options: {
  ecosystem: string;
  packageName: string;
  version?: string;
  limit?: number;
  fetcher?: FetchLike;
}): Promise<VulnCheckResult> {
  const requestedEcosystem = options.ecosystem.trim();
  const ecosystem = normalizeEcosystem(requestedEcosystem);
  const pkg = options.packageName.trim();
  if (!ecosystem) throw new Error("ecosystem is required");
  if (!pkg) throw new Error("package is required");

  const limit = Math.max(1, Math.min(options.limit ?? 10, 25));
  const requestedVersion = options.version?.trim() || null;
  const norm = requestedVersion
    ? normalizeVersion(requestedVersion)
    : { normalized: "", rangeNormalized: false };
  const version = norm.normalized || null;

  const body: {
    package: { name: string; ecosystem: string };
    version?: string;
  } = {
    package: { name: pkg, ecosystem },
  };
  if (version) body.version = version;

  const fetcher = options.fetcher ?? fetch;
  const res = await fetcher(`${OSV_API_BASE}/query`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": USER_AGENT,
    },
    body: JSON.stringify(body),
  });

  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(
      `OSV.dev query failed (${res.status}): ${text.slice(0, 160) || res.statusText}`,
    );
  }

  let parsed: unknown;
  try {
    parsed = await res.json();
  } catch {
    throw new Error("OSV.dev query returned invalid JSON");
  }
  if (!isPlainObject(parsed)) {
    throw new Error("OSV.dev query returned invalid JSON payload");
  }
  const rawVulnsField = parsed.vulns;
  if (rawVulnsField !== undefined && !Array.isArray(rawVulnsField)) {
    throw new Error("OSV.dev query returned invalid vulns payload");
  }
  const rawVulns: OsvVuln[] = [];
  for (const entry of rawVulnsField ?? []) {
    if (!isValidOsvVuln(entry)) {
      throw new Error("OSV.dev query returned malformed vulnerability entry");
    }
    rawVulns.push(entry);
  }
  const summarized = summarizeVulns(rawVulns, pkg, ecosystem, version, limit);

  return {
    ecosystem,
    requestedEcosystem,
    package: pkg,
    version,
    requestedVersion,
    rangeNormalized: norm.rangeNormalized,
    ...summarized,
  };
}

async function runPool<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;

  async function worker() {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await fn(items[idx], idx);
    }
  }

  const workers = Array.from(
    { length: Math.min(concurrency, items.length) },
    () => worker(),
  );
  await Promise.all(workers);
  return results;
}

export interface BatchVulnQueryItem {
  ecosystem: string;
  packageName: string;
  version?: string;
}

/**
 * Batch-query OSV.dev efficiently:
 * - For <= 5 items, call `/v1/query` in bounded parallel (1 round-trip, full details).
 * - For > 5 items, call `/v1/querybatch` first, then hydrate unique top vuln IDs via
 *   cached `/v1/vulns/{id}` in bounded parallel to stay within Workers subrequest limits.
 */
export async function checkVulnsBatch(
  items: BatchVulnQueryItem[],
  options?: { perItemLimit?: number; fetcher?: FetchLike },
): Promise<Array<VulnCheckResult | { error: string }>> {
  if (items.length === 0) return [];
  const perItemLimit = Math.max(1, Math.min(options?.perItemLimit ?? 5, 15));
  const fetcher = options?.fetcher ?? fetch;

  if (items.length <= 5) {
    return runPool(items, 5, async (item) => {
      try {
        return await checkVulns({
          ecosystem: item.ecosystem,
          packageName: item.packageName,
          version: item.version,
          limit: perItemLimit,
          fetcher,
        });
      } catch (err) {
        return {
          error: err instanceof Error ? err.message : "OSV query failed",
        };
      }
    });
  }

  const normalizedInputs = items.map((item) => {
    const ecosystem = normalizeEcosystem(item.ecosystem);
    const pkg = item.packageName.trim();
    const requestedVersion = item.version?.trim() || null;
    const norm = requestedVersion
      ? normalizeVersion(requestedVersion)
      : { normalized: "", rangeNormalized: false };
    return {
      requestedEcosystem: item.ecosystem.trim(),
      ecosystem,
      pkg,
      requestedVersion,
      version: norm.normalized || null,
      rangeNormalized: norm.rangeNormalized,
    };
  });

  const queries = normalizedInputs.map((q) => {
    const entry: {
      package: { name: string; ecosystem: string };
      version?: string;
    } = {
      package: { name: q.pkg, ecosystem: q.ecosystem },
    };
    if (q.version) entry.version = q.version;
    return entry;
  });

  let batchRes: Response;
  try {
    batchRes = await fetcher(`${OSV_API_BASE}/querybatch`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": USER_AGENT,
      },
      body: JSON.stringify({ queries }),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "OSV querybatch failed";
    return items.map(() => ({ error: msg }));
  }

  if (!batchRes.ok) {
    const text = await batchRes.text().catch(() => "");
    const msg = `OSV.dev querybatch failed (${batchRes.status}): ${text.slice(0, 120)}`;
    return items.map(() => ({ error: msg }));
  }

  let parsedBatch: unknown;
  try {
    parsedBatch = await batchRes.json();
  } catch {
    return items.map(() => ({ error: "OSV.dev querybatch returned invalid JSON" }));
  }
  if (!isPlainObject(parsedBatch)) {
    return items.map(() => ({ error: "OSV.dev querybatch returned invalid JSON payload" }));
  }
  const rawResults = parsedBatch.results;
  if (!Array.isArray(rawResults)) {
    return items.map(() => ({ error: "OSV.dev querybatch returned invalid results payload" }));
  }

  // Validate each batch result entry independently so malformed or missing entries
  // report per-item errors instead of masquerading as clean 0-vulnerability results.
  const perItemParsed: Array<{ refs: OsvBatchVulnRef[] } | { error: string }> =
    normalizedInputs.map((_, idx) => {
      if (idx >= rawResults.length) {
        return { error: "OSV.dev querybatch omitted result entry" };
      }
      const entry: unknown = rawResults[idx];
      if (!isPlainObject(entry)) {
        return { error: "OSV.dev querybatch returned malformed result entry" };
      }
      const rawRefsField = entry.vulns;
      if (rawRefsField === undefined) {
        return { refs: [] };
      }
      if (!Array.isArray(rawRefsField)) {
        return { error: "OSV.dev querybatch returned malformed vulns list" };
      }
      const validRefs: OsvBatchVulnRef[] = [];
      for (const ref of rawRefsField) {
        if (!isValidOsvBatchRef(ref)) {
          return { error: "OSV.dev querybatch returned malformed vulnerability reference" };
        }
        validRefs.push(ref);
      }
      validRefs.sort((a, b) =>
        (b.modified ?? "").localeCompare(a.modified ?? ""),
      );
      return { refs: validRefs };
    });

  // Deduplicate top vuln IDs (sorted by modified desc) up to a safe subrequest budget (35 IDs)
  const MAX_HYDRATE_IDS = 35;
  const uniqueIds: string[] = [];
  const seen = new Set<string>();

  // Round-robin pick IDs across valid items so every affected package gets hydrated fairly
  for (let depth = 0; depth < Math.max(perItemLimit, 8); depth++) {
    for (const parsedItem of perItemParsed) {
      if ("error" in parsedItem) continue;
      if (uniqueIds.length >= MAX_HYDRATE_IDS) break;
      const ref = parsedItem.refs[depth];
      if (ref && !seen.has(ref.id)) {
        seen.add(ref.id);
        uniqueIds.push(ref.id);
      }
    }
    if (uniqueIds.length >= MAX_HYDRATE_IDS) break;
  }

  const hydratedList = await runPool(uniqueIds, 6, async (id) => {
    const vuln = await fetchVulnById(id, fetcher);
    return [id, vuln] as const;
  });
  const vulnMap = new Map<string, OsvVuln>();
  for (const [id, vuln] of hydratedList) {
    if (vuln) vulnMap.set(id, vuln);
  }

  return normalizedInputs.map((input, idx) => {
    const parsedItem = perItemParsed[idx];
    if ("error" in parsedItem) {
      return { error: parsedItem.error };
    }
    const refs = parsedItem.refs;
    const hydrated: OsvVuln[] = [];
    const unhydratedIds = new Set<string>();
    for (const ref of refs) {
      const full = vulnMap.get(ref.id);
      if (full) {
        hydrated.push(full);
      } else {
        unhydratedIds.add(ref.id);
        hydrated.push({
          id: ref.id,
          modified: ref.modified,
          summary: seen.has(ref.id)
            ? "Details unavailable from OSV.dev"
            : "Details omitted due to batch size limit",
        });
      }
    }
    const summarized = summarizeVulns(
      hydrated,
      input.pkg,
      input.ecosystem,
      input.version,
      perItemLimit,
      { skipSafeFixIds: unhydratedIds },
    );
    return {
      ecosystem: input.ecosystem,
      requestedEcosystem: input.requestedEcosystem,
      package: input.pkg,
      version: input.version,
      requestedVersion: input.requestedVersion,
      rangeNormalized: input.rangeNormalized,
      ...summarized,
    };
  });
}
