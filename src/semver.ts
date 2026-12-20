import type { OsvVuln } from "./types.js";

export interface ParsedVersion {
  raw: string;
  major: number;
  minor: number;
  patch: number;
  extraNumeric: number[];
  prerelease: Array<number | string>;
  isSemverLike: boolean;
}

export interface AffectedInterval {
  introduced: string | null;
  fixed: string | null;
  lastAffected?: string | null;
  limit?: string | null;
}

export interface ExtractedVulnFixes {
  fixedVersions: string[];
  intervals: AffectedInterval[];
}

export interface SafeFixResult {
  safeFix: string | null;
  unfixedCount: number;
}

const SEMVER_CORE_RE =
  /^(\d+)(?:\.(\d+))?(?:\.(\d+))?((?:\.\d+)*)(?:-(.+))?$/;
const PEP440_PRE_RE =
  /^(\d+)(?:\.(\d+))?(?:\.(\d+))?((?:\.\d+)*)(a|alpha|b|beta|rc|c|dev|pre|preview)(\d*)$/i;

const PEP440_ALIASES: Record<string, string> = {
  alpha: "a",
  beta: "b",
  c: "rc",
  pre: "rc",
  preview: "rc",
};

function parsePrereleaseIdentifiers(pre: string): Array<number | string> {
  return pre
    .split(".")
    .filter((s) => s.length > 0)
    .map((part) => (/^\d+$/.test(part) ? Number(part) : part));
}

export function parseVersion(raw: string): ParsedVersion {
  const cleaned = raw
    .trim()
    .replace(/^v(?=\d)/i, "")
    .split("+")[0]
    .trim();

  const semverMatch = cleaned.match(SEMVER_CORE_RE);
  if (semverMatch) {
    const major = Number(semverMatch[1]);
    const minor = semverMatch[2] !== undefined ? Number(semverMatch[2]) : 0;
    const patch = semverMatch[3] !== undefined ? Number(semverMatch[3]) : 0;
    const extraNumeric = semverMatch[4]
      ? semverMatch[4]
          .slice(1)
          .split(".")
          .map((n) => Number(n))
      : [];
    const prerelease = semverMatch[5]
      ? parsePrereleaseIdentifiers(semverMatch[5])
      : [];
    return {
      raw,
      major,
      minor,
      patch,
      extraNumeric,
      prerelease,
      isSemverLike: true,
    };
  }

  const pepMatch = cleaned.match(PEP440_PRE_RE);
  if (pepMatch) {
    const major = Number(pepMatch[1]);
    const minor = pepMatch[2] !== undefined ? Number(pepMatch[2]) : 0;
    const patch = pepMatch[3] !== undefined ? Number(pepMatch[3]) : 0;
    const extraNumeric = pepMatch[4]
      ? pepMatch[4]
          .slice(1)
          .split(".")
          .map((n) => Number(n))
      : [];
    // PEP 440 aliases apply to Python tags only. SemVer identifiers stay literal.
    const spelling = pepMatch[5].toLowerCase();
    const tag = PEP440_ALIASES[spelling] ?? spelling;
    const num = pepMatch[6] ? Number(pepMatch[6]) : 0;
    return {
      raw,
      major,
      minor,
      patch,
      extraNumeric,
      prerelease: [tag, num],
      isSemverLike: true,
    };
  }

  return {
    raw,
    major: 0,
    minor: 0,
    patch: 0,
    extraNumeric: [],
    prerelease: [],
    isSemverLike: false,
  };
}

function compareVersionsFallback(a: string, b: string): number {
  const pa = a.replace(/^v(?=\d)/i, "").split(/[.-]/);
  const pb = b.replace(/^v(?=\d)/i, "").split(/[.-]/);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const sa = pa[i] ?? "";
    const sb = pb[i] ?? "";
    const na = /^\d+$/.test(sa) ? Number(sa) : NaN;
    const nb = /^\d+$/.test(sb) ? Number(sb) : NaN;
    if (!Number.isNaN(na) && !Number.isNaN(nb)) {
      if (na !== nb) return na - nb;
    } else if (sa !== sb) {
      return sa < sb ? -1 : 1;
    }
  }
  return 0;
}

/**
 * SemVer 2.0.0 aware version comparator with loose fallback for non-semver tags.
 * Returns < 0 if a < b, 0 if equal, > 0 if a > b.
 */
export function compareVersions(a: string, b: string): number {
  if (a === b) return 0;
  const pa = parseVersion(a);
  const pb = parseVersion(b);

  if (!pa.isSemverLike || !pb.isSemverLike) {
    return compareVersionsFallback(a, b);
  }

  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  if (pa.patch !== pb.patch) return pa.patch - pb.patch;

  const extraLen = Math.max(pa.extraNumeric.length, pb.extraNumeric.length);
  for (let i = 0; i < extraLen; i++) {
    const na = pa.extraNumeric[i] ?? 0;
    const nb = pb.extraNumeric[i] ?? 0;
    if (na !== nb) return na - nb;
  }

  const aHasPre = pa.prerelease.length > 0;
  const bHasPre = pb.prerelease.length > 0;
  if (!aHasPre && !bHasPre) return 0;
  // Per SemVer 2.0.0: a stable release has higher precedence than a prerelease
  if (!aHasPre && bHasPre) return 1;
  if (aHasPre && !bHasPre) return -1;

  const preLen = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < preLen; i++) {
    const ia = pa.prerelease[i];
    const ib = pb.prerelease[i];
    if (ia === undefined) return -1;
    if (ib === undefined) return 1;
    if (typeof ia === "number" && typeof ib === "number") {
      if (ia !== ib) return ia - ib;
    } else if (typeof ia === "number") {
      // Numeric identifiers always have lower precedence than non-numeric
      return -1;
    } else if (typeof ib === "number") {
      return 1;
    } else if (ia !== ib) {
      return ia < ib ? -1 : 1;
    }
  }

  return 0;
}

function normalizePkgKey(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

interface NormalizedRangeEvent {
  kind: "introduced" | "fixed" | "last_affected" | "limit";
  version: string;
}

const EVENT_KIND_ORDER: Record<NormalizedRangeEvent["kind"], number> = {
  fixed: 0,
  limit: 1,
  introduced: 2,
  last_affected: 3,
};

function compareRangeEvents(
  a: NormalizedRangeEvent,
  b: NormalizedRangeEvent,
): number {
  const aZero = a.kind === "introduced" && a.version === "0";
  const bZero = b.kind === "introduced" && b.version === "0";
  if (aZero && bZero) return 0;
  if (aZero) return -1;
  if (bZero) return 1;
  const cmp = compareVersions(a.version, b.version);
  if (cmp !== 0) return cmp;
  return EVENT_KIND_ORDER[a.kind] - EVENT_KIND_ORDER[b.kind];
}

/**
 * Extract all sorted fixed versions and affected intervals from an OSV vuln
 * matching the requested package and ecosystem (excluding GIT commit ranges).
 */
export function extractVulnFixInfo(
  vuln: OsvVuln,
  packageName: string,
  ecosystem: string,
): ExtractedVulnFixes {
  const affected = vuln.affected ?? [];
  const pkgKey = normalizePkgKey(packageName);
  const ecoKey = ecosystem.toLowerCase();

  const matchingAffected = affected.filter((a) => {
    const aName = a.package?.name ? normalizePkgKey(a.package.name) : "";
    const aEco = a.package?.ecosystem?.toLowerCase() ?? "";
    return aName === pkgKey && (!aEco || aEco === ecoKey);
  });

  const targetList = matchingAffected.length > 0 ? matchingAffected : affected;
  const fixedSet = new Set<string>();
  const intervals: AffectedInterval[] = [];

  for (const item of targetList) {
    for (const range of item.ranges ?? []) {
      if (range.type?.toUpperCase() === "GIT") continue;

      const normalizedEvents: NormalizedRangeEvent[] = [];
      for (const ev of range.events ?? []) {
        if (ev.introduced !== undefined && ev.introduced.trim()) {
          normalizedEvents.push({ kind: "introduced", version: ev.introduced.trim() });
        }
        if (ev.fixed !== undefined && ev.fixed.trim()) {
          normalizedEvents.push({ kind: "fixed", version: ev.fixed.trim() });
        }
        if (ev.last_affected !== undefined && ev.last_affected.trim()) {
          normalizedEvents.push({
            kind: "last_affected",
            version: ev.last_affected.trim(),
          });
        }
        if (ev.limit !== undefined && ev.limit.trim()) {
          const lim = ev.limit.trim();
          if (lim !== "*") {
            normalizedEvents.push({ kind: "limit", version: lim });
          }
        }
      }

      normalizedEvents.sort(compareRangeEvents);

      let currentIntroduced: string | null = null;
      let implicitOpen = !normalizedEvents.some((ev) => ev.kind === "introduced");
      for (const ev of normalizedEvents) {
        if (ev.kind === "introduced") {
          if (currentIntroduced === null) {
            currentIntroduced = ev.version;
          }
        } else if (ev.kind === "fixed") {
          fixedSet.add(ev.version);
          if (currentIntroduced !== null || implicitOpen) {
            intervals.push({
              introduced: currentIntroduced,
              fixed: ev.version,
              lastAffected: null,
              limit: null,
            });
            currentIntroduced = null;
            implicitOpen = false;
          }
        } else if (ev.kind === "last_affected") {
          if (currentIntroduced !== null || implicitOpen) {
            intervals.push({
              introduced: currentIntroduced,
              fixed: null,
              lastAffected: ev.version,
              limit: null,
            });
            currentIntroduced = null;
            implicitOpen = false;
          }
        } else if (ev.kind === "limit") {
          if (currentIntroduced !== null) {
            intervals.push({
              introduced: currentIntroduced,
              fixed: null,
              lastAffected: null,
              limit: ev.version,
            });
            currentIntroduced = null;
          }
        }
      }
      if (currentIntroduced !== null) {
        intervals.push({
          introduced: currentIntroduced,
          fixed: null,
          lastAffected: null,
          limit: null,
        });
      }
    }
  }

  const fixedVersions = Array.from(fixedSet).sort(compareVersions);
  return { fixedVersions, intervals };
}

/**
 * Pick the lowest fixed version >= currentVersion for a single vulnerability,
 * preferring the same major version branch when available.
 */
export function pickFixedVersionForVuln(
  fixedVersions: string[],
  currentVersion?: string | null,
): string | null {
  if (fixedVersions.length === 0) return null;
  const sorted = Array.from(new Set(fixedVersions)).sort(compareVersions);

  if (!currentVersion) {
    return sorted[0];
  }

  const candidates = sorted.filter(
    (fv) => compareVersions(fv, currentVersion) >= 0,
  );
  if (candidates.length === 0) {
    return null;
  }

  const curParsed = parseVersion(currentVersion);
  if (curParsed.isSemverLike) {
    const sameMajor = candidates.find((fv) => {
      const p = parseVersion(fv);
      return p.isSemverLike && p.major === curParsed.major;
    });
    if (sameMajor) return sameMajor;
  }

  return candidates[0];
}

function isAtOrAboveIntroduced(
  version: string,
  introduced: string | null,
): boolean {
  if (introduced === null || introduced === "0") return true;
  return compareVersions(version, introduced) >= 0;
}

function isVersionInInterval(
  version: string,
  interval: AffectedInterval,
): boolean {
  if (!isAtOrAboveIntroduced(version, interval.introduced)) return false;
  if (interval.fixed) {
    return compareVersions(version, interval.fixed) < 0;
  }
  if (interval.limit) {
    return compareVersions(version, interval.limit) < 0;
  }
  if (interval.lastAffected) {
    return compareVersions(version, interval.lastAffected) <= 0;
  }
  return true;
}

function isVersionAffectedByIntervals(
  version: string,
  vulnIntervals: AffectedInterval[],
): boolean {
  return vulnIntervals.some((interval) =>
    isVersionInInterval(version, interval),
  );
}

interface VulnFixEntry {
  fixedVersions: string[];
  intervals: AffectedInterval[];
}

function isEntryResolvedAt(
  entry: VulnFixEntry,
  candidate: string,
  currentVersion?: string | null,
): boolean {
  if (isVersionAffectedByIntervals(candidate, entry.intervals)) {
    return false;
  }
  const hasFixInRange = entry.fixedVersions.some(
    (fv) =>
      compareVersions(fv, candidate) <= 0 &&
      (!currentVersion || compareVersions(fv, currentVersion) >= 0),
  );
  if (hasFixInRange) return true;
  return (
    entry.intervals.length > 0 &&
    (!currentVersion ||
      isVersionAffectedByIntervals(currentVersion, entry.intervals))
  );
}

/**
 * Compute the Minimum Safe Version across ALL detected vulnerabilities for a
 * package+version:
 * 1. Collect all candidate fixed versions >= currentVersion across all non-skipped vulns.
 * 2. Evaluate each candidate against every vulnerability's strict OSV intervals
 *    (`fixed`, `limit`, `last_affected`, and unbounded `introduced`).
 * 3. Choose the candidate that resolves the most vulnerabilities (minimizing `unfixedCount`),
 *    preferring the same major branch as `currentVersion` among optimal candidates.
 * 4. If no candidate resolves at least one vulnerability, return `{ safeFix: null, unfixedCount }`.
 */
export function computeSafeFix(
  rawVulns: OsvVuln[],
  packageName: string,
  ecosystem: string,
  currentVersion?: string | null,
  options?: { skipIds?: Set<string> },
): SafeFixResult {
  if (rawVulns.length === 0) {
    return { safeFix: null, unfixedCount: 0 };
  }

  const skipIds = options?.skipIds;
  const entries: VulnFixEntry[] = [];
  const candidateSet = new Set<string>();

  for (const vuln of rawVulns) {
    if (skipIds?.has(vuln.id)) continue;
    const { fixedVersions, intervals } = extractVulnFixInfo(
      vuln,
      packageName,
      ecosystem,
    );
    entries.push({ fixedVersions, intervals });
    for (const fv of fixedVersions) {
      if (!currentVersion || compareVersions(fv, currentVersion) >= 0) {
        candidateSet.add(fv);
      }
    }
  }

  if (entries.length === 0) {
    return { safeFix: null, unfixedCount: 0 };
  }

  const candidates = Array.from(candidateSet).sort(compareVersions);
  if (candidates.length === 0) {
    return { safeFix: null, unfixedCount: entries.length };
  }

  let bestUnfixed = entries.length;
  const optimalCandidates: string[] = [];

  for (const cand of candidates) {
    let unfixed = 0;
    for (const entry of entries) {
      if (!isEntryResolvedAt(entry, cand, currentVersion)) {
        unfixed += 1;
      }
    }
    if (unfixed >= entries.length) continue;
    if (unfixed < bestUnfixed) {
      bestUnfixed = unfixed;
      optimalCandidates.length = 0;
      optimalCandidates.push(cand);
    } else if (unfixed === bestUnfixed) {
      optimalCandidates.push(cand);
    }
  }

  if (optimalCandidates.length === 0) {
    return { safeFix: null, unfixedCount: entries.length };
  }

  if (currentVersion) {
    const curParsed = parseVersion(currentVersion);
    if (curParsed.isSemverLike) {
      const sameMajor = optimalCandidates.find((cand) => {
        const p = parseVersion(cand);
        return p.isSemverLike && p.major === curParsed.major;
      });
      if (sameMajor) {
        return { safeFix: sameMajor, unfixedCount: bestUnfixed };
      }
    }
  }

  return { safeFix: optimalCandidates[0], unfixedCount: bestUnfixed };
}
