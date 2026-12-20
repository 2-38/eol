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
      let currentIntroduced: string | null = null;
      for (const ev of range.events ?? []) {
        if (ev.introduced !== undefined && ev.introduced.trim()) {
          if (currentIntroduced !== null) {
            intervals.push({
              introduced: currentIntroduced,
              fixed: null,
              lastAffected: null,
            });
          }
          currentIntroduced = ev.introduced.trim();
        }
        if (ev.fixed !== undefined && ev.fixed.trim()) {
          const f = ev.fixed.trim();
          fixedSet.add(f);
          intervals.push({
            introduced: currentIntroduced,
            fixed: f,
            lastAffected: null,
          });
          currentIntroduced = null;
        }
        if (ev.last_affected !== undefined && ev.last_affected.trim()) {
          intervals.push({
            introduced: currentIntroduced,
            fixed: null,
            lastAffected: ev.last_affected.trim(),
          });
          currentIntroduced = null;
        }
      }
      if (currentIntroduced !== null) {
        intervals.push({
          introduced: currentIntroduced,
          fixed: null,
          lastAffected: null,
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

function getUnfixedUpperBound(
  interval: AffectedInterval,
  vulnIntervals: AffectedInterval[],
): string | null {
  if (interval.lastAffected) return null;
  const intro = interval.introduced;
  let upper: string | null = null;
  for (const other of vulnIntervals) {
    if (other === interval || !other.introduced || other.introduced === "0") {
      continue;
    }
    const isHigher =
      intro === null || intro === "0"
        ? true
        : compareVersions(other.introduced, intro) > 0;
    if (
      isHigher &&
      (upper === null || compareVersions(other.introduced, upper) < 0)
    ) {
      upper = other.introduced;
    }
  }
  return upper;
}

function isVersionInFixedInterval(
  version: string,
  interval: AffectedInterval,
): boolean {
  if (!interval.fixed) return false;
  if (compareVersions(version, interval.fixed) >= 0) return false;
  return isAtOrAboveIntroduced(version, interval.introduced);
}

function isVersionInUnfixedInterval(
  version: string,
  interval: AffectedInterval,
  vulnIntervals: AffectedInterval[],
): boolean {
  if (interval.fixed) return false;
  if (!isAtOrAboveIntroduced(version, interval.introduced)) return false;
  if (interval.lastAffected) {
    return compareVersions(version, interval.lastAffected) <= 0;
  }
  const upperBound = getUnfixedUpperBound(interval, vulnIntervals);
  if (upperBound !== null && compareVersions(version, upperBound) >= 0) {
    return false;
  }
  return true;
}

function isVersionAffectedByIntervals(
  version: string,
  vulnIntervals: AffectedInterval[],
): boolean {
  return vulnIntervals.some(
    (interval) =>
      isVersionInFixedInterval(version, interval) ||
      isVersionInUnfixedInterval(version, interval, vulnIntervals),
  );
}

/**
 * Compute the Minimum Safe Version across ALL detected vulnerabilities for a
 * package+version:
 * 1. For each vulnerability, pick its required fix (lowest safe fixed >= currentVersion,
 *    preferring the same major branch).
 * 2. Take the maximum across all vulnerabilities that have a fix.
 * 3. Run a bounded fixed-point check against multi-branch fixed and unfixed intervals so that
 *    if bumping to a higher branch enters another vuln's affected range on that branch,
 *    the safe version is bumped to that vuln's next safe fix when one exists.
 * 4. Count vulnerabilities with no known safe fix at the resulting candidate as `unfixedCount`.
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
  let candidate: string | null = null;
  let unfixedCount = 0;

  interface VulnFixEntry {
    safeFixedVersions: string[];
    intervals: AffectedInterval[];
    hadInitialFix: boolean;
  }

  const entries: VulnFixEntry[] = [];
  const allSafeFixes = new Set<string>();

  for (const vuln of rawVulns) {
    if (skipIds?.has(vuln.id)) continue;
    const { fixedVersions, intervals } = extractVulnFixInfo(
      vuln,
      packageName,
      ecosystem,
    );
    const safeFixedVersions = fixedVersions.filter(
      (fv) => !isVersionAffectedByIntervals(fv, intervals),
    );
    for (const fv of safeFixedVersions) allSafeFixes.add(fv);

    const required = pickFixedVersionForVuln(safeFixedVersions, currentVersion);
    const hadInitialFix = required !== null;
    entries.push({ safeFixedVersions, intervals, hadInitialFix });

    if (required === null) {
      unfixedCount += 1;
    } else if (
      candidate === null ||
      compareVersions(required, candidate) > 0
    ) {
      candidate = required;
    }
  }

  // Fixed-point check: ensure candidate is not still vulnerable on a higher branch
  if (candidate !== null && entries.length > 0) {
    const maxIterations = allSafeFixes.size + 1;
    for (let iter = 0; iter < maxIterations; iter++) {
      let nextCandidate: string = candidate;
      for (const entry of entries) {
        if (!isVersionAffectedByIntervals(nextCandidate, entry.intervals)) {
          continue;
        }
        const higherFix = entry.safeFixedVersions.find(
          (fv) => compareVersions(fv, nextCandidate) > 0,
        );
        if (higherFix) {
          nextCandidate = higherFix;
        }
      }
      if (nextCandidate === candidate) break;
      candidate = nextCandidate;
    }

    // Any vulnerability that initially had a fix on an earlier branch, but remains
    // affected at the final candidate with no higher fix available, is still unfixed.
    for (const entry of entries) {
      if (
        entry.hadInitialFix &&
        isVersionAffectedByIntervals(candidate, entry.intervals)
      ) {
        unfixedCount += 1;
      }
    }
  }

  return { safeFix: candidate, unfixedCount };
}
