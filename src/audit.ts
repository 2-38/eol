import { checkEol, normalizeVersion } from "./eol.js";
import { checkVulnsBatch, emptySeverityCounts, normalizeEcosystem } from "./osv.js";
import type {
  AuditItemInput,
  AuditItemResult,
  AuditResult,
  EolCheckResult,
  FetchLike,
  SeverityLevel,
} from "./types.js";

export const MAX_AUDIT_ITEMS = 20;

interface ValidatedAuditItem {
  product?: string;
  packageName?: string;
  ecosystem?: string;
  version?: string;
  error?: string;
  partialVulnError?: string;
}

function readOptionalAuditString(
  obj: Record<string, unknown>,
  field: string,
): { value?: string; error?: string } {
  const raw = obj[field];
  if (raw === undefined || raw === null) return {};
  if (typeof raw !== "string") {
    return { error: `Invalid "${field}": expected a string` };
  }
  const trimmed = raw.trim();
  return trimmed ? { value: trimmed } : {};
}

function validateAuditItem(raw: unknown): ValidatedAuditItem {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { error: "Item must be an object with product and/or package + ecosystem" };
  }
  const obj = raw as Record<string, unknown>;
  const productRes = readOptionalAuditString(obj, "product");
  if (productRes.error) return { error: productRes.error };

  const packageRes = readOptionalAuditString(obj, "package");
  if (packageRes.error) return { error: packageRes.error };

  const ecosystemRes = readOptionalAuditString(obj, "ecosystem");
  if (ecosystemRes.error) return { error: ecosystemRes.error };

  const versionRes = readOptionalAuditString(obj, "version");
  if (versionRes.error) return { error: versionRes.error };

  const hasPackage = Boolean(packageRes.value);
  const hasEcosystem = Boolean(ecosystemRes.value);
  const partialVulnError =
    hasPackage !== hasEcosystem
      ? "Both package and ecosystem are required for vulnerability checks"
      : undefined;

  return {
    product: productRes.value,
    packageName: hasPackage && hasEcosystem ? packageRes.value : undefined,
    ecosystem: hasPackage && hasEcosystem ? ecosystemRes.value : undefined,
    version: versionRes.value,
    partialVulnError,
  };
}

export async function runAudit(
  rawItems: AuditItemInput[],
  options?: { now?: Date; fetcher?: FetchLike; perItemVulnLimit?: number },
): Promise<AuditResult> {
  if (!Array.isArray(rawItems) || rawItems.length === 0) {
    throw new Error("items must be a non-empty array (max 20)");
  }
  if (rawItems.length > MAX_AUDIT_ITEMS) {
    throw new Error(`items exceeds maximum of ${MAX_AUDIT_ITEMS}`);
  }

  const now = options?.now ?? new Date();
  const fetcher = options?.fetcher;
  const perItemVulnLimit = options?.perItemVulnLimit ?? 5;
  const validatedItems = rawItems.map((item) => validateAuditItem(item));

  // Deduplicate EOL product fetches by lowercase trimmed product name
  const eolCache = new Map<string, Promise<EolCheckResult>>();
  const getProductEol = (product: string, version?: string) => {
    const key = `${product.trim().toLowerCase()}::${version?.trim() ?? ""}`;
    let p = eolCache.get(key);
    if (!p) {
      p = checkEol({
        product,
        version,
        includeEol: true,
        limit: 5,
        now,
        fetcher,
      });
      eolCache.set(key, p);
    }
    return p;
  };

  // Collect OSV query items with their original indices
  const vulnIndices: number[] = [];
  const vulnQueries: Array<{
    ecosystem: string;
    packageName: string;
    version?: string;
  }> = [];

  for (let i = 0; i < validatedItems.length; i++) {
    const item = validatedItems[i];
    if (!item.error && item.packageName && item.ecosystem) {
      vulnIndices.push(i);
      vulnQueries.push({
        ecosystem: item.ecosystem,
        packageName: item.packageName,
        version: item.version,
      });
    }
  }

  // Execute EOL checks & OSV batch in parallel
  const eolPromises = validatedItems.map(async (item): Promise<AuditItemResult["eol"]> => {
    if (item.error || !item.product) return undefined;
    const product = item.product;
    try {
      const res = await getProductEol(product, item.version);
      if (res.requestedVersion && !res.matchedCycle) {
        return {
          product: res.product,
          label: res.label,
          cycle: null,
          status: "NOT_FOUND",
          isLts: false,
          eolFrom: null,
          eolDaysRemaining: null,
          eoasFrom: null,
          eoasDaysRemaining: null,
          latest: res.cycles[0]?.latest ?? null,
          normalizedVersion: res.normalizedVersion,
          rangeNormalized: res.rangeNormalized,
          error: `Cycle not found for version "${res.requestedVersion}"`,
        };
      }
      const target = res.matchedCycle ?? res.cycles[0] ?? null;
      return {
        product: res.product,
        label: res.label,
        cycle: target?.cycle ?? null,
        status: target?.status ?? "UNKNOWN",
        isLts: target?.isLts ?? false,
        eolFrom: target?.eolFrom ?? null,
        eolDaysRemaining: target?.eolDaysRemaining ?? null,
        eoasFrom: target?.eoasFrom ?? null,
        eoasDaysRemaining: target?.eoasDaysRemaining ?? null,
        latest: target?.latest ?? null,
        normalizedVersion: res.normalizedVersion,
        rangeNormalized: res.rangeNormalized,
      };
    } catch (err) {
      const norm = item.version
        ? normalizeVersion(item.version)
        : { normalized: "", rangeNormalized: false };
      return {
        product,
        label: product,
        cycle: null,
        status: "NOT_FOUND",
        isLts: false,
        eolFrom: null,
        eolDaysRemaining: null,
        eoasFrom: null,
        eoasDaysRemaining: null,
        latest: null,
        normalizedVersion: norm.normalized || null,
        rangeNormalized: norm.rangeNormalized,
        error: err instanceof Error ? err.message : "EOL check failed",
      };
    }
  });

  const [eolResults, vulnBatchResults] = await Promise.all([
    Promise.all(eolPromises),
    checkVulnsBatch(vulnQueries, { perItemLimit: perItemVulnLimit, fetcher }),
  ]);

  const vulnByIndex = new Map<number, AuditItemResult["vulns"]>();
  for (let k = 0; k < vulnIndices.length; k++) {
    const idx = vulnIndices[k];
    const query = vulnQueries[k];
    const result = vulnBatchResults[k];
    if ("error" in result) {
      const norm = query.version
        ? normalizeVersion(query.version)
        : { normalized: "", rangeNormalized: false };
      vulnByIndex.set(idx, {
        ecosystem: normalizeEcosystem(query.ecosystem),
        package: query.packageName,
        version: norm.normalized || null,
        rangeNormalized: norm.rangeNormalized,
        total: 0,
        counts: emptySeverityCounts(),
        safeFix: null,
        unfixedCount: 0,
        topVulns: [],
        error: result.error,
      });
    } else {
      vulnByIndex.set(idx, {
        ecosystem: result.ecosystem,
        package: result.package,
        version: result.version,
        rangeNormalized: result.rangeNormalized,
        total: result.total,
        counts: result.counts,
        safeFix: result.safeFix,
        unfixedCount: result.unfixedCount,
        topVulns: result.vulns,
      });
    }
  }

  let eolCount = 0;
  let eoasCount = 0;
  let activeCount = 0;
  let vulnerableItems = 0;
  let totalVulns = 0;
  const totalCounts = emptySeverityCounts();

  const items: AuditItemResult[] = rawItems.map((input, idx) => {
    const validated = validatedItems[idx];
    if (validated.error) {
      return {
        input,
        error: validated.error,
      };
    }

    const eol = eolResults[idx];
    const vulns = vulnByIndex.get(idx);

    if (!eol && !vulns) {
      return {
        input,
        error: validated.partialVulnError ?? "Specify product and/or package + ecosystem",
      };
    }

    if (eol) {
      if (eol.status === "EOL") eolCount += 1;
      else if (eol.status === "EOAS") eoasCount += 1;
      else if (eol.status === "ACTIVE") activeCount += 1;
    }

    if (vulns && !vulns.error) {
      if (vulns.total > 0) vulnerableItems += 1;
      totalVulns += vulns.total;
      for (const sev of [
        "CRITICAL",
        "HIGH",
        "MODERATE",
        "LOW",
        "UNKNOWN",
      ] as SeverityLevel[]) {
        totalCounts[sev] += vulns.counts[sev];
      }
    }

    const res: AuditItemResult = { input };
    if (eol) res.eol = eol;
    if (vulns) res.vulns = vulns;
    if (validated.partialVulnError) res.error = validated.partialVulnError;
    return res;
  });

  return {
    checkedAt: now.toISOString().slice(0, 10),
    total: items.length,
    summary: {
      eolCount,
      eoasCount,
      activeCount,
      vulnerableItems,
      totalVulns,
      counts: totalCounts,
    },
    items,
  };
}
