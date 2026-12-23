import type {
  AuditResult,
  EolCheckResult,
  NormalizedCycle,
  ProductSearchResult,
  SeverityCounts,
  SeverityLevel,
  VulnCheckResult,
} from "./types.js";

function formatDays(days: number | null): string {
  if (days === null) return "-";
  if (days < 0) return `${Math.abs(days)}d ago`;
  if (days === 0) return "today";
  return `${days}d left`;
}

function formatStatusBadge(cycle: NormalizedCycle): string {
  const lts = cycle.isLts ? " LTS" : "";
  if (cycle.status === "EOL") return `**EOL**${lts}`;
  if (cycle.status === "EOAS") return `Maintenance${lts}`;
  if (cycle.status === "ACTIVE") return `Active${lts}`;
  return `Unknown${lts}`;
}

export function formatSeverityBreakdown(counts: SeverityCounts): string {
  const parts: string[] = [];
  for (const sev of [
    "CRITICAL",
    "HIGH",
    "MODERATE",
    "LOW",
    "UNKNOWN",
  ] as SeverityLevel[]) {
    if (counts[sev] > 0) parts.push(`${sev}: ${counts[sev]}`);
  }
  return parts.length > 0 ? parts.join(", ") : "None";
}

function escapeCell(s: string): string {
  return s.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function formatSafeFix(
  safeFix: string | null,
  unfixedCount: number,
  total: number,
): string {
  if (total === 0) return "-";
  if (safeFix) {
    const base = `\`${escapeCell(safeFix)}\``;
    return unfixedCount > 0 ? `${base} (+${unfixedCount} unfixed)` : base;
  }
  return unfixedCount > 0 ? "no fix yet" : "-";
}

export function formatProductsMarkdown(res: ProductSearchResult): string {
  const filters: string[] = [];
  if (res.query) filters.push(`q="${res.query}"`);
  if (res.category) filters.push(`category=${res.category}`);
  if (res.tag) filters.push(`tag=${res.tag}`);
  const header = filters.length
    ? `# endoflife.date Products (${filters.join(", ")}) — ${res.matched}/${res.totalTracked}`
    : `# endoflife.date Products — ${res.matched}/${res.totalTracked}`;

  if (res.products.length === 0) {
    return `${header}\n\nNo matching products found.`;
  }

  const lines = [
    header,
    "",
    "| Slug | Label | Category | Aliases |",
    "| --- | --- | --- | --- |",
  ];
  for (const p of res.products) {
    const aliases = p.aliases.slice(0, 4).join(", ") || "-";
    lines.push(
      `| \`${escapeCell(p.name)}\` | ${escapeCell(p.label)} | ${escapeCell(p.category)} | ${escapeCell(aliases)} |`,
    );
  }
  if (res.matched > res.products.length) {
    lines.push("", `_Showing ${res.products.length} of ${res.matched} matches._`);
  }
  return lines.join("\n");
}

export function formatEolMarkdown(res: EolCheckResult): string {
  const lines: string[] = [];
  lines.push(
    `# ${res.label} (\`${res.product}\`) — EOL Status (${res.checkedAt})`,
  );

  if (res.requestedVersion) {
    const normNote = res.rangeNormalized
      ? ` (range \`${res.requestedVersion}\` normalized to \`${res.normalizedVersion}\`)`
      : res.normalizedVersion && res.normalizedVersion !== res.requestedVersion
        ? ` (normalized: \`${res.normalizedVersion}\`)`
        : "";

    if (res.matchedCycle) {
      const m = res.matchedCycle;
      lines.push(
        `Version \`${res.requestedVersion}\`${normNote} -> Cycle \`${m.cycle}\`: ${formatStatusBadge(m)} | EOL: ${m.eolFrom ?? "N/A"} (${formatDays(m.eolDaysRemaining)})${m.eoasFrom ? ` | EOAS: ${m.eoasFrom} (${formatDays(m.eoasDaysRemaining)})` : ""} | Latest: \`${m.latest ?? "N/A"}\``,
      );
    } else {
      lines.push(
        `Version \`${res.requestedVersion}\`${normNote} -> **No matching cycle found** in \`${res.product}\`.`,
      );
    }
  }

  lines.push(
    "",
    "| Cycle | Status | EOL | Remaining | Latest |",
    "| --- | --- | --- | --- | --- |",
  );
  for (const c of res.cycles) {
    lines.push(
      `| \`${escapeCell(c.cycle)}\` | ${formatStatusBadge(c)} | ${c.eolFrom ?? "-"} | ${formatDays(c.eolDaysRemaining)} | ${c.latest ? `\`${escapeCell(c.latest)}\`` : "-"} |`,
    );
  }

  lines.push(
    "",
    `Active: ${res.activeCycles}, EOL: ${res.eolCycles} (total ${res.totalCycles}) | Source: ${res.url}`,
  );
  return lines.join("\n");
}

export function formatVulnsMarkdown(res: VulnCheckResult): string {
  const verLabel = res.version ? `@${res.version}` : " (all versions)";
  const lines: string[] = [
    `# OSV Vulnerabilities: \`${res.ecosystem}/${res.package}${verLabel}\``,
  ];

  if (res.rangeNormalized && res.requestedVersion && res.version) {
    lines.push(
      `_Note: range \`${res.requestedVersion}\` normalized to base version \`${res.version}\`._`,
    );
  }

  if (res.total === 0) {
    lines.push("No known vulnerabilities found on OSV.dev.");
    return lines.join("\n");
  }

  const safeFixLabel = formatSafeFix(res.safeFix, res.unfixedCount, res.total);
  lines.push(
    `Total: **${res.total}** (${formatSeverityBreakdown(res.counts)}) | Recommended safe version: ${safeFixLabel}`,
    "",
    "| Sev | ID | Fixed | Summary |",
    "| --- | --- | --- | --- |",
  );

  for (const v of res.vulns) {
    const idLabel = v.cve && v.cve !== v.id ? `${v.id} (${v.cve})` : v.id;
    const fixed = v.fixed ? `\`${escapeCell(v.fixed)}\`` : "-";
    const sev = v.cvss !== null ? `${v.severity} (${v.cvss.toFixed(1)})` : v.severity;
    lines.push(
      `| ${sev} | ${escapeCell(idLabel)} | ${fixed} | ${escapeCell(v.summary)} |`,
    );
  }

  if (res.truncated) {
    lines.push(
      "",
      `_Showing top ${res.vulns.length} of ${res.total} vulnerabilities (sorted by severity)._`,
    );
  }
  return lines.join("\n");
}

export function formatAuditMarkdown(res: AuditResult): string {
  const s = res.summary;
  const lines: string[] = [
    `# Stack EOL & OSV Audit (${res.checkedAt}) — ${res.total} items`,
    `EOL: **${s.eolCount}** | Maintenance(EOAS): ${s.eoasCount} | Active: ${s.activeCount} | Vulnerable items: **${s.vulnerableItems}** (Total vulns: ${s.totalVulns}${s.totalVulns > 0 ? ` — ${formatSeverityBreakdown(s.counts)}` : ""})`,
    "",
    "| Target | Version | EOL Status | EOL Date | Latest | Vulns | Safe Fix |",
    "| --- | --- | --- | --- | --- | --- | --- |",
  ];

  for (const item of res.items) {
    const targetParts: string[] = [];
    if (item.eol) targetParts.push(item.eol.product);
    if (item.vulns) {
      const pkgLabel = `${item.vulns.ecosystem}:${item.vulns.package}`;
      if (!item.eol || item.eol.product !== item.vulns.package) {
        targetParts.push(pkgLabel);
      }
    }
    const target = targetParts.join(" / ") || "(invalid)";
    const rawVersion =
      item.input && typeof item.input === "object" && typeof item.input.version === "string"
        ? item.input.version.trim()
        : "";
    const ver = rawVersion ? `\`${escapeCell(rawVersion)}\`` : "-";

    let eolStatus = "-";
    let eolDate = "-";
    let latest = "-";
    if (item.eol) {
      if (item.eol.error) {
        eolStatus = `Err: ${escapeCell(item.eol.error.slice(0, 40))}`;
      } else {
        const lts = item.eol.isLts ? " LTS" : "";
        eolStatus =
          item.eol.status === "EOL"
            ? `**EOL**${lts}`
            : item.eol.status === "EOAS"
              ? `EOAS${lts}`
              : `${item.eol.status}${lts}`;
        eolDate = item.eol.eolFrom
          ? `${item.eol.eolFrom} (${formatDays(item.eol.eolDaysRemaining)})`
          : "-";
        latest = item.eol.latest ? `\`${escapeCell(item.eol.latest)}\`` : "-";
      }
    }

    let vulnCol = "-";
    let fixCol = "-";
    if (item.vulns) {
      if (item.vulns.error) {
        vulnCol = `Err`;
      } else if (item.vulns.total === 0) {
        vulnCol = "0";
      } else {
        vulnCol = `**${item.vulns.total}** (${formatSeverityBreakdown(item.vulns.counts)})`;
        fixCol = formatSafeFix(
          item.vulns.safeFix,
          item.vulns.unfixedCount,
          item.vulns.total,
        );
      }
      if (!item.vulns.error && item.vulns.rangeNormalized && item.vulns.version) {
        vulnCol += ` (base version only: \`${escapeCell(item.vulns.version)}\`)`;
      }
    } else if (item.error) {
      if (item.eol) {
        vulnCol = `Err: ${escapeCell(item.error.slice(0, 40))}`;
      } else {
        eolStatus = escapeCell(item.error);
      }
    }

    lines.push(
      `| ${escapeCell(target)} | ${ver} | ${eolStatus} | ${eolDate} | ${latest} | ${vulnCol} | ${fixCol} |`,
    );
  }

  // Append compact details for any CRITICAL or HIGH vulns found
  const criticalOrHigh: Array<{ pkg: string; id: string; sev: string; fixed: string; summary: string }> = [];
  for (const item of res.items) {
    if (!item.vulns || item.vulns.topVulns.length === 0) continue;
    for (const v of item.vulns.topVulns) {
      if (v.severity === "CRITICAL" || v.severity === "HIGH") {
        criticalOrHigh.push({
          pkg: `${item.vulns.ecosystem}/${item.vulns.package}`,
          id: v.cve && v.cve !== v.id ? `${v.id}/${v.cve}` : v.id,
          sev: v.severity,
          fixed: v.fixed ?? "none",
          summary: v.summary,
        });
      }
    }
  }

  if (criticalOrHigh.length > 0) {
    lines.push("", "## Critical / High Advisories");
    for (const h of criticalOrHigh.slice(0, 12)) {
      lines.push(
        `- **${h.sev}** \`${h.pkg}\` ${h.id} (fix: \`${h.fixed}\`): ${h.summary}`,
      );
    }
  }

  return lines.join("\n");
}
