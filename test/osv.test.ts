import { describe, expect, it } from "vitest";
import {
  checkVulns,
  checkVulnsBatch,
  computeCvssV3Score,
  extractFixedVersions,
  extractSeverity,
  normalizeEcosystem,
  summarizeVulns,
} from "../src/osv.js";
import type { FetchLike, OsvVuln } from "../src/types.js";

const SAMPLE_VULNS: OsvVuln[] = [
  {
    id: "GHSA-low-0001",
    summary: "Minor information disclosure in dev server",
    details: "VERY_LONG_PROSE_SHOULD_NEVER_BE_LEAKED ".repeat(50),
    aliases: ["CVE-2025-0001"],
    modified: "2025-02-01T00:00:00Z",
    database_specific: { severity: "LOW" },
    affected: [
      {
        package: { name: "next", ecosystem: "npm" },
        ranges: [
          { type: "SEMVER", events: [{ introduced: "14.0.0" }, { fixed: "14.2.10" }] },
        ],
        versions: ["14.0.0", "14.1.0", "14.2.0"],
      },
    ],
  },
  {
    id: "GHSA-crit-0002",
    summary: "Remote Code Execution in Image Optimization API when SVG files are processed by upstream native library with extra long description text beyond 120 chars",
    details: "SUPER_VERBOSE_DETAILS_DO_NOT_EMIT",
    aliases: ["CVE-2026-96889"],
    modified: "2026-10-22T16:00:09Z",
    database_specific: { severity: "CRITICAL" },
    affected: [
      {
        package: { name: "next", ecosystem: "npm" },
        ranges: [
          { type: "SEMVER", events: [{ introduced: "10.0.0" }, { fixed: "15.5.28" }] },
          { type: "SEMVER", events: [{ introduced: "16.0.0" }, { fixed: "16.4.1" }] },
        ],
      },
    ],
  },
  {
    id: "GHSA-high-0003",
    summary: "Authorization bypass via middleware header",
    modified: "2025-03-21T00:00:00Z",
    severity: [
      {
        type: "CVSS_V3",
        score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
      },
    ],
    references: [
      { type: "ADVISORY", url: "https://nvd.nist.gov/vuln/detail/CVE-2025-29927" },
    ],
    affected: [
      {
        package: { name: "next", ecosystem: "npm" },
        ranges: [
          { type: "SEMVER", events: [{ introduced: "14.0.0" }, { fixed: "14.2.25" }] },
        ],
      },
    ],
  },
  {
    id: "GHSA-med-0004",
    summary: "Cache poisoning on SSR response",
    modified: "2025-01-15T00:00:00Z",
    database_specific: { severity: "MEDIUM" },
    affected: [
      {
        package: { name: "next", ecosystem: "npm" },
        ranges: [
          { type: "SEMVER", events: [{ introduced: "14.0.0" }, { fixed: "14.2.15" }] },
        ],
      },
    ],
  },
];

describe("osv normalization, severity, and batching", () => {
  it("normalizes ecosystem aliases flexibly", () => {
    expect(normalizeEcosystem("npm")).toBe("npm");
    expect(normalizeEcosystem("Node")).toBe("npm");
    expect(normalizeEcosystem("js")).toBe("npm");
    expect(normalizeEcosystem("pypi")).toBe("PyPI");
    expect(normalizeEcosystem("python")).toBe("PyPI");
    expect(normalizeEcosystem("pip")).toBe("PyPI");
    expect(normalizeEcosystem("go")).toBe("Go");
    expect(normalizeEcosystem("golang")).toBe("Go");
    expect(normalizeEcosystem("crates")).toBe("crates.io");
    expect(normalizeEcosystem("cargo")).toBe("crates.io");
    expect(normalizeEcosystem("rust")).toBe("crates.io");
    expect(normalizeEcosystem("rubygems")).toBe("RubyGems");
    expect(normalizeEcosystem("gem")).toBe("RubyGems");
    expect(normalizeEcosystem("maven")).toBe("Maven");
    expect(normalizeEcosystem("java")).toBe("Maven");
    expect(normalizeEcosystem("nuget")).toBe("NuGet");
    expect(normalizeEcosystem("dotnet")).toBe("NuGet");
    expect(normalizeEcosystem("packagist")).toBe("Packagist");
    expect(normalizeEcosystem("composer")).toBe("Packagist");
    expect(normalizeEcosystem("pub")).toBe("Pub");
    expect(normalizeEcosystem("flutter")).toBe("Pub");
    expect(normalizeEcosystem("hex")).toBe("Hex");
    expect(normalizeEcosystem("elixir")).toBe("Hex");
    expect(normalizeEcosystem("github actions")).toBe("GitHub Actions");
    expect(normalizeEcosystem("actions")).toBe("GitHub Actions");
  });

  it("computes CVSS v3.1 scores and derives severity ranking", () => {
    expect(
      computeCvssV3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ).toBe(9.8);
    expect(
      computeCvssV3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    ).toBe(9.1);
    const derived = extractSeverity(SAMPLE_VULNS[2]);
    expect(derived.severity).toBe("CRITICAL");
    expect(derived.cvss).toBe(9.1);

    const med = extractSeverity(SAMPLE_VULNS[3]);
    expect(med.severity).toBe("MODERATE");
  });

  it("sorts by severity desc, trims summaries <= 120 chars, extracts fixed versions, and omits raw prose/versions", () => {
    const summarized = summarizeVulns(SAMPLE_VULNS, "next", "npm", "14.2.0", 3);
    expect(summarized.total).toBe(4);
    expect(summarized.truncated).toBe(true);
    expect(summarized.counts).toEqual({
      CRITICAL: 2,
      HIGH: 0,
      MODERATE: 1,
      LOW: 1,
      UNKNOWN: 0,
    });
    expect(summarized.vulns.map((v) => v.id)).toEqual([
      "GHSA-crit-0002",
      "GHSA-high-0003",
      "GHSA-med-0004",
    ]);
    expect(summarized.vulns[0].summary.length).toBeLessThanOrEqual(120);
    expect(summarized.vulns[0].fixed).toBe("15.5.28");
    expect(summarized.vulns[1].cve).toBe("CVE-2025-29927");
    expect(summarized.vulns[1].fixed).toBe("14.2.25");
    expect(summarized.safeFix).toBe("15.5.28");
    expect(summarized.unfixedCount).toBe(0);

    // Even when limit=1 truncates the displayed list, safeFix reflects ALL vulns
    const honoVulns: OsvVuln[] = [
      {
        id: "GHSA-hono-1",
        summary: "Earlier HIGH fix",
        modified: "2026-06-01T00:00:00Z",
        database_specific: { severity: "HIGH" },
        affected: [
          {
            package: { name: "hono", ecosystem: "npm" },
            ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.11.4" }] }],
          },
        ],
      },
      {
        id: "GHSA-hono-2",
        summary: "Later MODERATE fix",
        modified: "2026-05-01T00:00:00Z",
        database_specific: { severity: "MODERATE" },
        affected: [
          {
            package: { name: "hono", ecosystem: "npm" },
            ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.12.25" }] }],
          },
        ],
      },
      {
        id: "GHSA-hono-3",
        summary: "Unfixed LOW issue",
        modified: "2026-04-01T00:00:00Z",
        database_specific: { severity: "LOW" },
        affected: [
          {
            package: { name: "hono", ecosystem: "npm" },
            ranges: [{ type: "SEMVER", events: [{ introduced: "4.0.0" }] }],
          },
        ],
      },
    ];
    const honoTruncated = summarizeVulns(honoVulns, "hono", "npm", "4.6.0", 1);
    expect(honoTruncated.truncated).toBe(true);
    expect(honoTruncated.vulns[0].fixed).toBe("4.11.4");
    expect(honoTruncated.safeFix).toBe("4.12.25");
    expect(honoTruncated.unfixedCount).toBe(1);

    const serialized = JSON.stringify(summarized);
    expect(serialized).not.toContain("VERY_LONG_PROSE_SHOULD_NEVER_BE_LEAKED");
    expect(serialized).not.toContain("SUPER_VERBOSE_DETAILS_DO_NOT_EMIT");
  });

  it("extracts fixed version above currentVersion when multiple branches exist", () => {
    const res = extractFixedVersions(SAMPLE_VULNS[1], "next", "npm", "16.1.0");
    expect(res.fixed).toBe("16.4.1");
    expect(res.fixedVersions).toEqual(["15.5.28", "16.4.1"]);
  });

  it("normalizes semver range on checkVulns and supports >5 items batching via /v1/querybatch + /v1/vulns/{id}", async () => {
    const calls: string[] = [];
    const mockFetch: FetchLike = async (input, init) => {
      const url = String(input);
      calls.push(url);
      if (url.endsWith("/query")) {
        const body = JSON.parse(String(init?.body));
        expect(body.package).toEqual({ name: "@hono/node-server", ecosystem: "npm" });
        expect(body.version).toBe("1.12.0");
        return new Response(JSON.stringify({ vulns: [SAMPLE_VULNS[3]] }), {
          status: 200,
        });
      }
      if (url.endsWith("/querybatch")) {
        return new Response(
          JSON.stringify({
            results: [
              { vulns: [{ id: "GHSA-crit-0002", modified: "2026-10-22T16:00:09Z" }] },
              {},
              {},
              {},
              {},
              { vulns: [{ id: "GHSA-med-0004", modified: "2025-01-15T00:00:00Z" }] },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/vulns/GHSA-crit-0002")) {
        return new Response(JSON.stringify(SAMPLE_VULNS[1]), { status: 200 });
      }
      if (url.endsWith("/vulns/GHSA-med-0004")) {
        return new Response(JSON.stringify(SAMPLE_VULNS[3]), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const single = await checkVulns({
      ecosystem: "node",
      packageName: "@hono/node-server",
      version: "^1.12.0",
      fetcher: mockFetch,
    });
    expect(single.ecosystem).toBe("npm");
    expect(single.version).toBe("1.12.0");
    expect(single.rangeNormalized).toBe(true);
    expect(single.total).toBe(1);

    const batch = await checkVulnsBatch(
      [
        { ecosystem: "npm", packageName: "next", version: "14.2.0" },
        { ecosystem: "npm", packageName: "hono", version: "4.7.0" },
        { ecosystem: "PyPI", packageName: "fastapi", version: "0.115.0" },
        { ecosystem: "Go", packageName: "golang.org/x/net", version: "0.35.0" },
        { ecosystem: "crates.io", packageName: "serde", version: "1.0.0" },
        { ecosystem: "npm", packageName: "next", version: "14.2.1" },
      ],
      { fetcher: mockFetch },
    );
    expect(batch).toHaveLength(6);
    expect(calls.some((u) => u.endsWith("/querybatch"))).toBe(true);
    expect(calls.some((u) => u.endsWith("/vulns/GHSA-crit-0002"))).toBe(true);
    expect("error" in batch[0] ? null : batch[0].counts.CRITICAL).toBe(1);
    expect("error" in batch[5] ? null : batch[5].counts.MODERATE).toBe(1);
  });

  it("handles invalid or non-object JSON from OSV /query and /querybatch gracefully", async () => {
    const htmlFetch: FetchLike = async () =>
      new Response("<html>502 Bad Gateway</html>", { status: 200 });
    const nullFetch: FetchLike = async () =>
      new Response("null", { status: 200, headers: { "Content-Type": "application/json" } });

    await expect(
      checkVulns({ ecosystem: "npm", packageName: "hono", version: "4.6.0", fetcher: htmlFetch }),
    ).rejects.toThrow(/invalid json/i);
    await expect(
      checkVulns({ ecosystem: "npm", packageName: "hono", version: "4.6.0", fetcher: nullFetch }),
    ).rejects.toThrow(/invalid json/i);

    const sixItems = Array.from({ length: 6 }, (_, i) => ({
      ecosystem: "npm",
      packageName: `pkg-${i}`,
      version: "1.0.0",
    }));

    const batchHtml = await checkVulnsBatch(sixItems, { fetcher: htmlFetch });
    expect(batchHtml).toHaveLength(6);
    for (const entry of batchHtml) {
      expect("error" in entry && /invalid json/i.test(entry.error)).toBe(true);
    }

    const batchNull = await checkVulnsBatch(sixItems, { fetcher: nullFetch });
    expect(batchNull).toHaveLength(6);
    for (const entry of batchNull) {
      expect("error" in entry && /invalid json/i.test(entry.error)).toBe(true);
    }
  });

  it("reports malformed OSV structures as errors while preserving valid empty responses and sibling items", async () => {
    const emptyObjFetch: FetchLike = async () =>
      new Response(JSON.stringify({}), { status: 200 });
    const emptyArrFetch: FetchLike = async () =>
      new Response(JSON.stringify({ vulns: [] }), { status: 200 });
    expect(
      (await checkVulns({ ecosystem: "npm", packageName: "hono", version: "4.6.0", fetcher: emptyObjFetch })).total,
    ).toBe(0);
    expect(
      (await checkVulns({ ecosystem: "npm", packageName: "hono", version: "4.6.0", fetcher: emptyArrFetch })).total,
    ).toBe(0);

    for (const badPayload of [
      { vulns: {} },
      { vulns: null },
      { vulns: [null] },
      { vulns: [{}] },
    ]) {
      const badFetch: FetchLike = async () =>
        new Response(JSON.stringify(badPayload), { status: 200 });
      await expect(
        checkVulns({ ecosystem: "npm", packageName: "hono", version: "4.6.0", fetcher: badFetch }),
      ).rejects.toThrow(/invalid|malformed/i);
    }

    const sixItems = Array.from({ length: 6 }, (_, i) => ({
      ecosystem: "npm",
      packageName: `pkg-${i}`,
      version: "1.0.0",
    }));

    const badResultsFetch: FetchLike = async () =>
      new Response(JSON.stringify({ results: {} }), { status: 200 });
    const batchBadResults = await checkVulnsBatch(sixItems, { fetcher: badResultsFetch });
    expect(batchBadResults).toHaveLength(6);
    for (const entry of batchBadResults) {
      expect("error" in entry && /invalid results/i.test(entry.error)).toBe(true);
    }

    const hydratedUrls: string[] = [];
    const mixedBatchFetch: FetchLike = async (input) => {
      const url = String(input);
      if (url.endsWith("/querybatch")) {
        return new Response(
          JSON.stringify({
            results: [
              { vulns: [{ id: "GHSA-missing-id", modified: "2026-01-01T00:00:00Z" }] },
              {},
              null,
              { vulns: {} },
              { vulns: [null, { id: "GHSA-should-not-hydrate" }] },
              // index 5 intentionally omitted (short results array)
            ],
          }),
          { status: 200 },
        );
      }
      hydratedUrls.push(url);
      if (url.endsWith("/vulns/GHSA-missing-id")) {
        // Malformed detail response missing required string `id`
        return new Response(JSON.stringify({}), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const mixed = await checkVulnsBatch(sixItems, { fetcher: mixedBatchFetch });
    expect(mixed).toHaveLength(6);
    // Index 0: valid ref, malformed /vulns detail falls back to placeholder without TypeError
    expect("error" in mixed[0]).toBe(false);
    if (!("error" in mixed[0])) {
      expect(mixed[0].total).toBe(1);
      expect(mixed[0].vulns[0].id).toBe("GHSA-missing-id");
    }
    // Index 1: legitimate empty `{}` remains a clean 0-vuln result
    expect("error" in mixed[1]).toBe(false);
    if (!("error" in mixed[1])) {
      expect(mixed[1].total).toBe(0);
    }
    // Indices 2..5: malformed/missing entries become per-item errors
    expect("error" in mixed[2] && /malformed result entry/i.test(mixed[2].error)).toBe(true);
    expect("error" in mixed[3] && /malformed vulns list/i.test(mixed[3].error)).toBe(true);
    expect("error" in mixed[4] && /malformed vulnerability reference/i.test(mixed[4].error)).toBe(true);
    expect("error" in mixed[5] && /omitted result entry/i.test(mixed[5].error)).toBe(true);
    // Malformed ref item was excluded from hydration
    expect(hydratedUrls.some((u) => u.includes("GHSA-should-not-hydrate"))).toBe(false);
  });
});
