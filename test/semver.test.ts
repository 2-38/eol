import { describe, expect, it } from "vitest";
import { formatSafeFix } from "../src/format.js";
import {
  compareVersions,
  computeSafeFix,
  pickFixedVersionForVuln,
} from "../src/semver.js";
import type { OsvVuln } from "../src/types.js";

function makeVuln(
  id: string,
  pkg: string,
  ranges: Array<{
    introduced?: string;
    fixed?: string;
    last_affected?: string;
    limit?: string;
    type?: string;
  }>,
  severity = "HIGH",
): OsvVuln {
  return {
    id,
    summary: `Advisory ${id}`,
    database_specific: { severity },
    affected: [
      {
        package: { name: pkg, ecosystem: "npm" },
        ranges: ranges.map((r) => ({
          type: r.type ?? "SEMVER",
          events: [
            ...(r.introduced ? [{ introduced: r.introduced }] : []),
            ...(r.fixed ? [{ fixed: r.fixed }] : []),
            ...(r.last_affected ? [{ last_affected: r.last_affected }] : []),
            ...(r.limit ? [{ limit: r.limit }] : []),
          ],
        })),
      },
    ],
  };
}

describe("semver comparison and Safe Fix resolution", () => {
  it("compares semver versions numerically including prereleases and prefixes", () => {
    expect(compareVersions("4.11.4", "4.12.4")).toBeLessThan(0);
    expect(compareVersions("4.12.4", "4.12.25")).toBeLessThan(0);
    expect(compareVersions("15.5.28", "16.0.2")).toBeLessThan(0);
    expect(compareVersions("15.1.0-canary.0", "15.1.0")).toBeLessThan(0);
    expect(compareVersions("15.1.0-canary.2", "15.1.0-canary.10")).toBeLessThan(0);
    expect(compareVersions("16.0.0-beta.0", "16.0.0")).toBeLessThan(0);
    expect(compareVersions("v4.12.25", "4.12.25")).toBe(0);
    expect(compareVersions("13.0", "13.0.0")).toBe(0);
    expect(compareVersions("1.0.0+build.1", "1.0.0+build.2")).toBe(0);
    expect(compareVersions("1.0rc1", "1.0.0")).toBeLessThan(0);
  });

  it("orders numeric prerelease identifiers before text and shorter prefixes first", () => {
    const versions = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0"];
    for (const [i, lower] of versions.entries()) {
      for (const higher of versions.slice(i + 1)) {
        expect(compareVersions(lower, higher)).toBeLessThan(0);
        expect(compareVersions(higher, lower)).toBeGreaterThan(0);
      }
    }
  });

  it("computes max-of-fixes across multiple vulnerabilities", () => {
    const vulns: OsvVuln[] = [
      makeVuln("GHSA-1", "hono", [{ introduced: "0", fixed: "4.11.4" }], "HIGH"),
      makeVuln("GHSA-2", "hono", [{ introduced: "0", fixed: "4.12.4" }], "MODERATE"),
      makeVuln("GHSA-3", "hono", [{ introduced: "0", fixed: "4.12.25" }], "HIGH"),
    ];
    const res = computeSafeFix(vulns, "hono", "npm", "4.6.0");
    expect(res).toEqual({ safeFix: "4.12.25", unfixedCount: 0 });
    expect(formatSafeFix(res.safeFix, res.unfixedCount, vulns.length)).toBe(
      "`4.12.25`",
    );
  });

  it("picks same-major branch fix when available, and only bumps major if current branch has no fix", () => {
    expect(
      pickFixedVersionForVuln(["14.2.30", "15.5.28", "16.0.2"], "15.1.0"),
    ).toBe("15.5.28");

    expect(
      pickFixedVersionForVuln(["14.2.30", "16.0.2"], "15.1.0"),
    ).toBe("16.0.2");

    const multiBranchVulns: OsvVuln[] = [
      makeVuln(
        "GHSA-a",
        "next",
        [
          { introduced: "14.0.0", fixed: "14.2.30" },
          { introduced: "15.0.0", fixed: "15.5.16" },
          { introduced: "16.0.0", fixed: "16.2.5" },
        ],
        "HIGH",
      ),
      makeVuln(
        "GHSA-b",
        "next",
        [
          { introduced: "14.0.0", fixed: "14.2.35" },
          { introduced: "15.0.0", fixed: "15.5.28" },
          { introduced: "16.0.0", fixed: "16.4.1" },
        ],
        "CRITICAL",
      ),
    ];

    expect(computeSafeFix(multiBranchVulns, "next", "npm", "15.1.0")).toEqual({
      safeFix: "15.5.28",
      unfixedCount: 0,
    });
    expect(computeSafeFix(multiBranchVulns, "next", "npm", "14.2.0")).toEqual({
      safeFix: "14.2.35",
      unfixedCount: 0,
    });
    expect(computeSafeFix(multiBranchVulns, "next", "npm", "16.0.1")).toEqual({
      safeFix: "16.4.1",
      unfixedCount: 0,
    });

    // When one vuln has no 15.x fix, safe fix must jump to 16.x AND satisfy the other vuln's 16.x fix!
    const forceMajorBump: OsvVuln[] = [
      ...multiBranchVulns,
      makeVuln(
        "GHSA-c",
        "next",
        [
          { introduced: "14.0.0", fixed: "14.2.35" },
          { introduced: "15.0.0", limit: "16.0.0" }, // unfixed on 15.x
          { introduced: "16.0.0", fixed: "16.0.2" },
        ],
        "HIGH",
      ),
    ];
    expect(computeSafeFix(forceMajorBump, "next", "npm", "15.1.0")).toEqual({
      safeFix: "16.4.1",
      unfixedCount: 0,
    });
  });

  it("handles vulnerabilities with no known fix and formats markers", () => {
    const mixed: OsvVuln[] = [
      makeVuln("GHSA-fixed-1", "hono", [{ introduced: "0", fixed: "4.11.4" }]),
      makeVuln("GHSA-fixed-2", "hono", [{ introduced: "0", fixed: "4.12.25" }]),
      makeVuln("GHSA-unfixed-1", "hono", [{ introduced: "4.0.0" }]),
    ];
    const mixedRes = computeSafeFix(mixed, "hono", "npm", "4.6.0");
    expect(mixedRes).toEqual({ safeFix: "4.12.25", unfixedCount: 1 });
    expect(
      formatSafeFix(mixedRes.safeFix, mixedRes.unfixedCount, mixed.length),
    ).toBe("`4.12.25` (+1 unfixed)");

    const allUnfixed: OsvVuln[] = [
      makeVuln("GHSA-u1", "demo", [{ introduced: "1.0.0" }]),
      makeVuln("GHSA-u2", "demo", [{ introduced: "1.0.0", last_affected: "1.5.0" }]),
    ];
    const unfixedRes = computeSafeFix(allUnfixed, "demo", "npm", "1.2.0");
    expect(unfixedRes).toEqual({ safeFix: null, unfixedCount: 2 });
    expect(
      formatSafeFix(unfixedRes.safeFix, unfixedRes.unfixedCount, allUnfixed.length),
    ).toBe("no fix yet");

    // Older-branch-only fix does NOT count as a fix for a newer major version
    const oldBranchOnly: OsvVuln[] = [
      makeVuln("GHSA-old", "demo", [{ introduced: "1.0.0", fixed: "1.2.5" }]),
    ];
    expect(computeSafeFix(oldBranchOnly, "demo", "npm", "2.0.0")).toEqual({
      safeFix: null,
      unfixedCount: 1,
    });
  });

  it("ignores GIT commit hash ranges when resolving package safe versions", () => {
    const vulnWithGit: OsvVuln = {
      id: "GHSA-git-1",
      summary: "Advisory with both GIT and SEMVER ranges",
      affected: [
        {
          package: { name: "hono", ecosystem: "npm" },
          ranges: [
            {
              type: "GIT",
              repo: "https://github.com/honojs/hono",
              events: [
                { introduced: "0" },
                { fixed: "9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c" },
              ],
            },
            {
              type: "SEMVER",
              events: [{ introduced: "0" }, { fixed: "4.12.25" }],
            },
          ],
        },
      ],
    };

    expect(computeSafeFix([vulnWithGit], "hono", "npm", "4.6.0")).toEqual({
      safeFix: "4.12.25",
      unfixedCount: 0,
    });
  });
});

describe("Python prerelease spellings", () => {
  it.each([
    ["1.0alpha2", "1.0a2"],
    ["1.0BETA", "1.0b0"],
    ["1.0pre3", "1.0rc3"],
    ["1.0preview4", "1.0c4"],
  ])("treats %s and %s as the same version", (a, b) => {
    expect(compareVersions(a, b)).toBe(0);
    expect(compareVersions(b, a)).toBe(0);
  });

  it("compares the prerelease number after resolving aliases", () => {
    expect(compareVersions("1.0alpha2", "1.0a10")).toBeLessThan(0);
    expect(compareVersions("1.0pre3", "1.0rc2")).toBeGreaterThan(0);
    expect(compareVersions("1.0.0-alpha.1", "1.0.0-a.1")).not.toBe(0);
  });
});

describe("computeSafeFix unfixed, limit, and last_affected interval verification", () => {
  it("reports an unfixed vulnerability when bumping to a higher branch enters an open-ended unfixed range", () => {
    const vulns: OsvVuln[] = [
      makeVuln("GHSA-unfixed-15x", "next", [
        { introduced: "14.0.0", fixed: "14.2.35" },
        { introduced: "15.0.0" },
      ]),
      makeVuln("GHSA-needs-15x-a", "next", [
        { introduced: "0", fixed: "15.2.0" },
      ]),
      makeVuln("GHSA-needs-15x-b", "next", [
        { introduced: "0", fixed: "15.2.0" },
      ]),
    ];

    expect(computeSafeFix(vulns, "next", "npm", "14.2.0")).toEqual({
      safeFix: "15.2.0",
      unfixedCount: 1,
    });
  });

  it("bumps past an explicitly bounded unfixed intermediate branch when a newer branch is fixed, and keeps truly open ranges open", () => {
    const boundedBranchVulns: OsvVuln[] = [
      makeVuln("GHSA-unfixed-15x-fixed-16x", "next", [
        { introduced: "14.0.0", fixed: "14.2.35" },
        { introduced: "15.0.0", limit: "16.0.0" },
        { introduced: "16.0.0", fixed: "16.0.2" },
      ]),
      makeVuln("GHSA-needs-15x", "next", [
        { introduced: "0", fixed: "15.2.0" },
      ]),
    ];

    expect(computeSafeFix(boundedBranchVulns, "next", "npm", "14.2.0")).toEqual({
      safeFix: "16.0.2",
      unfixedCount: 0,
    });

    // Independent range without an explicit closing event stays open-ended per OSV spec
    const unboundedBranchVulns: OsvVuln[] = [
      makeVuln("GHSA-open-15x", "next", [
        { introduced: "15.0.0" },
        { introduced: "16.0.0", fixed: "16.0.2" },
      ]),
    ];
    expect(computeSafeFix(unboundedBranchVulns, "next", "npm", "15.1.0")).toEqual({
      safeFix: null,
      unfixedCount: 1,
    });
  });

  it("respects last_affected bounds on unfixed intervals", () => {
    const vulnWithLastAffected = makeVuln("GHSA-last-affected", "next", [
      { introduced: "14.0.0", fixed: "14.2.35" },
      { introduced: "15.0.0", last_affected: "15.3.0" },
    ]);

    expect(
      computeSafeFix(
        [
          vulnWithLastAffected,
          makeVuln("GHSA-bump-inside-a", "next", [{ introduced: "0", fixed: "15.2.0" }]),
          makeVuln("GHSA-bump-inside-b", "next", [{ introduced: "0", fixed: "15.2.0" }]),
        ],
        "next",
        "npm",
        "14.2.0",
      ),
    ).toEqual({
      safeFix: "15.2.0",
      unfixedCount: 1,
    });

    expect(
      computeSafeFix(
        [vulnWithLastAffected, makeVuln("GHSA-bump-past", "next", [{ introduced: "0", fixed: "15.4.0" }])],
        "next",
        "npm",
        "14.2.0",
      ),
    ).toEqual({
      safeFix: "15.4.0",
      unfixedCount: 0,
    });
  });

  it("does not recommend a fixed version that is immediately re-affected by an unfixed regression", () => {
    const regressed: OsvVuln[] = [
      makeVuln("GHSA-regressed", "demo", [
        { introduced: "14.0.0", fixed: "14.2.5" },
        { introduced: "14.2.5" },
      ]),
    ];
    expect(computeSafeFix(regressed, "demo", "npm", "14.2.0")).toEqual({
      safeFix: null,
      unfixedCount: 1,
    });

    const regressedWithNewerBranchFix: OsvVuln[] = [
      makeVuln("GHSA-regressed-then-fixed", "demo", [
        { introduced: "14.0.0", fixed: "14.2.5" },
        { introduced: "14.2.5", limit: "15.0.0" },
        { introduced: "15.0.0", fixed: "15.0.1" },
      ]),
    ];
    expect(computeSafeFix(regressedWithNewerBranchFix, "demo", "npm", "14.2.0")).toEqual({
      safeFix: "15.0.1",
      unfixedCount: 0,
    });
  });

  it("respects explicit limit bounds without treating them as open-ended or reopening fixed ranges", () => {
    const vulnWithLimit = makeVuln("GHSA-limit", "demo", [
      { introduced: "1.0.0", limit: "1.5.0" },
      { introduced: "0", fixed: "2.0.0" },
    ]);

    expect(computeSafeFix([vulnWithLimit], "demo", "npm", "1.2.0")).toEqual({
      safeFix: "2.0.0",
      unfixedCount: 0,
    });

    // A branch limit after a fixed event in the same range must not create an extra [0, limit) interval
    const fixedWithBranchLimit: OsvVuln = {
      id: "GHSA-fixed-with-limit",
      summary: "Fixed before branch limit",
      affected: [
        {
          package: { name: "demo", ecosystem: "npm" },
          ranges: [
            {
              type: "SEMVER",
              events: [
                { introduced: "1.0.0" },
                { fixed: "1.5.0" },
                { limit: "2.0.0" },
              ],
            },
          ],
        },
      ],
    };

    expect(
      computeSafeFix([fixedWithBranchLimit], "demo", "npm", "1.2.0"),
    ).toEqual({
      safeFix: "1.5.0",
      unfixedCount: 0,
    });
  });

  it("reconciles initially unfixable vulnerabilities and avoids unnecessary major bumps when a same-major fix clears all ranges", () => {
    const vulns: OsvVuln[] = [
      makeVuln("GHSA-last-affected-cleared", "demo", [
        { introduced: "0", fixed: "1.2.0" },
        { introduced: "1.2.0", last_affected: "1.5.0" },
      ]),
      makeVuln("GHSA-bump-past", "demo", [
        { introduced: "0", fixed: "2.0.0" },
      ]),
    ];

    expect(computeSafeFix(vulns, "demo", "npm", "1.0.0")).toEqual({
      safeFix: "2.0.0",
      unfixedCount: 0,
    });

    const sameMajorMinimal: OsvVuln[] = [
      makeVuln("GHSA-a", "demo", [
        { introduced: "0", fixed: "1.2.0" },
        { introduced: "1.2.0", last_affected: "1.5.0" },
        { introduced: "2.0.0", fixed: "2.1.0" },
      ]),
      makeVuln("GHSA-b", "demo", [
        { introduced: "0", fixed: "1.6.0" },
      ]),
    ];
    expect(computeSafeFix(sameMajorMinimal, "demo", "npm", "1.0.0")).toEqual({
      safeFix: "1.6.0",
      unfixedCount: 0,
    });
  });

  it("sorts unsorted OSV range events before deriving intervals", () => {
    const unsorted: OsvVuln = {
      id: "GHSA-unsorted",
      summary: "Unsorted OSV range events",
      affected: [
        {
          package: { name: "demo", ecosystem: "npm" },
          ranges: [
            {
              type: "SEMVER",
              events: [{ fixed: "1.2.0" }, { introduced: "0" }],
            },
          ],
        },
      ],
    };

    expect(computeSafeFix([unsorted], "demo", "npm", "1.0.0")).toEqual({
      safeFix: "1.2.0",
      unfixedCount: 0,
    });
  });
});
