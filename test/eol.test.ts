import { describe, expect, it } from "vitest";
import {
  checkEol,
  classifyRelease,
  computeDaysRemaining,
  matchReleaseCycle,
  normalizeVersion,
  resolveProductSlug,
  searchProducts,
} from "../src/eol.js";
import type { EolRelease, FetchLike } from "../src/types.js";

const MOCK_PRODUCTS = {
  total: 4,
  result: [
    {
      name: "nodejs",
      aliases: ["node"],
      label: "Node.js",
      category: "framework",
      tags: ["javascript-runtime"],
      uri: "https://endoflife.date/api/v1/products/nodejs",
    },
    {
      name: "python",
      aliases: [],
      label: "Python",
      category: "lang",
      tags: ["lang"],
      uri: "https://endoflife.date/api/v1/products/python",
    },
    {
      name: "nextjs",
      aliases: ["next-js", "nextdotjs"],
      label: "Next.js",
      category: "framework",
      tags: ["javascript-runtime"],
      uri: "https://endoflife.date/api/v1/products/nextjs",
    },
    {
      name: "almalinux",
      aliases: ["alma-linux", "alma"],
      label: "AlmaLinux OS",
      category: "os",
      tags: ["linux-distribution", "os"],
      uri: "https://endoflife.date/api/v1/products/almalinux",
    },
  ],
};

const NODE_RELEASES: EolRelease[] = [
  {
    name: "22",
    label: "22 (LTS)",
    releaseDate: "2024-04-24",
    isLts: true,
    ltsFrom: "2024-10-29",
    isEoas: false,
    eoasFrom: "2025-10-21",
    isEol: false,
    eolFrom: "2027-04-30",
    isMaintained: true,
    latest: { name: "22.14.0", date: "2025-02-11" },
  },
  {
    name: "20",
    label: "20 (LTS)",
    releaseDate: "2023-04-18",
    isLts: true,
    ltsFrom: "2023-10-24",
    isEoas: true,
    eoasFrom: "2024-10-22",
    isEol: false,
    eolFrom: "2026-04-30",
    isMaintained: true,
    latest: { name: "20.19.0", date: "2025-03-01" },
  },
  {
    name: "18",
    label: "18 (LTS)",
    releaseDate: "2022-04-19",
    isLts: true,
    ltsFrom: "2022-10-25",
    isEoas: true,
    eoasFrom: "2023-10-18",
    isEol: true,
    eolFrom: "2025-04-30",
    isMaintained: false,
    latest: { name: "18.20.8", date: "2025-03-27" },
  },
];

const PYTHON_RELEASES: EolRelease[] = [
  {
    name: "3.13",
    releaseDate: "2024-10-07",
    isLts: false,
    isEoas: false,
    eoasFrom: "2026-05-01",
    isEol: false,
    eolFrom: "2029-10-31",
    isMaintained: true,
    latest: { name: "3.13.2", date: "2025-02-04" },
  },
  {
    name: "3.12",
    releaseDate: "2023-10-02",
    isLts: false,
    isEoas: true,
    eoasFrom: "2025-04-02",
    isEol: false,
    eolFrom: "2028-10-31",
    isMaintained: true,
    latest: { name: "3.12.9", date: "2025-02-04" },
  },
];

const NEXTJS_RELEASES: EolRelease[] = [
  {
    name: "15",
    releaseDate: "2024-10-21",
    isLts: false,
    isEoas: false,
    isEol: false,
    eolFrom: "2026-10-21",
    isMaintained: true,
    latest: { name: "15.2.3", date: "2025-03-20" },
  },
  {
    name: "14",
    releaseDate: "2023-10-26",
    isLts: false,
    isEoas: true,
    isEol: true,
    eolFrom: "2025-10-26",
    isMaintained: false,
    latest: { name: "14.2.25", date: "2025-03-20" },
  },
];

const mockFetcher: FetchLike = async (input) => {
  const url = String(input);
  if (url.endsWith("/products")) {
    return new Response(JSON.stringify(MOCK_PRODUCTS), { status: 200 });
  }
  if (url.endsWith("/products/nodejs")) {
    return new Response(
      JSON.stringify({
        result: {
          name: "nodejs",
          aliases: ["node"],
          label: "Node.js",
          category: "framework",
          tags: ["javascript-runtime"],
          releases: NODE_RELEASES,
        },
      }),
      { status: 200 },
    );
  }
  if (url.endsWith("/products/python")) {
    return new Response(
      JSON.stringify({
        result: {
          name: "python",
          aliases: [],
          label: "Python",
          category: "lang",
          tags: ["lang"],
          releases: PYTHON_RELEASES,
        },
      }),
      { status: 200 },
    );
  }
  if (url.endsWith("/products/nextjs")) {
    return new Response(
      JSON.stringify({
        result: {
          name: "nextjs",
          aliases: ["next-js"],
          label: "Next.js",
          category: "framework",
          tags: ["javascript-runtime"],
          releases: NEXTJS_RELEASES,
        },
      }),
      { status: 200 },
    );
  }
  return new Response("Not Found", { status: 404 });
};

describe("eol normalization and matching", () => {
  it("normalizes semver prefixes and ranges cleanly", () => {
    expect(normalizeVersion("v20.18.1")).toEqual({
      normalized: "20.18.1",
      rangeNormalized: false,
    });
    expect(normalizeVersion("^14.2.0")).toEqual({
      normalized: "14.2.0",
      rangeNormalized: true,
    });
    expect(normalizeVersion("~3.12.7")).toEqual({
      normalized: "3.12.7",
      rangeNormalized: true,
    });
    expect(normalizeVersion(">=18.0.0 <20.0.0")).toEqual({
      normalized: "18.0.0",
      rangeNormalized: true,
    });
    expect(normalizeVersion("20.x")).toEqual({
      normalized: "20",
      rangeNormalized: true,
    });
  });

  it("matches versions to release cycles accurately", () => {
    expect(matchReleaseCycle(NODE_RELEASES, "20.18.1")?.name).toBe("20");
    expect(matchReleaseCycle(NODE_RELEASES, "v20.18.1")?.name).toBe("20");
    expect(matchReleaseCycle(NODE_RELEASES, "^20.11.0")?.name).toBe("20");
    expect(matchReleaseCycle(PYTHON_RELEASES, "3.12.7")?.name).toBe("3.12");
    expect(matchReleaseCycle(NEXTJS_RELEASES, "^14.2.0")?.name).toBe("14");
  });

  it("computes days remaining and classifies ACTIVE / EOAS / EOL", () => {
    const fixedNow = new Date("2025-05-10T00:00:00Z");
    expect(computeDaysRemaining("2025-05-20", fixedNow)).toBe(10);
    expect(computeDaysRemaining("2025-05-10", fixedNow)).toBe(0);
    expect(computeDaysRemaining("2025-04-30", fixedNow)).toBe(-10);

    const active = classifyRelease(NODE_RELEASES[0], fixedNow);
    expect(active.status).toBe("ACTIVE");
    expect(active.isLts).toBe(true);
    expect(active.eolDaysRemaining).toBe(720);

    const eoas = classifyRelease(NODE_RELEASES[1], fixedNow);
    expect(eoas.status).toBe("EOAS");
    expect(eoas.eolDaysRemaining).toBe(355);

    const eol = classifyRelease(NODE_RELEASES[2], fixedNow);
    expect(eol.status).toBe("EOL");
    expect(eol.eolDaysRemaining).toBe(-10);
  });

  it("resolves built-in aliases and cached /v1/products aliases", async () => {
    expect(await resolveProductSlug("node", mockFetcher)).toBe("nodejs");
    expect(await resolveProductSlug("next", mockFetcher)).toBe("nextjs");
    expect(await resolveProductSlug("postgres", mockFetcher)).toBe("postgresql");
    expect(await resolveProductSlug("k8s", mockFetcher)).toBe("kubernetes");
    expect(await resolveProductSlug("alma", mockFetcher)).toBe("almalinux");
  });

  it("checks EOL and searches products via mock upstream", async () => {
    const fixedNow = new Date("2025-05-10T00:00:00Z");
    const res = await checkEol({
      product: "node",
      version: "v20.18.1",
      now: fixedNow,
      fetcher: mockFetcher,
    });
    expect(res.product).toBe("nodejs");
    expect(res.matchedCycle?.cycle).toBe("20");
    expect(res.matchedCycle?.status).toBe("EOAS");
    expect(res.matchedCycle?.latest).toBe("20.19.0");
    expect(res.cycles.every((c) => !c.isEol)).toBe(true);

    const search = await searchProducts({
      query: "alma",
      fetcher: mockFetcher,
    });
    expect(search.matched).toBe(1);
    expect(search.products[0].name).toBe("almalinux");
  });

  it("handles PEP 440 exclusions (!=), arbitrary equality (===), and upper-bound-first compound ranges", () => {
    expect(normalizeVersion("!= 1.0.0, >= 1.2.0")).toEqual({
      normalized: "1.2.0",
      rangeNormalized: true,
    });
    expect(normalizeVersion("!=1.0.0,>=1.2.0")).toEqual({
      normalized: "1.2.0",
      rangeNormalized: true,
    });
    expect(normalizeVersion("!= 3.11.1, ~= 3.11.2, < 3.12")).toEqual({
      normalized: "3.11.2",
      rangeNormalized: true,
    });
    expect(normalizeVersion("< 2.0.0, >= 1.2.0")).toEqual({
      normalized: "1.2.0",
      rangeNormalized: true,
    });
    expect(normalizeVersion("<20.0.0 >=18.0.0")).toEqual({
      normalized: "18.0.0",
      rangeNormalized: true,
    });
    expect(normalizeVersion("=== 1.2.3")).toEqual({
      normalized: "1.2.3",
      rangeNormalized: true,
    });
    expect(normalizeVersion("===1.2.3")).toEqual({
      normalized: "1.2.3",
      rangeNormalized: true,
    });
    expect(normalizeVersion("18.0.0 - 20.0.0")).toEqual({
      normalized: "18.0.0",
      rangeNormalized: true,
    });
    expect(normalizeVersion("!= 1.0.0")).toEqual({
      normalized: "1.0.0",
      rangeNormalized: true,
    });
    expect(normalizeVersion("<=3.12.9, >=3.11.0, ==3.12.9")).toEqual({
      normalized: "3.12.9",
      rangeNormalized: true,
    });
    expect(normalizeVersion("==3.12.*, >=3.12.1")).toEqual({
      normalized: "3.12.1",
      rangeNormalized: true,
    });
    expect(normalizeVersion("==3.12.*, >=3.11.0")).toEqual({
      normalized: "3.12",
      rangeNormalized: true,
    });
    expect(normalizeVersion("==3.*, ==3.12.*, >=3.11.0")).toEqual({
      normalized: "3.12",
      rangeNormalized: true,
    });
    expect(normalizeVersion("==v3.12.*, >=v3.12.1")).toEqual({
      normalized: "3.12.1",
      rangeNormalized: true,
    });
    expect(normalizeVersion("==*, >=1.2.0")).toEqual({
      normalized: "1.2.0",
      rangeNormalized: true,
    });
  });
});
