import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/index.js";
import { MCP_TOOLS, SKILLS_EXTENSION_ID } from "../src/mcp.js";
import { SKILL_MD, SKILL_NAME, SKILL_URI } from "../src/skill.js";
import type { FetchLike } from "../src/types.js";

const FIXED_NOW = new Date("2026-06-01T00:00:00Z");

const mockFetcher: FetchLike = async (input, init) => {
  const url = String(input);
  if (url.endsWith("/products")) {
    return new Response(
      JSON.stringify({
        total: 2,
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
            name: "nextjs",
            aliases: ["next-js"],
            label: "Next.js",
            category: "framework",
            tags: ["javascript-runtime"],
            uri: "https://endoflife.date/api/v1/products/nextjs",
          },
        ],
      }),
      { status: 200 },
    );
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
          links: { html: "https://endoflife.date/nodejs" },
          releases: [
            {
              name: "22",
              label: "22 (LTS)",
              isLts: true,
              isEoas: true,
              eoasFrom: "2025-10-21",
              isEol: false,
              eolFrom: "2027-04-30",
              isMaintained: true,
              latest: { name: "22.23.4", date: "2026-05-15" },
            },
            {
              name: "20",
              label: "20 (LTS)",
              isLts: true,
              isEoas: true,
              eoasFrom: "2024-10-22",
              isEol: true,
              eolFrom: "2026-04-30",
              isMaintained: false,
              latest: { name: "20.20.0", date: "2026-04-20" },
            },
          ],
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
          links: { html: "https://endoflife.date/nextjs" },
          releases: [
            {
              name: "15",
              label: "15",
              isLts: false,
              isEoas: false,
              isEol: false,
              eolFrom: "2026-10-21",
              isMaintained: true,
              latest: { name: "15.5.28", date: "2026-05-01" },
            },
            {
              name: "14",
              label: "14",
              isLts: false,
              isEoas: true,
              isEol: true,
              eolFrom: "2025-10-26",
              isMaintained: false,
              latest: { name: "14.2.30", date: "2025-10-20" },
            },
          ],
        },
      }),
      { status: 200 },
    );
  }
  if (url.endsWith("/v1/query")) {
    const body = JSON.parse(String(init?.body)) as {
      package: { name: string; ecosystem: string };
      version?: string;
    };
    if (body.package.name === "hono") {
      return new Response(
        JSON.stringify({
          vulns: [
            {
              id: "GHSA-hono-early",
              summary: "First HIGH advisory in hono",
              aliases: ["CVE-2026-22818"],
              modified: "2026-05-10T00:00:00Z",
              database_specific: { severity: "HIGH" },
              affected: [
                {
                  package: { name: "hono", ecosystem: "npm" },
                  ranges: [
                    {
                      type: "SEMVER",
                      events: [{ introduced: "0" }, { fixed: "4.11.4" }],
                    },
                  ],
                },
              ],
            },
            {
              id: "GHSA-hono-later",
              summary: "Second HIGH advisory requiring newer patch",
              aliases: ["CVE-2026-54290"],
              modified: "2026-05-01T00:00:00Z",
              database_specific: { severity: "HIGH" },
              affected: [
                {
                  package: { name: "hono", ecosystem: "npm" },
                  ranges: [
                    {
                      type: "SEMVER",
                      events: [{ introduced: "0" }, { fixed: "4.12.25" }],
                    },
                  ],
                },
              ],
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (body.package.name === "next" || body.package.name === "@hono/node-server") {
      return new Response(
        JSON.stringify({
          vulns: [
            {
              id: "GHSA-test-9999",
              summary: `Sample critical issue in ${body.package.name}`,
              details: "LONG_PROSE_MUST_NOT_APPEAR",
              aliases: ["CVE-2026-12345"],
              modified: "2026-05-01T00:00:00Z",
              database_specific: { severity: "CRITICAL" },
              affected: [
                {
                  package: {
                    name: body.package.name,
                    ecosystem: body.package.ecosystem,
                  },
                  ranges: [
                    {
                      type: "SEMVER",
                      events: [{ introduced: "0" }, { fixed: "15.5.28" }],
                    },
                  ],
                },
              ],
            },
          ],
        }),
        { status: 200 },
      );
    }
    return new Response(JSON.stringify({ vulns: [] }), { status: 200 });
  }
  return new Response("Not Found", { status: 404 });
};

const app = createApp({ fetcher: mockFetcher, now: () => FIXED_NOW });

describe("SKILL.md byte-for-byte sync & SEP-2640", () => {
  it("keeps skills/eol-mcp/SKILL.md byte-for-byte identical to src/skill.ts and /skill.md", async () => {
    const diskBytes = readFileSync(
      resolve(process.cwd(), "skills/eol-mcp/SKILL.md"),
      "utf8",
    );
    expect(SKILL_MD).toBe(diskBytes);

    const resLower = await app.request("/skill.md");
    expect(resLower.status).toBe(200);
    expect(resLower.headers.get("content-type")).toBe(
      "text/markdown; charset=utf-8",
    );
    expect(await resLower.text()).toBe(diskBytes);

    const resUpper = await app.request("/SKILL.md");
    expect(resUpper.status).toBe(200);
    expect(await resUpper.text()).toBe(diskBytes);
  });

  it("computes exact SHA-256 digest and UTF-8 byteLength for skills/list & skills/get", async () => {
    const expectedBytes = Buffer.from(SKILL_MD, "utf8");
    const expectedDigest = `sha256:${createHash("sha256").update(expectedBytes).digest("hex")}`;

    const listRes = await app.request("/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "skills/list" }),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      result: {
        resultType: string;
        ttlMs: number;
        cacheScope: string;
        skills: Array<{
          name: string;
          uri: string;
          digest: string;
          byteLength: number;
        }>;
      };
    };
    expect(listJson.result.resultType).toBe("complete");
    expect(listJson.result.ttlMs).toBeGreaterThan(0);
    expect(listJson.result.cacheScope).toBe("public");
    expect(listJson.result.skills[0].name).toBe(SKILL_NAME);
    expect(listJson.result.skills[0].uri).toBe(SKILL_URI);
    expect(listJson.result.skills[0].digest).toBe(expectedDigest);
    expect(listJson.result.skills[0].byteLength).toBe(expectedBytes.byteLength);

    const getRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "skills/get",
        params: { name: SKILL_NAME },
      }),
    });
    const getJson = (await getRes.json()) as {
      result: { resultType: string; skill: { content: string; digest: string } };
    };
    expect(getJson.result.resultType).toBe("complete");
    expect(getJson.result.skill.content).toBe(SKILL_MD);
    expect(getJson.result.skill.digest).toBe(expectedDigest);

    const missingSkill = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "skills/get",
        params: { name: "nonexistent" },
      }),
    });
    const missingJson = (await missingSkill.json()) as { error: { code: number } };
    expect(missingJson.error.code).toBe(-32002);
  });

  it("supports resources/list, resources/read, server/discover, and initialize extension", async () => {
    const initRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-06-18" },
      }),
    });
    const initJson = (await initRes.json()) as {
      result: {
        capabilities: { extensions: Record<string, unknown> };
        instructions: string;
      };
    };
    expect(initJson.result.capabilities.extensions).toHaveProperty(
      SKILLS_EXTENSION_ID,
    );
    expect(initJson.result.instructions).toContain(SKILL_URI);
    expect(initJson.result.instructions.split("\n")).toHaveLength(1);

    const notifRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    expect(notifRes.status).toBe(202);

    const discoverRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "server/discover" }),
    });
    const discoverJson = (await discoverRes.json()) as {
      result: { skills: unknown[]; tools: unknown[] };
    };
    expect(discoverJson.result.skills).toHaveLength(1);
    expect(discoverJson.result.tools).toHaveLength(4);

    const resList = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "resources/list" }),
    });
    const resListJson = (await resList.json()) as {
      result: { resources: Array<{ uri: string }> };
    };
    expect(resListJson.result.resources[0].uri).toBe(SKILL_URI);

    const resRead = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "resources/read",
        params: { uri: SKILL_URI },
      }),
    });
    const resReadJson = (await resRead.json()) as {
      result: { contents: Array<{ text: string }> };
    };
    expect(resReadJson.result.contents[0].text).toBe(SKILL_MD);

    const resMissing = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "resources/read",
        params: { uri: "skill://unknown/SKILL.md" },
      }),
    });
    const resMissingJson = (await resMissing.json()) as {
      error: { code: number };
    };
    expect(resMissingJson.error.code).toBe(-32002);
  });
});

describe("MCP tools/list budget and tool execution", () => {
  it("keeps tools/list JSON length <= 1,800 chars with 4 read-only tools", async () => {
    const res = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    const json = (await res.json()) as { result: { tools: typeof MCP_TOOLS } };
    expect(json.result.tools).toHaveLength(4);
    for (const tool of json.result.tools) {
      expect(tool.annotations.readOnlyHint).toBe(true);
      expect(tool.annotations.openWorldHint).toBe(true);
    }
    const serialized = JSON.stringify(json.result);
    expect(serialized.length).toBeLessThanOrEqual(1800);
  });

  it("executes all 4 MCP tools returning compact Markdown without structuredContent", async () => {
    const callTool = async (name: string, args: Record<string, unknown>) => {
      const res = await app.request("/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: args },
        }),
      });
      expect(res.status).toBe(200);
      const json = (await res.json()) as {
        result: {
          content: Array<{ type: string; text: string }>;
          structuredContent?: unknown;
          isError?: boolean;
        };
      };
      expect(json.result.structuredContent).toBeUndefined();
      expect(json.result.isError).toBeUndefined();
      expect(json.result.content).toHaveLength(1);
      expect(json.result.content[0].type).toBe("text");
      return json.result.content[0].text;
    };

    const eolMd = await callTool("check_eol", { product: "node", version: "20.18.1" });
    expect(eolMd).toContain("Node.js");
    expect(eolMd).toContain("**EOL**");
    expect(eolMd).toContain("32d ago");

    const searchMd = await callTool("search_products", { query: "next" });
    expect(searchMd).toContain("`nextjs`");

    const vulnsMd = await callTool("check_vulns", {
      ecosystem: "npm",
      package: "@hono/node-server",
      version: "^1.12.0",
    });
    expect(vulnsMd).toContain("@hono/node-server@1.12.0");
    expect(vulnsMd).toContain("CRITICAL: 1");
    expect(vulnsMd).toContain("Recommended safe version: `15.5.28`");
    expect(vulnsMd).toContain("`15.5.28`");
    expect(vulnsMd).not.toContain("LONG_PROSE_MUST_NOT_APPEAR");

    const honoVulnsMd = await callTool("check_vulns", {
      ecosystem: "npm",
      package: "hono",
      version: "4.6.0",
    });
    expect(honoVulnsMd).toContain("Recommended safe version: `4.12.25`");

    const auditMd = await callTool("audit_stack", {
      items: [
        { product: "nodejs", version: "v20.18.1" },
        { product: "nextjs", package: "next", ecosystem: "npm", version: "^14.2.0" },
        { package: "@hono/node-server", ecosystem: "npm", version: "1.12.0" },
        { package: "hono", ecosystem: "npm", version: "4.6.0" },
      ],
    });
    expect(auditMd).toContain("EOL: **2**");
    expect(auditMd).toContain("Vulnerable items: **3**");
    expect(auditMd).toContain("| Safe Fix |");
    expect(auditMd).toContain("base version only: `14.2.0`");
    expect(auditMd).not.toContain("| Top Fix |");
    expect(auditMd).toContain("| npm:hono | `4.6.0` | - | - | - | **2** (HIGH: 2) | `4.12.25` |");
    expect(auditMd).toContain("@hono/node-server");
    expect(auditMd).toContain("Critical / High Advisories");
  });
});

describe("REST API endpoints & discovery", () => {
  it("serves HTML docs on /, JSON directory on Accept: application/json, health, and discovery", async () => {
    const htmlRes = await app.request("/");
    expect(htmlRes.status).toBe(200);
    const html = await htmlRes.text();
    expect(html).toContain("eol.2-38.com");
    expect(html).toContain("SEP-2640");
    expect(html).toContain("npx skills add kandotrun/eol");
    expect(html).toContain("AIエージェントにそのまま貼る導入プロンプト");
    expect(html).toContain("endoflife.date");
    expect(html).toContain("OSV.dev");

    const jsonRoot = await app.request("/", {
      headers: { Accept: "application/json" },
    });
    expect(jsonRoot.status).toBe(200);
    const rootData = (await jsonRoot.json()) as { endpoints: { mcp: string } };
    expect(rootData.endpoints.mcp).toBe("https://eol.2-38.com/mcp");

    const health = await app.request("/health");
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({
      ok: true,
      service: "eol.2-38.com",
      upstreams: [
        "https://endoflife.date/api/v1",
        "https://api.osv.dev/v1",
      ],
    });

    const discovery = await app.request("/.well-known/mcp.json");
    expect(discovery.status).toBe(200);
    const discJson = (await discovery.json()) as {
      endpoint: string;
      transport: string;
      auth: string;
      readOnly: boolean;
      extensions: string[];
      skills: Array<{ name: string; uri: string; url: string }>;
      tools: unknown[];
    };
    expect(discJson.endpoint).toBe("https://eol.2-38.com/mcp");
    expect(discJson.transport).toBe("streamable-http");
    expect(discJson.auth).toBe("none");
    expect(discJson.readOnly).toBe(true);
    expect(discJson.extensions).toContain(SKILLS_EXTENSION_ID);
    expect(discJson.skills[0].url).toBe("https://eol.2-38.com/skill.md");
    expect(discJson.tools).toHaveLength(4);
  });

  it("handles REST endpoints for products, eol, vulns (normal + scoped), and batch audit", async () => {
    const prods = await app.request("/v1/products?q=node");
    expect(prods.status).toBe(200);
    expect((await prods.json() as { matched: number }).matched).toBe(1);

    const eolJson = await app.request("/v1/eol/nodejs/22.10.0");
    expect(eolJson.status).toBe(200);
    const eolData = (await eolJson.json()) as {
      matchedCycle: { cycle: string; status: string };
    };
    expect(eolData.matchedCycle.cycle).toBe("22");
    expect(eolData.matchedCycle.status).toBe("EOAS");

    const eolMd = await app.request("/v1/eol/nodejs.md");
    expect(eolMd.status).toBe(200);
    expect(eolMd.headers.get("content-type")).toContain("text/markdown");
    expect(await eolMd.text()).toContain("# Node.js");

    const eolAcceptMd = await app.request("/v1/eol/nodejs", {
      headers: { Accept: "text/markdown" },
    });
    expect(eolAcceptMd.headers.get("content-type")).toContain("text/markdown");

    const vulnsPath = await app.request("/v1/vulns/npm/next?version=%5E14.2.0");
    expect(vulnsPath.status).toBe(200);
    expect(
      (await vulnsPath.json()) as {
        total: number;
        safeFix: string | null;
        unfixedCount: number;
      },
    ).toMatchObject({ total: 1, safeFix: "15.5.28", unfixedCount: 0 });

    const honoAuditJson = await app.request("/v1/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        items: [{ package: "hono", ecosystem: "npm", version: "4.6.0" }],
      }),
    });
    expect(honoAuditJson.status).toBe(200);
    const honoAuditData = (await honoAuditJson.json()) as {
      items: Array<{
        vulns?: { safeFix: string | null; unfixedCount: number; total: number };
      }>;
    };
    expect(honoAuditData.items[0].vulns).toMatchObject({
      total: 2,
      safeFix: "4.12.25",
      unfixedCount: 0,
    });

    const vulnsScopedQuery = await app.request(
      "/v1/vulns?ecosystem=npm&package=@hono/node-server&version=1.12.0",
    );
    expect(vulnsScopedQuery.status).toBe(200);
    expect(
      (await vulnsScopedQuery.json() as { package: string; total: number }),
    ).toMatchObject({ package: "@hono/node-server", total: 1 });

    const vulnsScopedPath = await app.request(
      "/v1/vulns/npm/@hono/node-server?version=1.12.0",
    );
    expect(vulnsScopedPath.status).toBe(200);
    expect(
      (await vulnsScopedPath.json() as { package: string; total: number }),
    ).toMatchObject({ package: "@hono/node-server", total: 1 });

    const auditMd = await app.request("/v1/audit?format=md", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        items: [
          { product: "node", version: "20.18.1" },
          { package: "@hono/node-server", ecosystem: "npm", version: "1.12.0" },
        ],
      }),
    });
    expect(auditMd.status).toBe(200);
    expect(auditMd.headers.get("content-type")).toContain("text/markdown");
    expect(await auditMd.text()).toContain("# Stack EOL & OSV Audit");

    const tooMany = await app.request("/v1/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        items: Array.from({ length: 21 }, () => ({ product: "nodejs" })),
      }),
    });
    expect(tooMany.status).toBe(400);

    // CORS preflight
    const preflight = await app.request("/mcp", {
      method: "OPTIONS",
      headers: {
        Origin: "https://example.com",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "Content-Type, Mcp-Session-Id, MCP-Protocol-Version",
      },
    });
    expect(preflight.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("returns 400 on malformed percent-encoding and does not double-decode query package", async () => {
    const malformed = await app.request("/v1/vulns/npm/%E0%A4%A");
    expect(malformed.status).toBe(400);
    const malformedBody = (await malformed.json()) as { error: string };
    expect(malformedBody.error).toContain("Invalid");

    const literalPercent = await app.request("/v1/vulns/npm/placeholder?package=foo%25bar");
    expect(literalPercent.status).toBe(200);
    const literalBody = (await literalPercent.json()) as { package: string; total: number };
    expect(literalBody.package).toBe("foo%bar");
    expect(literalBody.total).toBe(0);
  });

  it("isolates malformed audit items and non-string fields without crashing POST /v1/audit or MCP audit_stack", async () => {
    const mixedItems = [
      null,
      "nodejs",
      { product: 123 },
      { product: "nodejs", version: 20 },
      { product: "nodejs", package: "hono" },
      { product: "nodejs", version: "20.18.1" },
    ];

    const jsonRes = await app.request("/v1/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ items: mixedItems }),
    });
    expect(jsonRes.status).toBe(200);
    const body = (await jsonRes.json()) as {
      total: number;
      summary: { eolCount: number };
      items: Array<{
        eol?: { product: string; status: string };
        vulns?: { error?: string };
        error?: string;
      }>;
    };
    expect(body.total).toBe(6);
    expect(body.items[0]?.error).toBeTruthy();
    expect(body.items[1]?.error).toBeTruthy();
    expect(body.items[2]?.error).toMatch(/product/i);
    expect(body.items[3]?.error).toMatch(/version/i);
    expect(body.items[4]?.eol?.product).toBe("nodejs");
    expect(body.items[4]?.error).toMatch(/ecosystem/i);
    expect(body.items[5]?.eol).toMatchObject({ product: "nodejs", status: "EOL" });
    expect(body.summary.eolCount).toBe(1);

    const mdRes = await app.request("/v1/audit?format=md", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ items: mixedItems }),
    });
    expect(mdRes.status).toBe(200);
    const md = await mdRes.text();
    expect(md).toContain("# Stack EOL & OSV Audit");
    expect(md).toContain("`20.18.1`");

    const mcpRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 99,
        method: "tools/call",
        params: { name: "audit_stack", arguments: { items: mixedItems } },
      }),
    });
    expect(mcpRes.status).toBe(200);
    const mcpJson = (await mcpRes.json()) as {
      result: { isError?: boolean; content: Array<{ text: string }> };
    };
    expect(mcpJson.result.isError).toBeUndefined();
    expect(mcpJson.result.content[0].text).toContain("`20.18.1`");
  });
});
