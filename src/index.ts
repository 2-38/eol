import { Hono } from "hono";
import { cors } from "hono/cors";
import { MAX_AUDIT_ITEMS, runAudit } from "./audit.js";
import { checkEol, ENDOFLIFE_API_BASE, searchProducts } from "./eol.js";
import {
  formatAuditMarkdown,
  formatEolMarkdown,
  formatProductsMarkdown,
  formatVulnsMarkdown,
} from "./format.js";
import { renderDocsHtml } from "./html.js";
import {
  handleMcpPost,
  MCP_TOOLS,
  SERVER_NAME,
  SERVER_VERSION,
  SKILLS_EXTENSION_ID,
} from "./mcp.js";
import { checkVulns, OSV_API_BASE } from "./osv.js";
import { SKILL_MD, SKILL_NAME, SKILL_URI, SKILL_URL } from "./skill.js";
import type { AuditItemInput, FetchLike } from "./types.js";

export interface AppOptions {
  fetcher?: FetchLike;
  now?: () => Date;
}

function wantsMarkdown(req: Request, rawParam?: string): boolean {
  if (rawParam && rawParam.endsWith(".md")) return true;
  const url = new URL(req.url);
  const fmt = url.searchParams.get("format")?.toLowerCase();
  if (fmt === "md" || fmt === "markdown") return true;
  const accept = req.headers.get("accept")?.toLowerCase() ?? "";
  return accept.includes("text/markdown");
}

function wantsJson(req: Request): boolean {
  const url = new URL(req.url);
  if (url.searchParams.get("format")?.toLowerCase() === "json") return true;
  const accept = req.headers.get("accept")?.toLowerCase() ?? "";
  return (
    accept.includes("application/json") && !accept.includes("text/html")
  );
}

function stripMdSuffix(value: string): string {
  return value.endsWith(".md") ? value.slice(0, -3) : value;
}

function parseIntParam(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number(raw);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

export function createApp(options?: AppOptions) {
  const app = new Hono();
  const fetcher = options?.fetcher;
  const getNow = options?.now ?? (() => new Date());

  app.use(
    "*",
    cors({
      origin: "*",
      allowMethods: ["GET", "POST", "HEAD", "OPTIONS", "DELETE"],
      allowHeaders: [
        "Content-Type",
        "Accept",
        "Mcp-Session-Id",
        "MCP-Protocol-Version",
      ],
      exposeHeaders: ["Mcp-Session-Id", "MCP-Protocol-Version"],
    }),
  );

  // Root: Japanese HTML docs or JSON API directory
  app.get("/", (c) => {
    if (wantsJson(c.req.raw)) {
      return c.json({
        service: SERVER_NAME,
        version: SERVER_VERSION,
        description:
          "Token-efficient EOL (endoflife.date) & OSV.dev vulnerability API and SEP-2640 compliant read-only MCP server.",
        endpoints: {
          mcp: "https://eol.2-38.com/mcp",
          mcpDiscovery: "https://eol.2-38.com/.well-known/mcp.json",
          skill: SKILL_URL,
          health: "https://eol.2-38.com/health",
          products: "https://eol.2-38.com/v1/products",
          eol: "https://eol.2-38.com/v1/eol/{product}",
          eolVersion: "https://eol.2-38.com/v1/eol/{product}/{version}",
          vulns: "https://eol.2-38.com/v1/vulns/{ecosystem}/{package}",
          vulnsQuery:
            "https://eol.2-38.com/v1/vulns?ecosystem={ecosystem}&package={package}&version={version}",
          audit: "https://eol.2-38.com/v1/audit",
        },
        upstreams: [ENDOFLIFE_API_BASE, OSV_API_BASE],
        repository: "https://github.com/kandotrun/eol",
        feedback: {
          url: "https://kan.2-38.com/feedback",
          skillUrl: "https://kan.2-38.com/SKILL.md",
          mcpEndpoint: "https://kan.2-38.com/mcp",
          project: "kandotrun/eol",
        },
      });
    }
    return c.html(renderDocsHtml());
  });

  // Health
  app.get("/health", (c) => {
    return c.json({
      ok: true,
      service: SERVER_NAME,
      upstreams: [ENDOFLIFE_API_BASE, OSV_API_BASE],
    });
  });

  // Skill Markdown (exact bytes)
  const serveSkill = () =>
    new Response(SKILL_MD, {
      status: 200,
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
      },
    });
  app.get("/skill.md", serveSkill);
  app.get("/SKILL.md", serveSkill);

  // MCP Discovery
  app.get("/.well-known/mcp.json", (c) => {
    return c.json({
      name: SERVER_NAME,
      version: SERVER_VERSION,
      endpoint: "https://eol.2-38.com/mcp",
      transport: "streamable-http",
      auth: "none",
      readOnly: true,
      extensions: [SKILLS_EXTENSION_ID],
      skills: [
        {
          name: SKILL_NAME,
          uri: SKILL_URI,
          url: SKILL_URL,
        },
      ],
      repository: "https://github.com/kandotrun/eol",
      tools: MCP_TOOLS.map((t) => ({
        name: t.name,
        description: t.description,
      })),
    });
  });

  // Streamable HTTP MCP Endpoint
  app.post("/mcp", async (c) => {
    return handleMcpPost(c.req.raw, { fetcher, now: getNow() });
  });

  app.get("/mcp", (c) => {
    return c.json(
      {
        name: SERVER_NAME,
        transport: "streamable-http",
        message: "Send JSON-RPC 2.0 POST requests to /mcp",
        discovery: "https://eol.2-38.com/.well-known/mcp.json",
        skill: SKILL_URL,
      },
      200,
    );
  });

  app.delete("/mcp", () => new Response(null, { status: 204 }));

  // REST: Search products
  app.get("/v1/products", async (c) => {
    try {
      const res = await searchProducts({
        query: c.req.query("q") ?? c.req.query("query"),
        category: c.req.query("category"),
        tag: c.req.query("tag"),
        limit: parseIntParam(c.req.query("limit"), 20),
        fetcher,
      });
      if (wantsMarkdown(c.req.raw)) {
        return c.text(formatProductsMarkdown(res), 200, {
          "Content-Type": "text/markdown; charset=utf-8",
        });
      }
      return c.json(res);
    } catch (e) {
      return c.json(
        { error: e instanceof Error ? e.message : "Failed to search products" },
        502,
      );
    }
  });

  // REST: EOL by product
  app.get("/v1/eol/:product", async (c) => {
    const rawProduct = c.req.param("product");
    const md = wantsMarkdown(c.req.raw, rawProduct);
    const product = stripMdSuffix(rawProduct);
    const includeEol = c.req.query("all") === "true";
    const limit = parseIntParam(c.req.query("limit"), 10);

    try {
      const res = await checkEol({
        product,
        includeEol,
        limit,
        now: getNow(),
        fetcher,
      });
      if (md) {
        return c.text(formatEolMarkdown(res), 200, {
          "Content-Type": "text/markdown; charset=utf-8",
        });
      }
      return c.json(res);
    } catch (e) {
      const status =
        (e as Error & { status?: number }).status === 404 ? 404 : 502;
      return c.json(
        { error: e instanceof Error ? e.message : "EOL lookup failed" },
        status,
      );
    }
  });

  // REST: EOL by product + version
  app.get("/v1/eol/:product/:version", async (c) => {
    const product = c.req.param("product");
    const rawVersion = c.req.param("version");
    const md = wantsMarkdown(c.req.raw, rawVersion);
    const version = stripMdSuffix(rawVersion);
    const includeEol = c.req.query("all") === "true";
    const limit = parseIntParam(c.req.query("limit"), 10);

    try {
      const res = await checkEol({
        product,
        version,
        includeEol,
        limit,
        now: getNow(),
        fetcher,
      });
      if (md) {
        return c.text(formatEolMarkdown(res), 200, {
          "Content-Type": "text/markdown; charset=utf-8",
        });
      }
      return c.json(res);
    } catch (e) {
      const status =
        (e as Error & { status?: number }).status === 404 ? 404 : 502;
      return c.json(
        { error: e instanceof Error ? e.message : "EOL lookup failed" },
        status,
      );
    }
  });

  // REST: Vulnerabilities via query params (ideal for scoped packages like @scope/pkg)
  app.get("/v1/vulns", async (c) => {
    const ecosystem = c.req.query("ecosystem")?.trim();
    const pkg = c.req.query("package")?.trim();
    if (!ecosystem || !pkg) {
      return c.json(
        {
          error:
            "Query parameters `ecosystem` and `package` are required (e.g. /v1/vulns?ecosystem=npm&package=@hono/node-server&version=1.12.0)",
        },
        400,
      );
    }
    const version = c.req.query("version")?.trim();
    const limit = parseIntParam(c.req.query("limit"), 10);
    try {
      const res = await checkVulns({
        ecosystem,
        packageName: pkg,
        version,
        limit,
        fetcher,
      });
      if (wantsMarkdown(c.req.raw)) {
        return c.text(formatVulnsMarkdown(res), 200, {
          "Content-Type": "text/markdown; charset=utf-8",
        });
      }
      return c.json(res);
    } catch (e) {
      return c.json(
        { error: e instanceof Error ? e.message : "OSV query failed" },
        502,
      );
    }
  });

  // REST: Vulnerabilities via path params (supports normal, scoped @scope/pkg, and multi-segment Go module paths)
  app.get("/v1/vulns/:ecosystem/*", async (c) => {
    const ecosystem = c.req.param("ecosystem");
    const pathname = new URL(c.req.url).pathname;
    const prefix = `/v1/vulns/${encodeURIComponent(ecosystem)}/`;
    const rawPrefix = `/v1/vulns/${ecosystem}/`;
    let pathPkg = pathname.startsWith(rawPrefix)
      ? pathname.slice(rawPrefix.length)
      : pathname.startsWith(prefix)
        ? pathname.slice(prefix.length)
        : "";
    const queryPkg = c.req.query("package")?.trim();
    const rawPkg = queryPkg || pathPkg;
    if (!rawPkg) {
      return c.json({ error: "Package name is required" }, 400);
    }
    const md = wantsMarkdown(c.req.raw, rawPkg);
    let decodedPkg: string;
    if (queryPkg) {
      decodedPkg = queryPkg;
    } else {
      try {
        decodedPkg = decodeURIComponent(pathPkg);
      } catch {
        return c.json({ error: "Invalid percent-encoding in package name" }, 400);
      }
    }
    const pkg = stripMdSuffix(decodedPkg).trim();
    if (!pkg) {
      return c.json({ error: "Package name is required" }, 400);
    }
    const version = c.req.query("version")?.trim();
    const limit = parseIntParam(c.req.query("limit"), 10);

    try {
      const res = await checkVulns({
        ecosystem,
        packageName: pkg,
        version,
        limit,
        fetcher,
      });
      if (md) {
        return c.text(formatVulnsMarkdown(res), 200, {
          "Content-Type": "text/markdown; charset=utf-8",
        });
      }
      return c.json(res);
    } catch (e) {
      return c.json(
        { error: e instanceof Error ? e.message : "OSV query failed" },
        502,
      );
    }
  });

  // REST: Batch Audit
  app.post("/v1/audit", async (c) => {
    let body: { items?: unknown };
    try {
      body = (await c.req.json()) as { items?: unknown };
    } catch {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    if (!Array.isArray(body?.items) || body.items.length === 0) {
      return c.json(
        { error: `Body must contain non-empty "items" array (max ${MAX_AUDIT_ITEMS})` },
        400,
      );
    }
    if (body.items.length > MAX_AUDIT_ITEMS) {
      return c.json(
        { error: `Maximum ${MAX_AUDIT_ITEMS} items allowed per audit request` },
        400,
      );
    }

    try {
      const res = await runAudit(body.items as AuditItemInput[], {
        now: getNow(),
        fetcher,
      });
      if (wantsMarkdown(c.req.raw)) {
        return c.text(formatAuditMarkdown(res), 200, {
          "Content-Type": "text/markdown; charset=utf-8",
        });
      }
      return c.json(res);
    } catch (e) {
      return c.json(
        { error: e instanceof Error ? e.message : "Audit failed" },
        500,
      );
    }
  });

  app.notFound((c) => {
    return c.json({ error: "Not found", docs: "https://eol.2-38.com/" }, 404);
  });

  return app;
}

export const app = createApp();

export default {
  fetch: app.fetch,
};
