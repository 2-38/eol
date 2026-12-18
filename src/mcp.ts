import { runAudit } from "./audit.js";
import { checkEol, searchProducts } from "./eol.js";
import {
  formatAuditMarkdown,
  formatEolMarkdown,
  formatProductsMarkdown,
  formatVulnsMarkdown,
} from "./format.js";
import { checkVulns } from "./osv.js";
import {
  getSkillDescriptor,
  SKILL_DESCRIPTION,
  SKILL_MD,
  SKILL_MIME_TYPE,
  SKILL_NAME,
  SKILL_URI,
} from "./skill.js";
import type { AuditItemInput, FetchLike } from "./types.js";

export const SERVER_NAME = "eol.2-38.com";
export const SERVER_VERSION = "1.0.0";
export const MCP_PROTOCOL_VERSION = "2025-06-18";
export const SKILLS_EXTENSION_ID = "io.modelcontextprotocol/skills";
export const SKILLS_TTL_MS = 3_600_000;

export const SERVER_INSTRUCTIONS = `Read ${SKILL_URI} for usage guidance; prefer audit_stack for batch EOL+OSV checks.`;

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: {
    readOnlyHint: true;
    openWorldHint: true;
  };
}

export const MCP_TOOLS: McpToolDefinition[] = [
  {
    name: "check_eol",
    description:
      "Check EOL/LTS/EOAS dates and latest patch via endoflife.date.",
    inputSchema: {
      type: "object",
      properties: {
        product: { type: "string", description: "Slug or alias (e.g. nodejs, python, nextjs)" },
        version: { type: "string", description: "Version or range (e.g. 20.18.1, ^14.2.0)" },
        include_eol: { type: "boolean", default: false },
      },
      required: ["product"],
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "search_products",
    description: "Search ~490 endoflife.date products for exact slugs.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        category: { type: "string" },
        limit: { type: "integer", default: 15 },
      },
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "check_vulns",
    description:
      "Query OSV.dev for package CVEs/GHSAs, severity counts, and fixed versions.",
    inputSchema: {
      type: "object",
      properties: {
        ecosystem: { type: "string", description: "npm, PyPI, Go, crates.io, etc." },
        package: { type: "string" },
        version: { type: "string" },
        limit: { type: "integer", default: 10 },
      },
      required: ["ecosystem", "package"],
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "audit_stack",
    description:
      "Batch-audit up to 20 stack items for EOL status and OSV vulnerabilities.",
    inputSchema: {
      type: "object",
      properties: {
        items: {
          type: "array",
          maxItems: 20,
          items: {
            type: "object",
            properties: {
              product: { type: "string" },
              package: { type: "string" },
              ecosystem: { type: "string" },
              version: { type: "string" },
            },
          },
        },
      },
      required: ["items"],
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
];

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

function ok(id: string | number | null, result: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

function err(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: data !== undefined ? { code, message, data } : { code, message },
  };
}

function toolText(text: string, isError = false) {
  return isError
    ? { isError: true, content: [{ type: "text" as const, text }] }
    : { content: [{ type: "text" as const, text }] };
}

function asOptionalString(v: unknown): string | undefined {
  return typeof v === "string" && v.trim() ? v.trim() : undefined;
}

function asOptionalInt(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return Math.trunc(v);
  if (typeof v === "string" && v.trim() !== "") {
    const n = Number(v);
    if (Number.isFinite(n)) return Math.trunc(n);
  }
  return undefined;
}

async function executeTool(
  name: string,
  args: Record<string, unknown>,
  options?: { fetcher?: FetchLike; now?: Date },
) {
  try {
    switch (name) {
      case "check_eol": {
        const product = asOptionalString(args.product);
        if (!product) {
          return toolText("Error: `product` is required.", true);
        }
        const res = await checkEol({
          product,
          version: asOptionalString(args.version),
          includeEol: Boolean(args.include_eol),
          now: options?.now,
          fetcher: options?.fetcher,
        });
        return toolText(formatEolMarkdown(res));
      }
      case "search_products": {
        const res = await searchProducts({
          query: asOptionalString(args.query),
          category: asOptionalString(args.category),
          limit: asOptionalInt(args.limit) ?? 15,
          fetcher: options?.fetcher,
        });
        return toolText(formatProductsMarkdown(res));
      }
      case "check_vulns": {
        const ecosystem = asOptionalString(args.ecosystem);
        const pkg = asOptionalString(args.package);
        if (!ecosystem || !pkg) {
          return toolText(
            "Error: both `ecosystem` and `package` are required.",
            true,
          );
        }
        const res = await checkVulns({
          ecosystem,
          packageName: pkg,
          version: asOptionalString(args.version),
          limit: asOptionalInt(args.limit) ?? 10,
          fetcher: options?.fetcher,
        });
        return toolText(formatVulnsMarkdown(res));
      }
      case "audit_stack": {
        const items = args.items;
        if (!Array.isArray(items) || items.length === 0) {
          return toolText(
            "Error: `items` must be a non-empty array (max 20).",
            true,
          );
        }
        const res = await runAudit(items as AuditItemInput[], {
          now: options?.now,
          fetcher: options?.fetcher,
        });
        return toolText(formatAuditMarkdown(res));
      }
      default:
        return null;
    }
  } catch (e) {
    const msg = e instanceof Error ? e.message : "Tool execution failed";
    return toolText(`Error: ${msg}`, true);
  }
}

export async function handleJsonRpcMessage(
  req: JsonRpcRequest,
  options?: { fetcher?: FetchLike; now?: Date },
): Promise<JsonRpcResponse | null> {
  if (req?.id != null && typeof req.id !== "string" && typeof req.id !== "number") {
    return err(null, -32600, "Invalid Request: invalid id");
  }
  if (!req || typeof req !== "object" || req.jsonrpc !== "2.0" || typeof req.method !== "string" || !req.method) {
    return err(req?.id ?? null, -32600, "Invalid Request");
  }

  const isNotification = req.id === undefined;
  const id = req.id ?? null;
  const params =
    req.params && typeof req.params === "object"
      ? (req.params as Record<string, unknown>)
      : {};

  // Handle notifications without response body
  if (isNotification && req.method.startsWith("notifications/")) {
    return null;
  }

  switch (req.method) {
    case "initialize": {
      const requestedProtocol = asOptionalString(params.protocolVersion);
      return ok(id, {
        protocolVersion: requestedProtocol || MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: {},
          resources: {},
          extensions: {
            [SKILLS_EXTENSION_ID]: {},
          },
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
        instructions: SERVER_INSTRUCTIONS,
      });
    }

    case "ping":
      return ok(id, {});

    case "server/discover": {
      const skill = await getSkillDescriptor();
      return ok(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
        capabilities: {
          tools: {},
          resources: {},
          extensions: {
            [SKILLS_EXTENSION_ID]: {},
          },
        },
        instructions: SERVER_INSTRUCTIONS,
        tools: MCP_TOOLS,
        skills: [skill],
      });
    }

    case "tools/list":
      return ok(id, { tools: MCP_TOOLS });

    case "tools/call": {
      const name = asOptionalString(params.name);
      if (!name) {
        return err(id, -32602, "Invalid params: `name` is required");
      }
      const args =
        params.arguments && typeof params.arguments === "object"
          ? (params.arguments as Record<string, unknown>)
          : {};
      const result = await executeTool(name, args, options);
      if (result === null) {
        return err(id, -32602, `Unknown tool: ${name}`);
      }
      return ok(id, result);
    }

    case "skills/list": {
      const skill = await getSkillDescriptor();
      return ok(id, {
        resultType: "complete",
        ttlMs: SKILLS_TTL_MS,
        cacheScope: "public",
        skills: [skill],
      });
    }

    case "skills/get": {
      const name = asOptionalString(params.name);
      const uri = asOptionalString(params.uri);
      if (
        (name && name === SKILL_NAME) ||
        (uri && uri === SKILL_URI)
      ) {
        const descriptor = await getSkillDescriptor();
        return ok(id, {
          resultType: "complete",
          skill: {
            ...descriptor,
            content: SKILL_MD,
          },
        });
      }
      return err(id, -32002, `Skill not found: ${name ?? uri ?? "(missing)"}`);
    }

    case "resources/list":
      return ok(id, {
        resources: [
          {
            uri: SKILL_URI,
            name: SKILL_NAME,
            title: "eol.2-38.com MCP Skill",
            description: SKILL_DESCRIPTION,
            mimeType: SKILL_MIME_TYPE,
          },
        ],
      });

    case "resources/read": {
      const uri = asOptionalString(params.uri);
      if (uri === SKILL_URI) {
        return ok(id, {
          contents: [
            {
              uri: SKILL_URI,
              mimeType: SKILL_MIME_TYPE,
              text: SKILL_MD,
            },
          ],
        });
      }
      return err(id, -32002, `Resource not found: ${uri ?? "(missing)"}`);
    }

    default:
      if (isNotification) return null;
      return err(id, -32601, `Method not found: ${req.method}`);
  }
}

export async function handleMcpPost(
  request: Request,
  options?: { fetcher?: FetchLike; now?: Date },
): Promise<Response> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
  };

  let payload: unknown;
  try {
    payload = await request.json();
  } catch {
    return new Response(
      JSON.stringify(err(null, -32700, "Parse error: invalid JSON")),
      { status: 400, headers },
    );
  }

  if (Array.isArray(payload)) {
    if (payload.length === 0) {
      return new Response(
        JSON.stringify(err(null, -32600, "Invalid Request: empty batch")),
        { status: 400, headers },
      );
    }
    const responses = (
      await Promise.all(
        payload.map((msg) =>
          handleJsonRpcMessage(msg as JsonRpcRequest, options),
        ),
      )
    ).filter((r): r is JsonRpcResponse => r !== null);

    if (responses.length === 0) {
      return new Response(null, { status: 202, headers });
    }
    return new Response(JSON.stringify(responses), { status: 200, headers });
  }

  const response = await handleJsonRpcMessage(
    payload as JsonRpcRequest,
    options,
  );
  if (response === null) {
    return new Response(null, { status: 202, headers });
  }
  return new Response(JSON.stringify(response), { status: 200, headers });
}
