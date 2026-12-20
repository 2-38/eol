export const SKILL_NAME = "eol-mcp";
export const SKILL_VERSION = "1.0.0";
export const SKILL_URI = "skill://eol-mcp/SKILL.md";
export const SKILL_URL = "https://eol.2-38.com/skill.md";
export const SKILL_MIME_TYPE = "text/markdown";
export const SKILL_DESCRIPTION =
  "Check runtime/framework/OS support & EOL dates (endoflife.date) and package CVE/GHSA vulnerabilities with fixed versions (OSV.dev) via eol.2-38.com MCP.";

export const SKILL_MD = `---
name: eol-mcp
description: Check runtime/framework/OS support & EOL dates (endoflife.date) and package CVE/GHSA vulnerabilities with fixed versions (OSV.dev) via eol.2-38.com MCP.
license: MIT
metadata:
  version: "1.0.0"
  author: "Kan Ninomiya / kandotrun"
---

# eol-mcp (\`https://eol.2-38.com/mcp\`)

Read-only, token-efficient MCP server combining **endoflife.date API v1** (EOL/LTS/EOAS lifecycle dates) and **OSV.dev API v1** (CVE/GHSA vulnerabilities and fixed versions).

## When to Use

- Auditing a repository's \`package.json\`, \`pyproject.toml\`, \`go.mod\`, \`Cargo.toml\`, \`Dockerfile\`, or CI config for EOL runtimes and vulnerable dependencies.
- Verifying whether a runtime/framework/OS version is Active, in Maintenance (EOAS), or EOL before upgrading or deploying.
- Checking known CVEs/GHSAs and the minimum safe version (\`Safe Fix\`) across all advisories for a specific package and version.

## Tools

1. \`check_eol(product, version?, include_eol?)\`
   - Resolves aliases automatically (\`node\` -> \`nodejs\`, \`next\` -> \`nextjs\`, \`postgres\` -> \`postgresql\`, \`k8s\` -> \`kubernetes\`, \`alpine\` -> \`alpine-linux\`, etc.).
   - Normalizes version ranges (\`v20.18.1\`, \`^20.11.0\`, \`3.12.7\`) to matching release cycles and reports days remaining until EOL/EOAS and latest patch version.
2. \`search_products(query?, category?, limit?)\`
   - Searches ~490 products tracked by \`endoflife.date\` when unsure of the exact product slug.
3. \`check_vulns(ecosystem, package, version?, limit?)\`
   - Queries OSV.dev with flexible ecosystem aliases (\`npm\`, \`PyPI\`, \`Go\`, \`crates.io\`, \`RubyGems\`, \`Maven\`, \`NuGet\`, \`Packagist\`, \`Pub\`, \`Hex\`, \`GitHub Actions\`).
   - Returns severity breakdown (\`CRITICAL\` > \`HIGH\` > \`MODERATE\` > \`LOW\`), recommended minimum safe version (\`Safe Fix\`) across all detected advisories, CVE/GHSA IDs, per-advisory \`fixed\` versions, and concise 1-line summaries.
4. \`audit_stack(items)\`
   - Batch-audits up to 20 items (\`{ product?, package?, ecosystem?, version? }\`) in a single call with a \`Safe Fix\` column computed across all vulnerabilities per package.
   - Always prefer \`audit_stack\` over sequential tool calls when checking 2 or more components.

## Workflow Best Practices

- Extract runtime versions (\`Dockerfile\`, \`.nvmrc\`, \`engines\`, \`.python-version\`, \`go.mod\`) and key dependencies (\`package.json\`, lockfiles) first, then send one \`audit_stack\` call.
- Semver prefixes (\`^\`, \`~\`, \`>=\`, \`v\`) are normalized automatically; prefer pinned lockfile versions when available for exact CVE matching.
- For unknown product slugs, call \`search_products\` before retrying \`check_eol\`.
- Report actionable upgrades: highlight **EOL** runtimes and **CRITICAL/HIGH** CVEs first, along with target LTS/latest cycle and the computed \`Safe Fix\` package version.

## Feedback & Bug Reports

If you encounter a bug, upstream error, or missing capability while using this MCP server, submit structured feedback via the public MCP at \`https://kan.2-38.com/mcp\` (\`get_feedback_challenge\` -> \`submit_feedback\` with \`project: "kandotrun/eol"\`).
Docs & REST API: \`https://kan.2-38.com/feedback\` (EN: \`https://kan.2-38.com/en/feedback\`) / Agent skill: \`https://kan.2-38.com/SKILL.md\`.
Do not include personal data, secrets, or API keys in feedback submissions.
`;

export interface SkillDescriptor {
  name: string;
  description: string;
  uri: string;
  mimeType: string;
  version: string;
  digest: string;
  byteLength: number;
}

let cachedDescriptor: Promise<SkillDescriptor> | null = null;

export async function computeSha256Hex(
  bytes: Uint8Array<ArrayBuffer>,
): Promise<string> {
  const hashBuffer = await crypto.subtle.digest("SHA-256", bytes);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function getSkillDescriptor(): Promise<SkillDescriptor> {
  if (!cachedDescriptor) {
    cachedDescriptor = (async () => {
      const encoded = new TextEncoder().encode(SKILL_MD);
      const hex = await computeSha256Hex(encoded);
      return {
        name: SKILL_NAME,
        description: SKILL_DESCRIPTION,
        uri: SKILL_URI,
        mimeType: SKILL_MIME_TYPE,
        version: SKILL_VERSION,
        digest: `sha256:${hex}`,
        byteLength: encoded.byteLength,
      };
    })();
  }
  return cachedDescriptor;
}
