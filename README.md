# eol (`eol.2-38.com`)

**endoflife.date**（ランタイム・フレームワーク・OS のサポート/EOL 期限）と **OSV.dev**（パッケージの既知 CVE/GHSA 脆弱性＆修正バージョン）を統合した、認証不要・トークン効率重視の REST API ＆ **SEP-2640 (`Skills over MCP`)** 対応 Read-Only MCP サーバー（Cloudflare Workers + Hono + TypeScript）です。

- **Web Docs / API**: `https://eol.2-38.com`
- **MCP Endpoint (Streamable HTTP)**: `https://eol.2-38.com/mcp`
- **MCP Discovery**: `https://eol.2-38.com/.well-known/mcp.json`
- **Agent Skill (SEP-2640)**: `https://eol.2-38.com/skill.md` / `skill://eol-mcp/SKILL.md`

---

## MCP クライアントへの導入

### Claude Code
```bash
claude mcp add --transport http eol https://eol.2-38.com/mcp
```

### OpenAI Codex CLI
```bash
codex mcp add eol --url https://eol.2-38.com/mcp
```

### Gemini CLI
```bash
gemini mcp add --transport http eol https://eol.2-38.com/mcp
```

### Orca / 汎用 Streamable HTTP 設定（JSON）
```json
{
  "mcpServers": {
    "eol": {
      "type": "http",
      "url": "https://eol.2-38.com/mcp"
    }
  }
}
```

---

## Skills over MCP (SEP-2640)

`eol.2-38.com/mcp` は公式 `io.modelcontextprotocol/skills` 拡張（`server/discover`, `skills/list`, `skills/get`, `resources/list`, `resources/read`）に準拠しており、SHA-256 ダイジェスト付きで [`skills/eol-mcp/SKILL.md`](./skills/eol-mcp/SKILL.md) を配信します。

```bash
# Skills CLI でローカル導入
npx skills add kandotrun/eol

# または Markdown を直接取得
curl -sS https://eol.2-38.com/skill.md
```

---

## AIエージェントにそのまま貼る導入プロンプト

```text
以下の読み取り専用 MCP サーバー（eol.2-38.com）を設定して、利用可能にしてください。

- Name: eol
- Endpoint: https://eol.2-38.com/mcp
- Transport: Streamable HTTP（認証不要・読み取り専用）
- Skill (SEP-2640): skill://eol-mcp/SKILL.md / https://eol.2-38.com/skill.md
- 用途: endoflife.date（ランタイム・FW・OSのEOL/LTS期限）と OSV.dev（npm/PyPI/Go/crates.io等のCVE/GHSA脆弱性・修正バージョン）を一括診断

設定後、現在のリポジトリのランタイム・主要パッケージを audit_stack で1回診断し、EOL や CRITICAL/HIGH の脆弱性と推奨アップグレード先を簡潔に報告してください。
```

---

## 提供 MCP ツール（全 4 種・Read-Only）

| ツール | 説明 |
| --- | --- |
| `check_eol` | ランタイム/FW/OS の EOL・EOAS・LTS 状態、残日数、最新パッチを確認（エイリアス＆semver範囲を自動正規化） |
| `search_products` | `endoflife.date` 追跡の約 490 製品から正確なスラッグを検索 |
| `check_vulns` | `OSV.dev` から CVE/GHSA、深刻度内訳、最短修正バージョン（`fixed`）を取得（長大な `details` や `versions` 配列は除外） |
| `audit_stack` | 最大 20 件のランタイム・パッケージを一括診断（EOL + 脆弱性サマリをコンパクト Markdown で返却） |

---

## REST API 例（curl）

```bash
# 製品検索
curl -sS "https://eol.2-38.com/v1/products?q=postgres&limit=10"

# 製品のサポート状況（JSON / Markdown）
curl -sS "https://eol.2-38.com/v1/eol/nodejs"
curl -sS "https://eol.2-38.com/v1/eol/node/v20.18.1?format=md"

# OSV.dev 脆弱性照会（scoped npm パッケージはクエリ/パス両対応）
curl -sS "https://eol.2-38.com/v1/vulns/npm/next?version=%5E14.2.0"
curl -sS "https://eol.2-38.com/v1/vulns?ecosystem=npm&package=@hono/node-server&version=1.12.0"

# 一括診断（最大 20 件、?format=md または Accept: text/markdown で Markdown 出力）
curl -sS -X POST "https://eol.2-38.com/v1/audit?format=md" \
  -H "Content-Type: application/json" \
  -d '{"items":[{"product":"nodejs","version":"v20.18.1"},{"product":"python","version":"3.11.9"},{"product":"nextjs","package":"next","ecosystem":"npm","version":"^14.2.0"}]}'
```

---

## 開発・検証

```bash
npm ci
npm run typecheck
npm test
npx wrangler deploy --dry-run
```

---

## Feedback / 要望・不具合報告

不具合報告や機能要望は、人間・AI エージェントのどちらからでも統一窓口へ送れます（個人情報や API キーなどの秘密情報は含めないでください）。

- 仕様・Web 案内: https://kan.2-38.com/feedback
- AI エージェント向けスキル: https://kan.2-38.com/SKILL.md
- 公開 MCP: `https://kan.2-38.com/mcp`（`get_feedback_challenge` → `submit_feedback`、`project: "kandotrun/eol"`）

## Data Sources & Attribution

- [endoflife.date](https://endoflife.date/) (API v1) — ソフトウェア製品の公式サポート・EOL データ
- [OSV.dev](https://osv.dev/) (Google Open Source Vulnerabilities API v1) — オープンソースパッケージの脆弱性データベース
