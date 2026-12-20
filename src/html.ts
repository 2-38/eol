export const AI_INSTALL_PROMPT = `以下の読み取り専用 MCP サーバー（eol.2-38.com）を設定して、利用可能にしてください。

- Name: eol
- Endpoint: https://eol.2-38.com/mcp
- Transport: Streamable HTTP（認証不要・読み取り専用）
- Skill (SEP-2640): skill://eol-mcp/SKILL.md / https://eol.2-38.com/skill.md
- 用途: endoflife.date（ランタイム・FW・OSのEOL/LTS期限）と OSV.dev（npm/PyPI/Go/crates.io等のCVE/GHSA脆弱性・修正バージョン）を一括診断

設定後、現在のリポジトリのランタイム・主要パッケージを audit_stack で1回診断し、EOL や CRITICAL/HIGH の脆弱性と推奨アップグレード先を簡潔に報告してください。`;

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderDocsHtml(): string {
  return `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>eol.2-38.com — EOL &amp; OSV 脆弱性診断 API / MCP</title>
  <meta name="description" content="endoflife.date と OSV.dev を統合した、認証不要・トークン効率重視の REST API ＆ SEP-2640 対応 Read-Only MCP サーバー" />
  <style>
    :root {
      color-scheme: light dark;
      --bg: #ffffff;
      --fg: #111827;
      --muted: #4b5563;
      --card: #f9fafb;
      --border: #e5e7eb;
      --accent: #2563eb;
      --accent-soft: #eff6ff;
      --code-bg: #111827;
      --code-fg: #f3f4f6;
      --ok: #059669;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b0f19;
        --fg: #f3f4f6;
        --muted: #9ca3af;
        --card: #131a2a;
        --border: #1f2937;
        --accent: #60a5fa;
        --accent-soft: #172554;
        --code-bg: #070a12;
        --code-fg: #e5e7eb;
        --ok: #34d399;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Hiragino Sans", "Noto Sans JP", sans-serif;
      background: var(--bg);
      color: var(--fg);
      line-height: 1.65;
    }
    main {
      max-width: 900px;
      margin: 0 auto;
      padding: 2.5rem 1.25rem 4rem;
    }
    header { margin-bottom: 2rem; }
    .badge-row { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 0.75rem; }
    .badge {
      font-size: 0.78rem;
      font-weight: 600;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      background: var(--accent-soft);
      color: var(--accent);
      border: 1px solid var(--border);
    }
    h1 { font-size: 2rem; margin: 0 0 0.5rem; letter-spacing: -0.02em; }
    h2 {
      font-size: 1.25rem;
      margin: 2.25rem 0 0.75rem;
      padding-bottom: 0.35rem;
      border-bottom: 1px solid var(--border);
    }
    h3 { font-size: 1rem; margin: 1.25rem 0 0.4rem; }
    p { margin: 0.5rem 0; color: var(--muted); }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0.85rem;
      margin: 1.25rem 0;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem;
    }
    .card strong { display: block; margin-bottom: 0.25rem; color: var(--fg); }
    .code-wrap { position: relative; margin: 0.6rem 0 1rem; }
    pre {
      margin: 0;
      padding: 0.9rem 1rem;
      border-radius: 8px;
      background: var(--code-bg);
      color: var(--code-fg);
      overflow-x: auto;
      font-size: 0.86rem;
      line-height: 1.5;
      border: 1px solid var(--border);
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.88em;
    }
    p code, li code, td code {
      background: var(--card);
      border: 1px solid var(--border);
      padding: 0.1rem 0.35rem;
      border-radius: 5px;
      color: var(--fg);
    }
    button.copy {
      position: absolute;
      top: 0.45rem;
      right: 0.45rem;
      font-size: 0.75rem;
      padding: 0.25rem 0.55rem;
      border-radius: 6px;
      border: 1px solid #374151;
      background: #1f2937;
      color: #f9fafb;
      cursor: pointer;
    }
    button.copy:hover { background: #374151; }
    table {
      width: 100%;
      border-collapse: collapse;
      margin: 0.75rem 0 1.25rem;
      font-size: 0.92rem;
    }
    th, td {
      text-align: left;
      padding: 0.55rem 0.7rem;
      border-bottom: 1px solid var(--border);
    }
    th { color: var(--fg); background: var(--card); }
    td { color: var(--muted); }
    footer {
      margin-top: 3rem;
      padding-top: 1.25rem;
      border-top: 1px solid var(--border);
      font-size: 0.86rem;
      color: var(--muted);
    }
  </style>
</head>
<body>
  <main>
    <header>
      <div class="badge-row">
        <span class="badge">Streamable HTTP MCP</span>
        <span class="badge">SEP-2640 Skills over MCP</span>
        <span class="badge">認証不要・Read-Only</span>
        <span class="badge">Cloudflare Workers</span>
      </div>
      <h1>eol.2-38.com</h1>
      <p>
        <strong>endoflife.date</strong>（ランタイム・フレームワーク・OS のサポート/EOL期限）と
        <strong>OSV.dev</strong>（パッケージの既知 CVE/GHSA 脆弱性＆修正バージョン）を統合した、
        AI エージェント向け・トークン効率重視の API ＆ Read-Only MCP サーバーです。
      </p>
    </header>

    <section class="grid">
      <div class="card">
        <strong>MCP Endpoint</strong>
        <code>https://eol.2-38.com/mcp</code>
      </div>
      <div class="card">
        <strong>MCP Discovery</strong>
        <a href="/.well-known/mcp.json"><code>/.well-known/mcp.json</code></a>
      </div>
      <div class="card">
        <strong>Agent Skill (SEP-2640)</strong>
        <a href="/skill.md"><code>/skill.md</code></a> / <code>skill://eol-mcp/SKILL.md</code>
      </div>
      <div class="card">
        <strong>GitHub</strong>
        <a href="https://github.com/kandotrun/eol" rel="noopener"><code>kandotrun/eol</code></a>
      </div>
    </section>

    <section>
      <h2>MCP クライアントへの導入</h2>

      <h3>Claude Code</h3>
      <div class="code-wrap">
        <button class="copy" onclick="copyCode(this)">コピー</button>
        <pre><code>claude mcp add --transport http eol https://eol.2-38.com/mcp</code></pre>
      </div>

      <h3>OpenAI Codex CLI</h3>
      <div class="code-wrap">
        <button class="copy" onclick="copyCode(this)">コピー</button>
        <pre><code>codex mcp add eol --url https://eol.2-38.com/mcp</code></pre>
      </div>

      <h3>Gemini CLI</h3>
      <div class="code-wrap">
        <button class="copy" onclick="copyCode(this)">コピー</button>
        <pre><code>gemini mcp add --transport http eol https://eol.2-38.com/mcp</code></pre>
      </div>

      <h3>Orca / 汎用 Streamable HTTP 設定（JSON）</h3>
      <div class="code-wrap">
        <button class="copy" onclick="copyCode(this)">コピー</button>
        <pre><code>{
  "mcpServers": {
    "eol": {
      "type": "http",
      "url": "https://eol.2-38.com/mcp"
    }
  }
}</code></pre>
      </div>
    </section>

    <section>
      <h2>Skills over MCP (SEP-2640)</h2>
      <p>
        本サーバーは公式 <code>io.modelcontextprotocol/skills</code> 拡張（<code>server/discover</code>,
        <code>skills/list</code>, <code>skills/get</code>, <code>resources/list</code>, <code>resources/read</code>）に対応しており、
        対応クライアントは <code>skill://eol-mcp/SKILL.md</code> と SHA-256 ダイジェストを自動取得できます。
      </p>
      <div class="code-wrap">
        <button class="copy" onclick="copyCode(this)">コピー</button>
        <pre><code># Skills CLI でローカル導入
npx skills add kandotrun/eol

# または Markdown を直接取得
curl -sS https://eol.2-38.com/skill.md</code></pre>
      </div>
    </section>

    <section>
      <h2>AIエージェントにそのまま貼る導入プロンプト</h2>
      <p>Claude Code / Codex / Gemini CLI / Orca などのチャット欄にそのまま貼り付けて導入できます。</p>
      <div class="code-wrap">
        <button class="copy" onclick="copyCode(this)">コピー</button>
        <pre><code>${escapeHtml(AI_INSTALL_PROMPT)}</code></pre>
      </div>
    </section>

    <section>
      <h2>提供 MCP ツール（全 4 種・Read-Only）</h2>
      <table>
        <thead>
          <tr><th>Tool</th><th>概要</th></tr>
        </thead>
        <tbody>
          <tr><td><code>check_eol</code></td><td>製品・バージョンの EOL/EOAS/LTS 状態、残日数、最新パッチを確認（エイリアス・semver範囲を自動正規化）</td></tr>
          <tr><td><code>search_products</code></td><td>endoflife.date が追跡する約 490 製品から正確なスラッグを検索</td></tr>
          <tr><td><code>check_vulns</code></td><td>OSV.dev から既知 CVE/GHSA、深刻度内訳、最短修正バージョン（<code>fixed</code>）を取得</td></tr>
          <tr><td><code>audit_stack</code></td><td>最大 20 件のランタイム＆パッケージを一括診断（EOL + 脆弱性サマリ）</td></tr>
        </tbody>
      </table>
    </section>

    <section>
      <h2>REST API 例（curl）</h2>
      <div class="code-wrap">
        <button class="copy" onclick="copyCode(this)">コピー</button>
        <pre><code># 製品検索
curl -sS "https://eol.2-38.com/v1/products?q=postgres&amp;limit=10"

# Node.js のサポート状況（JSON / Markdown）
curl -sS "https://eol.2-38.com/v1/eol/nodejs"
curl -sS "https://eol.2-38.com/v1/eol/node/v20.18.1?format=md"

# OSV.dev 脆弱性確認（scoped パッケージは query 形式にも対応）
curl -sS "https://eol.2-38.com/v1/vulns/npm/next?version=%5E14.2.0"
curl -sS "https://eol.2-38.com/v1/vulns?ecosystem=npm&amp;package=@hono/node-server&amp;version=1.12.0"

# 技術スタック一括診断（最大20件、?format=md で Markdown 出力）
curl -sS -X POST "https://eol.2-38.com/v1/audit?format=md" \\
  -H "Content-Type: application/json" \\
  -d '{"items":[{"product":"nodejs","version":"v20.18.1"},{"product":"python","version":"3.11.9"},{"product":"nextjs","package":"next","ecosystem":"npm","version":"^14.2.0"}]}'</code></pre>
      </div>
    </section>

    <footer>
      <p>
        Data Sources &amp; Attribution:
        <a href="https://endoflife.date/" rel="noopener">endoflife.date</a> (API v1) &middot;
        <a href="https://osv.dev/" rel="noopener">OSV.dev</a> (Google Open Source Vulnerabilities API v1) &middot;
        <a href="/health">Health</a> &middot;
        <a href="/?format=json">API Directory (JSON)</a>
      </p>
        <p>Feedback / 要望・不具合報告: <a href="https://kan.2-38.com/feedback" target="_blank" rel="noopener noreferrer">kan.2-38.com/feedback</a>（AI エージェントは <a href="https://kan.2-38.com/SKILL.md" target="_blank" rel="noopener noreferrer">SKILL.md</a> / <code>https://kan.2-38.com/mcp</code>）</p>
  </footer>
  </main>
  <script>
    function copyCode(btn) {
      const code = btn.parentElement.querySelector('pre code').innerText;
      navigator.clipboard.writeText(code).then(() => {
        const orig = btn.textContent;
        btn.textContent = 'コピー済み';
        setTimeout(() => { btn.textContent = orig; }, 1500);
      });
    }
  </script>
</body>
</html>`;
}
