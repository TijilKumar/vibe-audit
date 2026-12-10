<div align="center">

<img src="./assets/banner.svg" alt="vibe-audit animated security banner" width="100%" />

<br />

<a href="https://git.io/typing-svg">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=18&pause=1000&color=22D3EE&center=true&vCenter=true&width=720&lines=npx+%40tijilkk%2Fvibe-audit+%E2%86%92+Scan+leaked+keys%2C+headers%2C+open+APIs+%26+.env+in+15ms;npx+%40tijilkk%2Fvibe-audit+--ai+%E2%86%92+Deep+Gemini+AI+review+with+zero+API+key+setup;Zero+runtime+dependencies+%C2%B7+SARIF+v2.1.0+%C2%B7+GitHub+Action+ready" alt="Typing SVG" />
</a>

<p>
  <img src="https://img.shields.io/badge/dependencies-0-34d399?style=for-the-badge" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/node-%3E%3D18.17.0-22d3ee?style=for-the-badge&logo=node.js&logoColor=white" alt="Node.js >= 18.17.0" />
  <img src="https://img.shields.io/badge/SARIF-2.1.0-a78bfa?style=for-the-badge" alt="SARIF 2.1.0" />
  <img src="https://img.shields.io/badge/Gemini_AI-Integrated-f59e0b?style=for-the-badge&logo=google-gemini&logoColor=white" alt="Gemini AI Integrated" />
  <img src="https://img.shields.io/badge/license-MIT-64748b?style=for-the-badge" alt="MIT License" />
</p>

</div>

---

## Live Terminal Preview

<div align="center">
  <img src="./assets/demo-terminal.svg" alt="vibe-audit animated terminal output" width="100%" />
</div>

---

## Why `vibe-audit`?

AI coding assistants ship features fast—and often ship production footguns right alongside them:

1. **Leaked API keys & Supabase `service_role` tokens** inside `src/`, `dist/`, or `NEXT_PUBLIC_*` / `VITE_*` client env vars.
2. **Missing HTTP security headers** (`CSP`, `HSTS`, `X-Frame-Options`, `nosniff`) or wildcard CORS (`*`) in `vercel.json` / `next.config.*`.
3. **Open `/api/*` routes** lacking authentication, webhook HMAC verification, or CSRF/Origin checks.
4. **Dangerously exposed `.env` files or source maps** tracked in Git, missing from `.gitignore`, or shipped into `dist/` / `public/`.
5. **Logic vulnerabilities** (IDOR/BOLA, SQLi, SSRF, XSS, unsafe `eval`) caught by **Gemini AI (`--ai`)**.

`vibe-audit` runs instantly with **0 runtime npm dependencies**, **no config files required**, and **built-in SARIF & GitHub Action support**.

---

## Quick Start (All Essential Commands)

### 1. Instant Static Scan (Zero Config, Offline, ~15ms)
```bash
# Scan the current directory
npx @tijilkk/vibe-audit

# Scan a specific project folder
npx @tijilkk/vibe-audit ./my-nextjs-app

# Initialize .vibeauditrc.json & .vibeauditignore
npx @tijilkk/vibe-audit --init
```

### 2. Auto-Fix Safe Issues (`--fix`) & Git Pre-Commit Mode (`--staged`)
```bash
# Automatically fix .gitignore (.env*), vercel.json security headers, and next.config sourcemaps
npx @tijilkk/vibe-audit --fix

# Preview fixes without modifying files
npx @tijilkk/vibe-audit --dry-run

# Scan ONLY git-staged files (ultra-fast pre-commit hook)
npx @tijilkk/vibe-audit --staged --fail-on high

# Watch mode: live re-scan on every file save
npx @tijilkk/vibe-audit --watch
```

### 3. Deep AI + Static Audit (`--ai`)
```bash
# Zero-config AI scan (uses hosted Cloudflare proxy — no API key required!)
npx @tijilkk/vibe-audit --ai

# AI scan on a specific project with custom file limit
npx @tijilkk/vibe-audit ./my-app --ai --ai-max-files 20

# Direct mode using your own Google Gemini API key (recommended for private/enterprise repos)
GEMINI_API_KEY="your-gemini-key" npx @tijilkk/vibe-audit --ai

# Or pass key / model / custom proxy explicitly
npx @tijilkk/vibe-audit --ai --ai-key "your-gemini-key" --ai-model gemini-flash-lite-latest
npx @tijilkk/vibe-audit --ai --ai-proxy "https://your-worker.workers.dev"
```

### 4. CI/CD, Severity Thresholds & Output Formats
```bash
# Fail CI on medium or higher findings (default fail threshold is 'high')
npx @tijilkk/vibe-audit --fail-on medium

# Never exit with error code 1 (report-only mode)
npx @tijilkk/vibe-audit --fail-on none

# Only display high & critical findings
npx @tijilkk/vibe-audit --severity high

# Export clean JSON, HTML dashboard, Markdown PR summary, or SARIF v2.1.0
npx @tijilkk/vibe-audit --format json --output audit-report.json
npx @tijilkk/vibe-audit --format html --output audit-report.html
npx @tijilkk/vibe-audit --format markdown --output audit-summary.md
npx @tijilkk/vibe-audit --format sarif --output vibe-audit.sarif
```

### 5. Filtering Rules, Paths & Terminal Output
```bash
# Run only specific rule(s)
npx @tijilkk/vibe-audit --rule leaked-secrets
npx @tijilkk/vibe-audit --rule leaked-secrets,unprotected-api-routes

# Exclude specific rule(s)
npx @tijilkk/vibe-audit --exclude-rule missing-security-headers

# Ignore extra paths or globs
npx @tijilkk/vibe-audit --ignore "examples/**" --ignore "legacy/*"

# Compact terminal output or plain text without ANSI colors
npx @tijilkk/vibe-audit --quiet --no-color

# Inspect all available rules, CLI version, or help
npx @tijilkk/vibe-audit --list-rules
npx @tijilkk/vibe-audit --version
npx @tijilkk/vibe-audit --help
```

---

## How `npx @tijilkk/vibe-audit` Works Under the Hood

```mermaid
flowchart LR
    A["1. Walk Files<br/>(src/, app/, dist/, public/, .env*, configs)"] --> B["2. Static Rules Engine<br/>(4 deterministic rules)"]
    B --> C["3. Secret Redaction<br/>(Mask tokens before logs / AI)"]
    C --> D{"--ai enabled?"}
    D -- Yes --> E["4. Gemini AI Deep Review<br/>(Prioritized API/auth files)"]
    D -- No --> F["5. Suppress & Score<br/>(.vibeauditignore + inline + 0-100)"]
    E --> F
    F --> G["6. Output & Exit Code<br/>(Pretty / JSON / SARIF)"]
```

1. **Smart File Discovery**: Walks your project while skipping heavy vendor folders (`node_modules`, `.git`, `.next/cache`), **explicitly keeping** `dist/`, `build/`, `out/`, `public/`, `.env*`, and config files so production leaks are caught before deploy.
2. **JWT & Context-Aware Detection**: Decodes JWT payloads in `src/` and `dist/` so public Supabase `anon` keys are **not** falsely flagged, while `service_role` / `supabase_admin` tokens trigger an immediate **CRITICAL** alert.
3. **Zero Re-Leak Guarantee**: Every detected secret is masked (`eyJhbGci...k9sQ`) before printing to your terminal, writing SARIF/JSON reports, or sending source files to Gemini AI.
4. **Prioritized AI Triage**: In `--ai` mode, `vibe-audit` skips `dist/` and tests, prioritizes `api/`, `route.ts`, `middleware`, `auth`, `webhook`, and `db` files, passes existing static findings so Gemini doesn't duplicate them, and validates returned file paths to prevent hallucinated findings.
5. **Security Score (`0–100`)**: Starts at `100` and deducts weighted penalties per finding (`critical: -25`, `high: -15`, `medium: -7`, `low: -3`, `info: 0`).

---

## Complete CLI Reference

| Flag | Alias | Description | Default |
| :--- | :---: | :--- | :--- |
| `[path]` | — | Target directory to scan | `.` |
| `--format <type>` | `-f` | Output format: `pretty`, `json`, `sarif`, `html`, or `markdown` | `pretty` |
| `--severity <level>` | `-s` | Minimum severity to display: `critical`, `high`, `medium`, `low`, `info` | `info` |
| `--fail-on <level>` | — | Exit `1` when findings `>= level` (`critical`, `high`, `medium`, `low`, `none`) | `high` |
| `--fix` | — | Auto-fix safe misconfigs (`.gitignore`, `vercel.json` headers, `next.config` sourcemaps) | `false` |
| `--dry-run` | — | Preview `--fix` changes without writing to disk | `false` |
| `--init` | — | Create starter `.vibeauditrc.json` and `.vibeauditignore` | `false` |
| `--staged` | — | Scan only git-staged files (pre-commit hook mode) | `false` |
| `--changed` | — | Scan only git-modified/untracked files | `false` |
| `--watch` | — | Watch project files and re-scan automatically on save | `false` |
| `--rule <id>` | `-r` | Run only specified rule ID(s) (repeatable or comma-separated) | all |
| `--exclude-rule <id>` | `-x` | Skip specified rule ID(s) (repeatable or comma-separated) | none |
| `--ignore <glob>` | `-i` | Additional ignore glob pattern (repeatable) | none |
| `--output <file>` | `-o` | Write formatted report to a file in addition to stdout | stdout only |
| `--ai` | — | Enable Gemini AI deep source code review | `false` |
| `--ai-all` | — | Scan 100% of eligible source files via Gemini AI batches | `false` |
| `--ai-model <model>` | — | Gemini model name | `gemini-flash-lite-latest` |
| `--ai-max-files <n>` | — | Max prioritized source files sent to Gemini (`0` = all, up to `500`) | `100` |
| `--ai-proxy <url>` | — | Custom AI proxy URL (keeps `GEMINI_API_KEY` server-side) | built-in proxy |
| `--ai-key <key>` | — | Direct Google Gemini API key (or set `GEMINI_API_KEY` / `GOOGLE_API_KEY`) | — |
| `--quiet` | `-q` | Compact terminal output (hides Why/Fix blocks & banner) | `false` |
| `--no-color` | — | Disable ANSI terminal colors (also respects `NO_COLOR`) | auto TTY |
| `--list-rules` | — | Print all built-in rules and exit | — |
| `--version` | `-v` | Print CLI version and exit | — |
| `--help` | `-h` | Show usage help and exit | — |

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Scan completed with no findings at or above `--fail-on` threshold |
| `1` | One or more findings met or exceeded `--fail-on` severity |
| `2` | Invalid CLI arguments, missing directory, or AI network/config error |

---

## Built-in Security Rules

| Rule ID | Severity | CWEs | What It Detects |
| :--- | :---: | :--- | :--- |
| `leaked-secrets` | `critical` | `CWE-798`, `CWE-321`, `CWE-200` | Supabase `service_role` JWTs (ignores `anon`), `sb_secret_`, OpenAI (`sk-proj-`), Anthropic (`sk-ant-`), Stripe (`sk_live_`, `whsec_`), AWS (`AKIA`), GitHub (`ghp_`, `github_pat_`), Slack, Resend, PEM private keys, DB URLs with passwords, and `NEXT_PUBLIC_*` / `VITE_*` / `PUBLIC_*` secret env leaks in `src/` & `dist/` |
| `missing-security-headers` | `medium` / `high` | `CWE-693`, `CWE-1021`, `CWE-942` | Missing `X-Content-Type-Options`, `X-Frame-Options` (or CSP `frame-ancestors`), `Strict-Transport-Security`, `Referrer-Policy`, `Content-Security-Policy`, `poweredByHeader: false`, and wildcard `Access-Control-Allow-Origin: *` in `vercel.json` & `next.config.*` |
| `unprotected-api-routes` | `high` / `medium` | `CWE-306`, `CWE-345`, `CWE-352` | Next.js App/Pages Router, SvelteKit, & `/api/*` handlers missing auth checks, unverified `/api/webhook*` endpoints, and cookie-authenticated `POST`/`PUT`/`PATCH`/`DELETE` handlers lacking `Origin` / CSRF protection |
| `exposed-env-and-sourcemaps` | `critical` / `high` | `CWE-538`, `CWE-312`, `CWE-540` | `.env*` files inside `public/` / `dist/` / `build/`, `.env*` tracked by Git, `.env*` missing from `.gitignore`, `.js.map` / `.css.map` in build/public dirs, `productionBrowserSourceMaps: true`, and non-hidden bundler sourcemaps |
| `supabase-rls-and-sql-risks` | `critical` / `high` | `CWE-284`, `CWE-89` | Supabase/Postgres `CREATE TABLE` without `ENABLE ROW LEVEL SECURITY`, permissive `USING (true)` policies, `$queryRawUnsafe`, and `.query()` SQL interpolation |
| `dangerous-code-execution` | `critical` / `high` | `CWE-78`, `CWE-79`, `CWE-95`, `CWE-295`, `CWE-601` | Shell injection (`exec`/`execSync`), `eval()` / `new Function()`, unsanitized `dangerouslySetInnerHTML`, disabled TLS verification, and Open Redirects |
| `insecure-cookies-and-cors` | `high` / `medium` | `CWE-614`, `CWE-942` | Auth/session cookies missing `httpOnly`/`secure`/`sameSite` and dynamic CORS `Origin` reflection |
| `ai-prompt-injection-risks` | `high` / `medium` | `CWE-77`, `CWE-770` | User input interpolated into LLM `system` prompts and `/api/chat` / `/api/ai` endpoints missing rate limits or `maxTokens` caps |
| `gemini-ai-review` | `opt-in` | dynamic | IDOR/BOLA, SQL/NoSQL & command injection, SSRF, XSS (`dangerouslySetInnerHTML`), open redirects, insecure session logic, and unsafe `eval` via `--ai` |

---

## GitHub Action + SARIF Code Scanning

Add `.github/workflows/vibe-audit.yml` to your repository to fail vulnerable PRs, publish a Markdown Security Summary, and upload alerts to the GitHub **Security → Code scanning** tab:

```yaml
name: vibe-audit Security Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  security:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - name: Run vibe-audit
        uses: TijilKumar/vibe-audit@v0.2.2
        with:
          path: '.'
          severity: 'info'
          fail-on: 'high'
          sarif-file: 'vibe-audit.sarif'
          # Optional: enable Gemini AI deep review in CI
          # ai: 'true'
          # gemini-api-key: ${{ secrets.GEMINI_API_KEY }}

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vibe-audit.sarif
```

---

## Suppressing False Positives

- **Inline (current line or line below)**:
  ```ts
  // vibe-audit-ignore leaked-secrets
  const testFixture = "...";

  // Ignore all rules on the next line:
  // vibe-audit-ignore
  ```
- **Project-wide**: add a `.vibeauditignore` file at the project root using standard glob patterns:
  ```gitignore
  fixtures/**
  legacy/*.js
  ```

---

## Self-Hosting Your Own Gemini Proxy

Never hardcode a `GEMINI_API_KEY` inside an open-source CLI or npm package. `vibe-audit` includes a ready-to-deploy Cloudflare Worker in [`proxy/gemini-proxy-worker.js`](./proxy/gemini-proxy-worker.js) with an explicit `ALLOWED_MODELS` allowlist and retry/fallback handling:

```bash
# 1. Deploy Worker
npx wrangler deploy proxy/gemini-proxy-worker.js --name vibe-audit-ai-proxy --compatibility-date 2026-01-01

# 2. Store your Gemini API key strictly on Cloudflare's server
npx wrangler secret put GEMINI_API_KEY --name vibe-audit-ai-proxy

# 3. Point CLI users to your proxy
VIBE_AUDIT_AI_PROXY_URL="https://your-worker.workers.dev" npx @tijilkk/vibe-audit --ai
```

---

## Daily Rule Challenge (Contributing)

`vibe-audit` is designed for **1 new security rule + 1 unit test every day**:

```bash
# Scaffold src/rules/<id>.js and tests/rules/<id>.test.js
npm run new-rule insecure-cookies

# Register in src/rules/index.js, implement, and verify:
npm test
npm run audit:self
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for guidelines.

## License

[MIT](./LICENSE)
