import path from 'node:path';
import { redactSecret } from '../core/redact.js';
import { parseSeverity } from '../core/types.js';

export const DEFAULT_GEMINI_MODEL = 'gemini-flash-lite-latest';
const GEMINI_API_BASE = 'https://generativelanguage.googleapis.com/v1beta/models';

/**
 * Optional public proxy URL for zero-config `--ai` mode (keeps your GEMINI_API_KEY
 * strictly server-side in Cloudflare Workers / Vercel Edge, never in the npm package).
 */
export const DEFAULT_AI_PROXY_URL = 'https://vibe-audit-ai-proxy.kumartijil71.workers.dev';

const AI_RULE_ID = 'gemini-ai-review';
const AI_RULE_NAME = 'Gemini AI Deep Security Review';

const SOURCE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts|svelte|vue|astro|py|go|rb|php)$/i;
const SKIP_AI_PATH_RE = /(?:^|\/)(?:dist|build|out|\.next|public|tests?|__tests__|fixtures?)\/|\.(?:test|spec|min|d)\.[tj]sx?$/i;

const PRIORITY_PATH_RE = /(?:api\/|_handlers\/|route\.[tj]s|middleware|auth|session|login|webhook|admin|action|server|db|prisma|supabase|upload|checkout|payment)/i;

const SECRET_SCRUB_PATTERNS = [
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /\bsb_secret_[A-Za-z0-9_-]{20,}\b/g,
  /\bsk-(?:proj|svcacct|admin|ant-api\d{2})-[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:sk_live|rk_live|whsec)_[A-Za-z0-9]{16,}\b/g,
  /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END [^-]+-----/g,
];

const RETRYABLE_HTTP = new Set([429, 500, 502, 503, 504]);
const BATCH_FILE_SIZE = 10;
const BATCH_CHAR_BUDGET = 75_000;
const MAX_CONCURRENT_BATCHES = 3;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Scrub obvious secret literals before sending source code to an external LLM.
 * @param {string} content
 * @returns {string}
 */
export function scrubSecretsForAi(content) {
  let out = content;
  for (const re of SECRET_SCRUB_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, (m) => `[REDACTED:${redactSecret(m)}]`);
  }
  return out;
}

/**
 * Select and prioritize source files for Gemini AI review (skipping dist/, tests, .d.ts, lockfiles).
 * Pass maxFiles = 0 (or Infinity) to include all eligible source files.
 * @param {import('../core/types.js').ScanContext} ctx
 * @param {number} [maxFiles]
 * @param {number} [maxCharsPerFile]
 * @returns {{ files: Array<{ file: string, content: string }>, totalEligible: number }}
 */
export function selectFilesForAiReview(ctx, maxFiles = 100, maxCharsPerFile = 10000) {
  const candidates = ctx.files.filter((relPath) => {
    const base = path.posix.basename(relPath);
    if (/^\.env/i.test(base)) return false;
    if (SKIP_AI_PATH_RE.test(relPath)) return false;
    return SOURCE_EXT_RE.test(base);
  });

  candidates.sort((a, b) => {
    const aPrio = PRIORITY_PATH_RE.test(a) ? 0 : 1;
    const bPrio = PRIORITY_PATH_RE.test(b) ? 0 : 1;
    if (aPrio !== bPrio) return aPrio - bPrio;
    return a.localeCompare(b);
  });

  const limit = !maxFiles || maxFiles <= 0 ? candidates.length : maxFiles;
  const selected = [];

  for (const relPath of candidates) {
    if (selected.length >= limit) break;
    const raw = ctx.readText(relPath);
    if (!raw || raw.trim().length < 20) continue;
    const scrubbed = scrubSecretsForAi(raw);
    const truncated =
      scrubbed.length > maxCharsPerFile
        ? `${scrubbed.slice(0, maxCharsPerFile)}\n// ... [truncated for AI review]`
        : scrubbed;
    selected.push({ file: relPath, content: truncated });
  }

  return { files: selected, totalEligible: candidates.length };
}

/**
 * Split selected files into prompt batches respecting file count & char budget.
 * @param {Array<{ file: string, content: string }>} files
 * @returns {Array<Array<{ file: string, content: string }>>}
 */
export function batchAiFiles(files) {
  const batches = [];
  let current = [];
  let currentChars = 0;

  for (const item of files) {
    const itemChars = item.content.length + item.file.length + 120;
    if (current.length > 0 && (current.length >= BATCH_FILE_SIZE || currentChars + itemChars > BATCH_CHAR_BUDGET)) {
      batches.push(current);
      current = [];
      currentChars = 0;
    }
    current.push(item);
    currentChars += itemChars;
  }

  if (current.length > 0) {
    batches.push(current);
  }
  return batches;
}

/**
 * Build the structured security review prompt for Gemini.
 * @param {Array<{ file: string, content: string }>} files
 * @param {import('../core/types.js').Finding[]} existingFindings
 * @returns {string}
 */
export function buildGeminiPrompt(files, existingFindings = []) {
  const batchFilesSet = new Set(files.map((f) => f.file));
  const relevantExisting = existingFindings.filter((f) => batchFilesSet.has(f.file));
  const existingSummary = relevantExisting.length
    ? relevantExisting
        .slice(0, 20)
        .map((f) => `- [${f.severity}] ${f.file}:${f.line || 1} (${f.ruleId}): ${f.message}`)
        .join('\n')
    : 'None';

  const fileBlocks = files
    .map((f) => {
      const numbered = f.content
        .split(/\r?\n/)
        .map((line, i) => `${i + 1}: ${line}`)
        .join('\n');
      return `### FILE: ${f.file}\n\`\`\`\n${numbered}\n\`\`\``;
    })
    .join('\n\n');

  return `You are a principal application security engineer auditing a codebase for real, exploitable vulnerabilities.
Static rules already flagged these issues in this batch (do NOT duplicate them):
${existingSummary}

Analyze the source files below for deeper security vulnerabilities that regex/pattern checks miss, such as:
- Broken object-level authorization (IDOR/BOLA): missing ownership/tenant checks after authentication
- SQL/NoSQL injection, command injection (exec/spawn with user input), SSRF (unvalidated fetch URLs)
- Cross-site scripting (XSS via dangerouslySetInnerHTML, innerHTML, unsanitized HTML)
- Insecure auth/session logic, open redirects, mass assignment, unsafe eval/deserialization
- Prompt injection or unsafe LLM tool execution

Rules for your output:
1. Only report high-confidence, concrete vulnerabilities visible in the provided code. Never invent files or lines.
2. Return ONLY a JSON object matching this exact schema:
{
  "findings": [
    {
      "severity": "critical" | "high" | "medium" | "low",
      "file": "exact/relative/path.ts",
      "line": 12,
      "title": "Short concise vulnerability title",
      "impact": "1-2 sentences on real exploit impact",
      "recommendation": "Concrete code-level fix",
      "cwe": "CWE-639"
    }
  ]
}
If no additional vulnerabilities exist, return {"findings": []}.

${fileBlocks}`;
}

/**
 * Parse and validate Gemini JSON response into Finding objects.
 * @param {string} rawText
 * @param {Set<string>} allowedFiles
 * @returns {import('../core/types.js').Finding[]}
 */
export function parseGeminiFindings(rawText, allowedFiles) {
  if (!rawText) return [];
  let cleaned = rawText.trim();
  if (cleaned.startsWith('```')) {
    cleaned = cleaned.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '').trim();
  }

  let parsed;
  try {
    parsed = JSON.parse(cleaned);
  } catch {
    return [];
  }

  const items = Array.isArray(parsed?.findings) ? parsed.findings : [];
  /** @type {import('../core/types.js').Finding[]} */
  const findings = [];

  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const file = typeof item.file === 'string' ? item.file.trim() : '';
    if (!file || (allowedFiles.size > 0 && !allowedFiles.has(file))) continue;

    const severity = parseSeverity(item.severity) || 'medium';
    const title = typeof item.title === 'string' && item.title.trim()
      ? item.title.trim()
      : 'Potential security vulnerability';
    const line = Number.isInteger(item.line) && item.line > 0 ? item.line : 1;

    findings.push({
      ruleId: AI_RULE_ID,
      ruleName: AI_RULE_NAME,
      severity,
      message: `[Gemini AI] ${title}`,
      file,
      line,
      impact:
        typeof item.impact === 'string' && item.impact.trim()
          ? item.impact.trim()
          : 'Detected by Gemini AI source code analysis.',
      recommendation:
        typeof item.recommendation === 'string' && item.recommendation.trim()
          ? item.recommendation.trim()
          : 'Review and remediate the flagged code path.',
      cwe: typeof item.cwe === 'string' && /^CWE-\d+$/i.test(item.cwe.trim()) ? item.cwe.trim().toUpperCase() : undefined,
    });
  }

  return findings;
}

/**
 * Fetch with automatic retry for transient upstream 502/503/429 errors.
 * @param {typeof globalThis.fetch} fetchImpl
 * @param {string} url
 * @param {RequestInit} init
 * @param {number} [retries]
 * @returns {Promise<Response>}
 */
async function fetchWithRetry(fetchImpl, url, init, retries = 2) {
  let response;
  for (let attempt = 0; attempt <= retries; attempt++) {
    response = await fetchImpl(url, {
      ...init,
      signal: init.signal || (typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(45000) : undefined),
    });
    if (response.ok || !RETRYABLE_HTTP.has(response.status) || attempt === retries) {
      return response;
    }
    await sleep(1000 * (attempt + 1));
  }
  return /** @type {Response} */ (response);
}

/**
 * Send a single batch to Gemini direct API or hosted proxy.
 */
async function analyzeBatch(batch, existingFindings, { apiKey, proxyUrl, model, fetchImpl }) {
  const prompt = buildGeminiPrompt(batch, existingFindings);
  const allowedFiles = new Set(batch.map((s) => s.file));

  if (apiKey) {
    const url = `${GEMINI_API_BASE}/${encodeURIComponent(model)}:generateContent`;
    const response = await fetchWithRetry(fetchImpl, url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: {
          temperature: 0.1,
          responseMimeType: 'application/json',
        },
      }),
    });

    if (!response.ok) {
      const errBody = await response.text().catch(() => '');
      throw new Error(`Gemini API request failed (${response.status}): ${errBody.slice(0, 200)}`);
    }

    const data = await response.json();
    const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
    return { findings: parseGeminiFindings(rawText, allowedFiles), model };
  }

  const response = await fetchWithRetry(fetchImpl, proxyUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-vibe-audit-client': 'cli',
    },
    body: JSON.stringify({ model, prompt }),
  });

  if (!response.ok) {
    const errBody = await response.text().catch(() => '');
    throw new Error(`vibe-audit AI proxy request failed (${response.status}): ${errBody.slice(0, 200)}`);
  }

  const data = await response.json();
  const candidateText = data?.candidates?.[0]?.content?.parts?.[0]?.text;
  const rawText =
    typeof data?.rawText === 'string'
      ? data.rawText
      : typeof candidateText === 'string'
        ? candidateText
        : '';

  return {
    findings: parseGeminiFindings(rawText, allowedFiles),
    model: data?.model || model,
  };
}

/**
 * Run batched Gemini AI security analysis across source files in ScanContext.
 * @param {import('../core/types.js').ScanContext} ctx
 * @param {Object} [options]
 * @param {string} [options.apiKey]
 * @param {string} [options.proxyUrl]
 * @param {string} [options.model]
 * @param {number} [options.maxFiles]
 * @param {import('../core/types.js').Finding[]} [options.existingFindings]
 * @param {typeof globalThis.fetch} [options.fetchImpl]
 * @returns {Promise<{ findings: import('../core/types.js').Finding[], filesAnalyzed: number, totalEligible: number, batches: number, model: string, mode: 'direct' | 'proxy' }>}
 */
export async function runGeminiReview(ctx, options = {}) {
  const apiKey = options.apiKey || process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || '';
  const proxyUrl = options.proxyUrl || process.env.VIBE_AUDIT_AI_PROXY_URL || DEFAULT_AI_PROXY_URL;
  const model = options.model || process.env.VIBE_AUDIT_AI_MODEL || DEFAULT_GEMINI_MODEL;
  const maxFiles = options.maxFiles !== undefined ? options.maxFiles : 100;
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  if (!apiKey && !proxyUrl) {
    throw new Error(
      'Gemini AI review requires GEMINI_API_KEY / GOOGLE_API_KEY or a secure proxy URL (--ai-proxy / VIBE_AUDIT_AI_PROXY_URL).'
    );
  }

  if (typeof fetchImpl !== 'function') {
    throw new Error('Global fetch is unavailable. Node.js 18+ is required for --ai mode.');
  }

  const { files: selected, totalEligible } = selectFilesForAiReview(ctx, maxFiles);
  if (selected.length === 0) {
    return {
      findings: [],
      filesAnalyzed: 0,
      totalEligible,
      batches: 0,
      model,
      mode: apiKey ? 'direct' : 'proxy',
    };
  }

  const batches = batchAiFiles(selected);
  const allFindings = [];
  let resolvedModel = model;

  // Execute batches with bounded concurrency
  for (let i = 0; i < batches.length; i += MAX_CONCURRENT_BATCHES) {
    const slice = batches.slice(i, i + MAX_CONCURRENT_BATCHES);
    const results = await Promise.all(
      slice.map((batch) =>
        analyzeBatch(batch, options.existingFindings || [], { apiKey, proxyUrl, model, fetchImpl })
      )
    );
    for (const res of results) {
      resolvedModel = res.model || resolvedModel;
      allFindings.push(...res.findings);
    }
  }

  return {
    findings: allFindings,
    filesAnalyzed: selected.length,
    totalEligible,
    batches: batches.length,
    model: resolvedModel,
    mode: apiKey ? 'direct' : 'proxy',
  };
}
