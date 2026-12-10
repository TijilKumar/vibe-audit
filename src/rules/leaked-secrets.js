import path from 'node:path';
import { redactLine, redactSecret } from '../core/redact.js';

const RULE_ID = 'leaked-secrets';
const RULE_NAME = 'Leaked API Keys & Secrets';

const SCANNABLE_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.vue', '.svelte', '.astro', '.html', '.htm',
  '.json', '.yaml', '.yml', '.toml', '.ini', '.conf',
  '.sh', '.bash', '.zsh', '.ps1', '.py', '.rb', '.php', '.go',
  '.map',
]);

const SKIP_FILENAMES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'composer.lock',
  'Cargo.lock',
]);

const PLACEHOLDER_RE = /(?:your[_-]?|example|placeholder|dummy|changeme|replace[_-]?me|insert[_-]?here|<[a-z0-9_-]+>|x{6,}|0{8,}|12345678)/i;

const SECRET_PATTERNS = [
  {
    id: 'supabase-secret-key',
    label: 'Supabase secret key (`sb_secret_`)',
    severity: 'critical',
    regex: /\bsb_secret_[A-Za-z0-9_-]{20,}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Revoke this Supabase secret key immediately in Supabase Dashboard -> Project Settings -> API, and load it only from server-side environment variables.',
  },
  {
    id: 'openai-key',
    label: 'OpenAI API key',
    severity: 'critical',
    regex: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Rotate the OpenAI key immediately and store it in a server-only environment variable (`process.env.OPENAI_API_KEY`).',
  },
  {
    id: 'openai-legacy-key',
    label: 'OpenAI legacy API key',
    severity: 'critical',
    regex: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Rotate the OpenAI key immediately and move it to server-side environment variables.',
  },
  {
    id: 'anthropic-key',
    label: 'Anthropic API key',
    severity: 'critical',
    regex: /\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{20,}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Revoke the Anthropic key in the Anthropic Console and keep it strictly on the server.',
  },
  {
    id: 'stripe-live-key',
    label: 'Stripe live/restricted API key',
    severity: 'critical',
    regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Roll the Stripe live key immediately and ensure only `pk_live_` publishable keys are ever exposed to the client.',
  },
  {
    id: 'stripe-webhook-secret',
    label: 'Stripe webhook signing secret',
    severity: 'high',
    regex: /\bwhsec_[A-Za-z0-9]{24,}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Rotate the webhook signing secret in Stripe Dashboard and read it from `process.env.STRIPE_WEBHOOK_SECRET`.',
  },
  {
    id: 'aws-access-key',
    label: 'AWS Access Key ID',
    severity: 'critical',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Deactivate and rotate the IAM access key in AWS IAM, and prefer short-lived IAM roles/OIDC over static keys.',
  },
  {
    id: 'github-token',
    label: 'GitHub personal/OAuth access token',
    severity: 'critical',
    regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Revoke the GitHub token in GitHub Settings -> Developer Settings -> Personal access tokens.',
  },
  {
    id: 'slack-token',
    label: 'Slack bot/user/app token',
    severity: 'high',
    regex: /\bxox(?:b|p|a|r|s)-[0-9A-Za-z-]{20,}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Revoke and regenerate the Slack token in your Slack App OAuth & Permissions settings.',
  },
  {
    id: 'resend-key',
    label: 'Resend API key',
    severity: 'high',
    regex: /\bre_[A-Za-z0-9]{20,}\b/g,
    cwe: 'CWE-798',
    recommendation: 'Revoke the Resend API key and move it to server-only environment variables.',
  },
  {
    id: 'private-key-pem',
    label: 'Private key PEM block',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    cwe: 'CWE-321',
    recommendation: 'Remove the private key from source/build files immediately, rotate the keypair, and inject it via a secret manager.',
  },
  {
    id: 'database-url-creds',
    label: 'Database connection string with embedded credentials',
    severity: 'high',
    regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss):\/\/[^:\s'"`]+:[^@\s'"`]{4,}@[^\s'"`]+/gi,
    cwe: 'CWE-798',
    recommendation: 'Remove hardcoded database credentials from source code and load `DATABASE_URL` from environment variables.',
  },
];

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

const CLIENT_PUBLIC_ENV_RE =
  /^\s*(?:export\s+)?((?:NEXT_PUBLIC|VITE|PUBLIC|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE|ADMIN_KEY|DATABASE_URL|API_SECRET|JWT_SECRET)[A-Z0-9_]*)\s*=\s*(.+)$/gm;

const SERVICE_ROLE_ASSIGN_RE =
  /(?:SUPABASE_SERVICE_ROLE_KEY|service_role_key|serviceRoleKey)\s*[:=]\s*['"`]([^'"`\s]{16,})['"`]/gi;

/**
 * Decode a JWT payload segment safely.
 * @param {string} jwt
 * @returns {Record<string, any> | null}
 */
function decodeJwtPayload(jwt) {
  const parts = jwt.split('.');
  if (parts.length !== 3) return null;
  try {
    const json = Buffer.from(parts[1], 'base64url').toString('utf8');
    return JSON.parse(json);
  } catch {
    return null;
  }
}

/**
 * Compute 1-based line and column from character index, plus safe snippet around match.
 * @param {string} content
 * @param {number} index
 * @param {string} matchedText
 * @returns {{ line: number, column: number, snippet: string }}
 */
function locateMatch(content, index, matchedText) {
  const before = content.slice(0, index);
  const lines = before.split('\n');
  const line = lines.length;
  const column = lines[lines.length - 1].length + 1;

  const lineStart = before.lastIndexOf('\n') + 1;
  const lineEndIdx = content.indexOf('\n', index);
  const lineEnd = lineEndIdx === -1 ? content.length : lineEndIdx;
  const fullLine = content.slice(lineStart, lineEnd);

  let snippet;
  if (fullLine.length > 180) {
    const relOffset = index - lineStart;
    const windowStart = Math.max(0, relOffset - 35);
    const windowEnd = Math.min(fullLine.length, relOffset + matchedText.length + 35);
    const slice = fullLine.slice(windowStart, windowEnd);
    snippet = `${windowStart > 0 ? '...' : ''}${redactLine(slice, matchedText)}${windowEnd < fullLine.length ? '...' : ''}`;
  } else {
    snippet = redactLine(fullLine, matchedText);
  }

  return { line, column, snippet };
}

/**
 * Check if a file should be scanned for hardcoded secrets.
 * Local root .env files are skipped here (checked by exposed-env-and-sourcemaps),
 * except for NEXT_PUBLIC_/VITE_ secret exposure checks.
 * @param {string} relPath
 * @returns {{ scanCode: boolean, isEnvFile: boolean }}
 */
function classifyFile(relPath) {
  const base = path.posix.basename(relPath);
  if (SKIP_FILENAMES.has(base)) {
    return { scanCode: false, isEnvFile: false };
  }
  if (/^\.env(\..+)?$/i.test(base)) {
    if (/\.(example|sample|template|dist)$/i.test(base)) {
      return { scanCode: false, isEnvFile: false };
    }
    return { scanCode: false, isEnvFile: true };
  }
  const ext = path.posix.extname(base).toLowerCase();
  return { scanCode: SCANNABLE_EXTENSIONS.has(ext), isEnvFile: false };
}

/** @type {import('../core/types.js').Rule} */
export const leakedSecretsRule = {
  id: RULE_ID,
  name: RULE_NAME,
  description: 'Detects leaked API keys, Supabase service_role tokens, private keys, and client-exposed secrets in src/ or dist/.',
  defaultSeverity: 'critical',
  tags: ['secrets', 'supabase', 'api-keys', 'dist'],

  run(ctx) {
    /** @type {import('../core/types.js').Finding[]} */
    const findings = [];
    const seenLocations = new Set();

    /**
     * @param {import('../core/types.js').Finding} finding
     */
    function addFinding(finding) {
      const key = `${finding.file}:${finding.line}:${finding.message}`;
      if (seenLocations.has(key)) return;
      seenLocations.add(key);
      findings.push(finding);
    }

    for (const relPath of ctx.files) {
      const { scanCode, isEnvFile } = classifyFile(relPath);
      if (!scanCode && !isEnvFile) continue;

      const content = ctx.readText(relPath);
      if (!content) continue;

      if (isEnvFile) {
        CLIENT_PUBLIC_ENV_RE.lastIndex = 0;
        let m;
        while ((m = CLIENT_PUBLIC_ENV_RE.exec(content)) !== null) {
          const varName = m[1];
          const rawVal = m[2].trim().replace(/^['"]|['"]$/g, '');
          if (!rawVal || PLACEHOLDER_RE.test(rawVal)) continue;
          const loc = locateMatch(content, m.index, rawVal);
          addFinding({
            ruleId: RULE_ID,
            ruleName: RULE_NAME,
            severity: 'critical',
            message: `Client-exposed environment variable \`${varName}\` holds a sensitive secret`,
            file: relPath,
            line: loc.line,
            column: loc.column,
            snippet: `${varName}=${redactSecret(rawVal)}`,
            impact: 'Variables prefixed with NEXT_PUBLIC_, VITE_, or PUBLIC_ are inlined directly into browser JavaScript bundles.',
            recommendation: `Rename \`${varName}\` to remove the public prefix so it stays server-only.`,
            cwe: 'CWE-200',
          });
        }
        continue;
      }

      const inBuildDir = /^(?:dist|build|out|\.next\/static|public)\//i.test(relPath);

      // 1. Check JWTs specifically for Supabase service_role (ignore anon JWTs)
      JWT_RE.lastIndex = 0;
      let jwtMatch;
      while ((jwtMatch = JWT_RE.exec(content)) !== null) {
        const token = jwtMatch[0];
        const payload = decodeJwtPayload(token);
        if (!payload || typeof payload !== 'object') continue;
        const role = String(payload.role || '').toLowerCase();
        if (role === 'service_role' || role === 'supabase_admin') {
          const loc = locateMatch(content, jwtMatch.index, token);
          addFinding({
            ruleId: RULE_ID,
            ruleName: RULE_NAME,
            severity: 'critical',
            message: `Leaked Supabase \`${role}\` JWT${inBuildDir ? ' in build output' : ''}`,
            file: relPath,
            line: loc.line,
            column: loc.column,
            snippet: loc.snippet,
            impact: 'A Supabase service_role token bypasses all Row Level Security (RLS) policies and grants full admin read/write access to your database.',
            recommendation: 'Rotate your Supabase service_role key immediately, remove it from source/client bundles, and only use it on trusted server routes via `process.env.SUPABASE_SERVICE_ROLE_KEY`.',
            cwe: 'CWE-798',
          });
        }
      }

      // 2. Check hardcoded SUPABASE_SERVICE_ROLE_KEY assignments (non-JWT or custom values)
      SERVICE_ROLE_ASSIGN_RE.lastIndex = 0;
      let srMatch;
      while ((srMatch = SERVICE_ROLE_ASSIGN_RE.exec(content)) !== null) {
        const val = srMatch[1];
        if (PLACEHOLDER_RE.test(val) || val.startsWith('process.env')) continue;
        const loc = locateMatch(content, srMatch.index, val);
        addFinding({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'critical',
          message: `Hardcoded Supabase service role key assignment${inBuildDir ? ' in build output' : ''}`,
          file: relPath,
          line: loc.line,
          column: loc.column,
          snippet: loc.snippet,
          impact: 'Hardcoding a service_role credential in source or dist/ allows anyone with repo or bundle access to bypass RLS.',
          recommendation: 'Replace the literal value with `process.env.SUPABASE_SERVICE_ROLE_KEY` and rotate the exposed key.',
          cwe: 'CWE-798',
        });
      }

      // 3. Check known provider API key patterns
      for (const pattern of SECRET_PATTERNS) {
        pattern.regex.lastIndex = 0;
        let match;
        while ((match = pattern.regex.exec(content)) !== null) {
          const matchedText = match[0];
          if (PLACEHOLDER_RE.test(matchedText)) continue;
          const loc = locateMatch(content, match.index, matchedText);
          addFinding({
            ruleId: RULE_ID,
            ruleName: RULE_NAME,
            severity: pattern.severity,
            message: `Leaked ${pattern.label}${inBuildDir ? ' in build output' : ''}`,
            file: relPath,
            line: loc.line,
            column: loc.column,
            snippet: loc.snippet,
            impact: `Exposed ${pattern.label} in ${relPath} can be harvested from source code or client bundles for unauthorized billing, data access, or account takeover.`,
            recommendation: pattern.recommendation,
            cwe: pattern.cwe,
          });
        }
      }
    }

    return findings;
  },
};
