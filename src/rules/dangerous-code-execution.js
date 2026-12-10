const RULE_ID = 'dangerous-code-execution';
const RULE_NAME = 'Dangerous Code Execution, XSS & TLS Bypasses';

const CODE_EXT_RE = /\.(?:t|j|mt|mj)sx?$/i;
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|fixtures?)\/|\.(?:test|spec)\./i;
const BUILD_PATH_RE = /^(?:dist|build|out|\.next|public)\//i;

const SINK_PATTERNS = [
  {
    regex: /\b(?:eval|Function)\s*\(\s*(?!['"`][^'"`]*['"`]\s*\))[^)]+\)/g,
    severity: 'high',
    message: 'Dynamic code execution (`eval()` / `new Function()`) with non-literal input',
    impact: 'Executing dynamically constructed code strings can lead to arbitrary Remote Code Execution (RCE) or XSS.',
    recommendation: 'Replace `eval()` / `new Function()` with safe structured parsing (`JSON.parse`, explicit dispatch tables).',
    cwe: 'CWE-95',
  },
  {
    regex: /\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|['"][^'"]*['"]\s*\+\s*[a-zA-Z_$])/g,
    severity: 'critical',
    message: 'Shell command injection risk via interpolated string in `exec()` / `execSync()`',
    impact: 'Passing unvalidated or interpolated input to a shell command lets attackers execute arbitrary OS commands.',
    recommendation: 'Use `execFile()` / `execFileSync()` / `spawn()` with an explicit arguments array (`shell: false`).',
    cwe: 'CWE-78',
  },
  {
    regex: /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?![^}]*(?:sanitize|DOMPurify|purify|escapeHtml))[^}]+\}\}/g,
    severity: 'high',
    message: 'Unsanitized `dangerouslySetInnerHTML` sink detected',
    impact: 'Rendering unsanitized HTML strings in React exposes users to Stored or Reflected Cross-Site Scripting (XSS).',
    recommendation: 'Sanitize HTML with `DOMPurify.sanitize(...)` before passing to `dangerouslySetInnerHTML`, or render structured JSX instead.',
    cwe: 'CWE-79',
  },
  {
    regex: /(?<!`)(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"`]0['"`]|rejectUnauthorized\s*:\s*false\b)(?!`)/g,
    severity: 'high',
    message: 'TLS certificate verification disabled (`rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED=0`)',
    impact: 'Disabling TLS verification allows Man-in-the-Middle (MITM) attackers to intercept and tamper with HTTPS traffic.',
    recommendation: 'Remove `rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED=0` and configure valid CA certificates instead.',
    cwe: 'CWE-295',
  },
  {
    regex: /(?:NextResponse\.redirect|res\.redirect)\s*\(\s*(?:req\.query\.|request\.nextUrl\.searchParams\.get\(|searchParams\.get\()/g,
    severity: 'medium',
    message: 'Potential Open Redirect using unvalidated query parameter in `redirect()`',
    impact: 'Attackers can craft phishing links on your trusted domain that redirect users to malicious external sites.',
    recommendation: 'Validate redirect targets against an allowlist of relative paths (`/dashboard`) or trusted hostnames before redirecting.',
    cwe: 'CWE-601',
  },
];

function lineAt(content, index) {
  if (index <= 0) return 1;
  return content.slice(0, index).split('\n').length;
}

/** @type {import('../core/types.js').Rule} */
export const dangerousCodeExecutionRule = {
  id: RULE_ID,
  name: RULE_NAME,
  description: 'Detects shell injection, unsafe eval/Function, unsanitized dangerouslySetInnerHTML, open redirects, and disabled TLS checks.',
  defaultSeverity: 'high',
  tags: ['rce', 'xss', 'tls', 'redirect'],

  run(ctx) {
    /** @type {import('../core/types.js').Finding[]} */
    const findings = [];

    for (const relPath of ctx.files) {
      if (!CODE_EXT_RE.test(relPath) || TEST_PATH_RE.test(relPath) || BUILD_PATH_RE.test(relPath)) continue;
      const content = ctx.readText(relPath);
      if (!content) continue;

      for (const sink of SINK_PATTERNS) {
        sink.regex.lastIndex = 0;
        let m;
        while ((m = sink.regex.exec(content)) !== null) {
          findings.push({
            ruleId: RULE_ID,
            ruleName: RULE_NAME,
            severity: sink.severity,
            message: sink.message,
            file: relPath,
            line: lineAt(content, m.index),
            impact: sink.impact,
            recommendation: sink.recommendation,
            cwe: sink.cwe,
          });
        }
      }
    }

    return findings;
  },
};
