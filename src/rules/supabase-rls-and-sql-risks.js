const RULE_ID = 'supabase-rls-and-sql-risks';
const RULE_NAME = 'Supabase RLS & Raw SQL Injection Risks';

const CODE_EXT_RE = /\.(?:t|j|mt|mj)sx?$/i;
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|fixtures?)\/|\.(?:test|spec)\./i;
const BUILD_PATH_RE = /^(?:dist|build|out|\.next|public)\//i;

const CREATE_TABLE_RE = /CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+(?:["`]?([a-z0-9_]+)["`]?\.)?["`]?([a-z0-9_]+)["`]?/gi;
const RLS_ENABLE_RE = /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:["`]?([a-z0-9_]+)["`]?\.)?["`]?([a-z0-9_]+)["`]?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
const PERMISSIVE_POLICY_RE = /CREATE\s+POLICY\s+["']?([^"'\n]+)["']?\s+ON\s+(?:["`]?[a-z0-9_]+["`]?\.)?["`]?([a-z0-9_]+)["`]?[\s\S]{0,280}?(?:FOR\s+(ALL|INSERT|UPDATE|DELETE)|TO\s+(public|anon)\b)[\s\S]{0,220}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;

const RAW_SQL_PATTERNS = [
  {
    regex: /\.\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/g,
    message: 'Unsafe raw SQL API (`$queryRawUnsafe` / `$executeRawUnsafe`) used',
    severity: 'high',
    recommendation: 'Use Prisma parameterized `$queryRaw` / `$executeRaw` tagged template literals instead of `*Unsafe` methods.',
    cwe: 'CWE-89',
  },
  {
    regex: /\b(?:pool|client|db|conn|connection)\.query\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|['"][^'"]*['"]\s*\+\s*[a-zA-Z_$])/g,
    message: 'Potential SQL injection via string interpolation/concatenation in `.query()`',
    severity: 'critical',
    recommendation: 'Use parameterized query placeholders (`$1`, `?`) with a values array instead of interpolating variables into SQL strings.',
    cwe: 'CWE-89',
  },
];

function lineAt(content, index) {
  if (index <= 0) return 1;
  return content.slice(0, index).split('\n').length;
}

/** @type {import('../core/types.js').Rule} */
export const supabaseRlsAndSqlRisksRule = {
  id: RULE_ID,
  name: RULE_NAME,
  description: 'Detects Supabase/Postgres tables missing Row Level Security (RLS), permissive policies, and raw SQL injection sinks.',
  defaultSeverity: 'critical',
  tags: ['supabase', 'rls', 'sql', 'sqli'],

  run(ctx) {
    /** @type {import('../core/types.js').Finding[]} */
    const findings = [];

    const sqlFiles = ctx.files.filter((f) => f.toLowerCase().endsWith('.sql') && !TEST_PATH_RE.test(f));
    const rlsEnabledTables = new Set();

    // First pass: collect all tables that enable RLS across all SQL migrations
    for (const sqlFile of sqlFiles) {
      const content = ctx.readText(sqlFile);
      if (!content) continue;
      RLS_ENABLE_RE.lastIndex = 0;
      let m;
      while ((m = RLS_ENABLE_RE.exec(content)) !== null) {
        const schema = (m[1] || 'public').toLowerCase();
        const table = m[2].toLowerCase();
        rlsEnabledTables.add(`${schema}.${table}`);
        rlsEnabledTables.add(table);
      }
    }

    // Second pass: inspect CREATE TABLE & permissive RLS policies
    for (const sqlFile of sqlFiles) {
      const content = ctx.readText(sqlFile);
      if (!content) continue;
      const isSupabaseSql = /supabase|migrations?/i.test(sqlFile);

      if (isSupabaseSql) {
        CREATE_TABLE_RE.lastIndex = 0;
        let m;
        while ((m = CREATE_TABLE_RE.exec(content)) !== null) {
          const schema = (m[1] || 'public').toLowerCase();
          const table = m[2].toLowerCase();
          if (schema !== 'public') continue;
          if (!rlsEnabledTables.has(`${schema}.${table}`) && !rlsEnabledTables.has(table)) {
            findings.push({
              ruleId: RULE_ID,
              ruleName: RULE_NAME,
              severity: 'critical',
              message: `Table \`${schema}.${table}\` created without \`ENABLE ROW LEVEL SECURITY\``,
              file: sqlFile,
              line: lineAt(content, m.index),
              impact: 'In Supabase, any table in the `public` schema without RLS enabled can be read and modified directly via the public PostgREST API using the `anon` key.',
              recommendation: `Add \`ALTER TABLE ${schema}.${table} ENABLE ROW LEVEL SECURITY;\` and define explicit least-privilege \`CREATE POLICY\` rules.`,
              cwe: 'CWE-284',
            });
          }
        }
      }

      PERMISSIVE_POLICY_RE.lastIndex = 0;
      let pm;
      while ((pm = PERMISSIVE_POLICY_RE.exec(content)) !== null) {
        const policyBlock = pm[0];
        if (/TO\s+service_role\b/i.test(policyBlock)) continue;
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'high',
          message: `Overly permissive RLS policy \`${pm[1].trim()}\` on table \`${pm[2]}\` allows \`true\` without user check`,
          file: sqlFile,
          line: lineAt(content, pm.index),
          impact: 'An RLS policy using `(true)` for `public`/`anon` or write operations lets unauthenticated or arbitrary users bypass row-level isolation.',
          recommendation: 'Restrict the policy using `auth.uid() = user_id` (or `TO authenticated` with ownership predicates).',
          cwe: 'CWE-284',
        });
      }
    }

    // Third pass: raw SQL injection sinks in code files
    for (const relPath of ctx.files) {
      if (!CODE_EXT_RE.test(relPath) || TEST_PATH_RE.test(relPath) || BUILD_PATH_RE.test(relPath)) continue;
      const content = ctx.readText(relPath);
      if (!content) continue;

      for (const pat of RAW_SQL_PATTERNS) {
        pat.regex.lastIndex = 0;
        let match;
        while ((match = pat.regex.exec(content)) !== null) {
          findings.push({
            ruleId: RULE_ID,
            ruleName: RULE_NAME,
            severity: pat.severity,
            message: pat.message,
            file: relPath,
            line: lineAt(content, match.index),
            impact: 'Untrusted input concatenated or interpolated into raw SQL lets attackers extract, modify, or delete database records.',
            recommendation: pat.recommendation,
            cwe: pat.cwe,
          });
        }
      }
    }

    return findings;
  },
};
