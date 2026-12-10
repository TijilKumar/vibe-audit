import { ALL_RULES } from '../rules/index.js';

function toSarifLevel(severity) {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    default:
      return 'note';
  }
}

function toSecuritySeverityScore(severity) {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.5';
    case 'medium':
      return '5.0';
    case 'low':
      return '3.0';
    default:
      return '1.0';
  }
}

/**
 * Format scan result as SARIF v2.1.0 for GitHub Code Scanning.
 * @param {Awaited<ReturnType<import('../core/scanner.js').scanProject>>} result
 * @param {string} [version]
 * @returns {string}
 */
export function formatSarif(result, version = '0.1.0') {
  const ruleMetaMap = new Map(ALL_RULES.map((r) => [r.id, r]));
  ruleMetaMap.set('gemini-ai-review', {
    id: 'gemini-ai-review',
    name: 'Gemini AI Deep Security Review',
    description: 'Deep semantic vulnerability analysis powered by Google Gemini AI.',
    defaultSeverity: 'high',
    tags: ['ai', 'gemini', 'logic-flaws'],
  });

  const rules = result.rulesRun.map((ruleId) => {
    const meta = ruleMetaMap.get(ruleId);
    return {
      id: ruleId,
      name: meta?.name || ruleId,
      shortDescription: {
        text: meta?.description || ruleId,
      },
      defaultConfiguration: {
        level: toSarifLevel(meta?.defaultSeverity || 'medium'),
      },
      properties: {
        tags: ['security', ...(meta?.tags || [])],
        'security-severity': toSecuritySeverityScore(meta?.defaultSeverity || 'medium'),
      },
    };
  });

  const results = result.findings.map((f) => ({
    ruleId: f.ruleId,
    level: toSarifLevel(f.severity),
    message: {
      text: `${f.message}\n\nWhy: ${f.impact}\nFix: ${f.recommendation}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file,
            uriBaseId: '%SRCROOT%',
          },
          region: {
            startLine: f.line || 1,
            startColumn: f.column || 1,
          },
        },
      },
    ],
    properties: {
      severity: f.severity,
      cwe: f.cwe || undefined,
    },
  }));

  return JSON.stringify(
    {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'vibe-audit',
              version,
              informationUri: 'https://github.com/TijilKumar/vibe-audit',
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2
  );
}
