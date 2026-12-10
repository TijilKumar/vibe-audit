import { leakedSecretsRule } from './leaked-secrets.js';
import { missingSecurityHeadersRule } from './missing-security-headers.js';
import { unprotectedApiRoutesRule } from './unprotected-api-routes.js';
import { exposedEnvAndSourcemapsRule } from './exposed-env-and-sourcemaps.js';
import { supabaseRlsAndSqlRisksRule } from './supabase-rls-and-sql-risks.js';
import { dangerousCodeExecutionRule } from './dangerous-code-execution.js';
import { insecureCookiesAndCorsRule } from './insecure-cookies-and-cors.js';
import { aiPromptInjectionRisksRule } from './ai-prompt-injection-risks.js';

/**
 * Registry of all built-in security rules.
 * Add new daily rules here after creating `src/rules/<rule-id>.js`.
 * @type {import('../core/types.js').Rule[]}
 */
export const ALL_RULES = [
  leakedSecretsRule,
  missingSecurityHeadersRule,
  unprotectedApiRoutesRule,
  exposedEnvAndSourcemapsRule,
  supabaseRlsAndSqlRisksRule,
  dangerousCodeExecutionRule,
  insecureCookiesAndCorsRule,
  aiPromptInjectionRisksRule,
];

export {
  leakedSecretsRule,
  missingSecurityHeadersRule,
  unprotectedApiRoutesRule,
  exposedEnvAndSourcemapsRule,
  supabaseRlsAndSqlRisksRule,
  dangerousCodeExecutionRule,
  insecureCookiesAndCorsRule,
  aiPromptInjectionRisksRule,
};
