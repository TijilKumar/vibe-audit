const RULE_ID = 'ai-prompt-injection-risks';
const RULE_NAME = 'AI/LLM Prompt Injection & Cost-Drain Risks';

const CODE_EXT_RE = /\.(?:t|j|mt|mj)sx?$/i;
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|fixtures?)\/|\.(?:test|spec)\./i;
const BUILD_PATH_RE = /^(?:dist|build|out|\.next|public)\//i;

const AI_ROUTE_RE = /\/api\/(?:chat|ai|ask|generate|assistant|agent|completion|llm)(?:\/|$)/i;
const SYSTEM_PROMPT_INJECTION_RE = /(?:role\s*:\s*['"`]system['"`]\s*,\s*content\s*:\s*`[^`]*\$\{[^}]*(?:req|body|query|params|user|input|prompt|message)[^}]*\}|systemInstruction\s*:\s*`[^`]*\$\{[^}]*(?:req|body|query|params|user|input|prompt|message)[^}]*\})/gi;
const LLM_CALL_RE = /\b(?:generateText|streamText|chat\.completions\.create|messages\.create|generateContent)\s*\(/;
const RATE_LIMIT_RE = /\b(?:ratelimit|rateLimit|Ratelimit|limiter|upstash|checkLimit|throttle)\b/i;
const MAX_TOKENS_RE = /\b(?:max_tokens|maxTokens|maxOutputTokens|max_completion_tokens)\b/;

function lineAt(content, index) {
  if (index <= 0) return 1;
  return content.slice(0, index).split('\n').length;
}

/** @type {import('../core/types.js').Rule} */
export const aiPromptInjectionRisksRule = {
  id: RULE_ID,
  name: RULE_NAME,
  description: 'Detects user input interpolated into LLM system prompts and public AI endpoints lacking rate/token limits.',
  defaultSeverity: 'medium',
  tags: ['ai', 'llm', 'prompt-injection', 'rate-limit'],

  run(ctx) {
    /** @type {import('../core/types.js').Finding[]} */
    const findings = [];

    for (const relPath of ctx.files) {
      if (!CODE_EXT_RE.test(relPath) || TEST_PATH_RE.test(relPath) || BUILD_PATH_RE.test(relPath)) continue;
      const content = ctx.readText(relPath);
      if (!content) continue;

      SYSTEM_PROMPT_INJECTION_RE.lastIndex = 0;
      let m;
      while ((m = SYSTEM_PROMPT_INJECTION_RE.exec(content)) !== null) {
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'high',
          message: 'Untrusted user/request input interpolated directly into an LLM `system` prompt',
          file: relPath,
          line: lineAt(content, m.index),
          impact: 'Interpolating user-controlled text into system instructions enables direct prompt injection, system-prompt leakage, and tool-call hijacking.',
          recommendation: 'Keep `system` instructions static and pass user input strictly inside a separate `user` role message with delimited structured input.',
          cwe: 'CWE-77',
        });
      }

      if (AI_ROUTE_RE.test(`/${relPath}`) && LLM_CALL_RE.test(content)) {
        const hasRateLimit = RATE_LIMIT_RE.test(content);
        const hasMaxTokens = MAX_TOKENS_RE.test(content);
        if (!hasRateLimit || !hasMaxTokens) {
          const missing = [];
          if (!hasRateLimit) missing.push('rate limiting');
          if (!hasMaxTokens) missing.push('`maxTokens`/`maxOutputTokens` cap');
          findings.push({
            ruleId: RULE_ID,
            ruleName: RULE_NAME,
            severity: 'medium',
            message: `AI endpoint \`${relPath}\` calls an LLM without ${missing.join(' or ')}`,
            file: relPath,
            line: lineAt(content, content.search(LLM_CALL_RE)),
            impact: 'Unbounded public AI endpoints can be abused in automated loops to drain your OpenAI/Anthropic/Gemini billing quota.',
            recommendation: `Enforce per-user/IP rate limiting and set an explicit output token limit (${missing.join(' and ')}) on \`${relPath}\`.`,
            cwe: 'CWE-770',
          });
        }
      }
    }

    return findings;
  },
};
