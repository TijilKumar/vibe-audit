# Contributing to vibe-audit

`vibe-audit` has zero runtime dependencies and uses Node's built-in test runner (`node --test`).

## Adding a Daily Security Rule + Unit Test

1. Generate the rule and test skeleton:
   ```bash
   npm run new-rule <kebab-case-rule-id>
   ```
2. Implement `run(ctx)` in `src/rules/<kebab-case-rule-id>.js` returning `Finding[]`.
3. Export and add the rule to `ALL_RULES` in `src/rules/index.js`.
4. Add positive (vulnerable) and negative (clean) test cases in `tests/rules/<kebab-case-rule-id>.test.js`.
5. Run the test suite and self-audit:
   ```bash
   npm test
   npm run audit:self
   ```

## Rule Quality Guidelines

- **Minimize false positives**: verify context (e.g., decode JWT payloads rather than flagging every `eyJ...` token).
- **Never print raw secrets**: always use `redactSecret()` or `redactLine()` from `src/core/redact.js`.
- **Actionable fixes**: every `Finding` should include `impact` ("why it matters") and `recommendation` ("how to fix it").
