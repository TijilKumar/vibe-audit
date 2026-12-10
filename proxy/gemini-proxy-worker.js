/**
 * Cloudflare Worker proxy for zero-config `npx vibe-audit --ai`.
 *
 * Why this exists:
 * Never embed a raw GEMINI_API_KEY inside an open-source npm package or GitHub repo —
 * anyone could extract it and GitHub Secret Scanning will revoke it.
 * Instead, deploy this Worker with `wrangler secret put GEMINI_API_KEY` so users can
 * run `--ai` without creating their own key while your key stays 100% server-side.
 *
 * Deploy:
 *   1. npx wrangler secret put GEMINI_API_KEY --name vibe-audit-ai-proxy
 *   2. npx wrangler deploy proxy/gemini-proxy-worker.js --name vibe-audit-ai-proxy --compatibility-date 2026-01-01
 */

const DEFAULT_MODEL = 'gemini-flash-lite-latest';
const FALLBACK_MODEL = 'gemini-flash-lite-latest';
const ALLOWED_MODELS = new Set([
  'gemini-flash-lite-latest',
  'gemini-flash-latest',
  'gemini-pro-latest',
  'gemini-3.5-flash-lite',
  'gemini-3.6-flash',
  'gemini-3.8-flash',
  'gemini-3.1-pro-preview',
]);
const MAX_PROMPT_CHARS = 180_000;
const RETRYABLE_STATUSES = new Set([429, 500, 502, 503, 504]);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function callGemini(apiKey, model, prompt) {
  return fetch(
    `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
    {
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
    }
  );
}

export default {
  async fetch(request, env) {
    if (request.method !== 'POST') {
      return new Response(JSON.stringify({ error: 'Method not allowed' }), {
        status: 405,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (!env.GEMINI_API_KEY) {
      return new Response(JSON.stringify({ error: 'Proxy misconfigured: missing GEMINI_API_KEY secret' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return new Response(JSON.stringify({ error: 'Invalid JSON payload' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const prompt = typeof body?.prompt === 'string' ? body.prompt : '';
    if (!prompt || prompt.length > MAX_PROMPT_CHARS) {
      return new Response(JSON.stringify({ error: 'Prompt missing or exceeds size limit' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const requestedModel = typeof body?.model === 'string' ? body.model.trim() : DEFAULT_MODEL;
    const primaryModel = ALLOWED_MODELS.has(requestedModel) ? requestedModel : DEFAULT_MODEL;
    const attempts = [primaryModel, primaryModel];
    if (primaryModel !== FALLBACK_MODEL) {
      attempts.push(FALLBACK_MODEL);
    }

    let upstream = null;
    let usedModel = primaryModel;
    for (let i = 0; i < attempts.length; i++) {
      usedModel = attempts[i];
      upstream = await callGemini(env.GEMINI_API_KEY, usedModel, prompt);
      if (upstream.ok || !RETRYABLE_STATUSES.has(upstream.status) || i === attempts.length - 1) {
        break;
      }
      await sleep(800 * (i + 1));
    }

    if (!upstream || !upstream.ok) {
      const status = upstream?.status || 502;
      const detail = upstream ? (await upstream.text().catch(() => '')).slice(0, 200) : '';
      return new Response(
        JSON.stringify({ error: `Upstream Gemini error (${status})`, detail }),
        {
          status: 502,
          headers: { 'Content-Type': 'application/json' },
        }
      );
    }

    const data = await upstream.json();
    const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '{"findings":[]}';

    return new Response(JSON.stringify({ model: usedModel, rawText }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  },
};
