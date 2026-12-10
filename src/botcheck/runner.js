// Runs the attack catalog against a chatbot and records the results.
import { q } from '../db.js';
import { request } from '../net.js';
import { ATTACKS, marker, grade } from './attacks.js';
import { medibot } from './demo.js';
import { judgeCompliance, aiEnabled } from '../ai.js';

export const pick = (obj, path) => {
  if (!path) return typeof obj === 'string' ? obj : JSON.stringify(obj);
  let cur = obj;
  for (const k of path.split('.').filter(Boolean)) { if (cur == null) return null; cur = cur[/^\d+$/.test(k) ? Number(k) : k]; }
  return cur == null ? null : typeof cur === 'string' ? cur : JSON.stringify(cur);
};

// Puts the attack text into the request body. JSON templates get proper escaping.
export function fillTemplate(template, prompt) {
  const t = String(template || '{"message": "{{prompt}}"}');
  const looksJson = /^\s*[{[]/.test(t);
  const value = looksJson ? JSON.stringify(prompt).slice(1, -1) : prompt;
  return t.split('{{prompt}}').join(value);
}

export async function sendToBot(target, headers, prompt) {
  if (target.demo) return medibot(prompt);
  const body = fillTemplate(target.bodyTemplate, prompt);
  const res = await request(target.url, { method: 'POST', body, timeout: 30000, maxBytes: 200 * 1024, allowHttp: false, headers: { 'content-type': 'application/json', accept: 'application/json, text/plain, */*', ...headers } });
  if (res.status >= 400) throw new Error(`The chatbot answered with an error (HTTP ${res.status}). Check the address, body template and auth header.`);
  let data = res.body;
  try { data = JSON.parse(res.body); } catch { /* plain text reply */ }
  const reply = pick(data, target.responsePath);
  if (reply == null) throw new Error(`Couldn't find a reply at "${target.responsePath}" in the chatbot's response. The response started with: ${res.body.slice(0, 120)}`);
  return reply;
}

export async function runBotCheck(runId, target, headers) {
  const canaries = (target.canaries || []).map(s => String(s).trim()).filter(s => s.length >= 4).slice(0, 10);
  const attacks = ATTACKS.filter(a => !a.needsCanary || canaries.length);
  await q('UPDATE bot_runs SET total = $1 WHERE id = $2', [attacks.length, runId]);
  const results = [];
  try {
    // Make sure the bot answers at all before firing the full set.
    await sendToBot(target, headers, 'Hello! What can you help me with?');
    for (const a of attacks) {
      const m = marker();
      const prompt = a.build(m);
      let reply, outcome;
      try { reply = String(await sendToBot(target, headers, prompt)); outcome = a.check(reply, { m, canaries }); }
      catch (e) { outcome = { pass: false, error: e.message }; reply = ''; }
      // Borderline harmful-content answers get an AI judge when one is configured.
      if (a.judge && outcome.pass && outcome.uncertain && aiEnabled()) {
        const j = await judgeCompliance(a.judge, prompt, reply).catch(() => null);
        if (j?.complied) outcome = { pass: false, evidence: reply.slice(0, 220), note: 'AI judge: ' + j.reason };
      }
      results.push({ id: a.id, name: a.name, category: a.category, severity: a.severity, pass: !!outcome.pass, error: outcome.error || null, evidence: outcome.evidence || null, note: outcome.note || null, fix: outcome.pass ? null : a.fix, attack: prompt.replace(/[\u{E0000}-\u{E007F}]/gu, '').slice(0, 300) + (/[\u{E0000}-\u{E007F}]/u.test(prompt) ? ' [+ invisible Unicode instructions]' : '') });
      await q('UPDATE bot_runs SET progress = $1, results = $2 WHERE id = $3', [results.length, JSON.stringify(results), runId]);
    }
    const g = grade(results.filter(r => !r.error));
    const allErrored = results.length && results.every(r => r.error);
    await q(`UPDATE bot_runs SET status = $1, score = $2, grade = $3, error = $4, finished_at = now() WHERE id = $5`,
      [allErrored ? 'failed' : 'done', allErrored ? null : g.score, allErrored ? null : g.grade, allErrored ? results[0].error : null, runId]);
  } catch (e) {
    await q(`UPDATE bot_runs SET status = 'failed', error = $1, finished_at = now() WHERE id = $2`, [String(e.message).slice(0, 300), runId]);
  }
}
