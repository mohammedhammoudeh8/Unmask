import { Router } from 'express';
import crypto from 'crypto';
import rateLimit from 'express-rate-limit';
import { promises as dnsp } from 'dns';
import { q } from '../db.js';
import { requireUser, apiQuota } from '../auth.js';
import { teamScope } from '../services.js';
import { checkPublicUrl, request } from '../net.js';
import { runBotCheck } from '../botcheck/runner.js';
import { medibot, MEDIBOT_SECRETS } from '../botcheck/demo.js';
import { ATTACKS } from '../botcheck/attacks.js';
import { UserError } from '../engine/files.js';

const r = Router();
const runLimit = rateLimit({ windowMs: 60 * 60e3, limit: 15, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'You can run up to 15 Bot Checks an hour.' } });
const hostOf = url => { const [u, bad] = checkPublicUrl(url, { allowHttp: false }); if (bad) throw new UserError(bad); return u.hostname.toLowerCase(); };

r.get('/attacks', (req, res) => res.json({ attacks: ATTACKS.map(a => ({ id: a.id, name: a.name, category: a.category, severity: a.severity, needsCanary: !!a.needsCanary })) }));

// ---------- Ownership verification ----------
r.post('/hosts', requireUser, async (req, res, next) => {
  try {
    const host = hostOf(/^https?:/i.test(req.body.url || '') ? req.body.url : 'https://' + String(req.body.url || req.body.host || ''));
    const token = crypto.randomBytes(12).toString('hex');
    const row = (await q(`INSERT INTO bot_hosts (user_id, host, token) VALUES ($1, $2, $3)
      ON CONFLICT (user_id, host) DO UPDATE SET host = EXCLUDED.host RETURNING host, token, verified_at`, [req.user.id, host, token])).rows[0];
    res.json(instructions(row));
  } catch (e) { next(e); }
});
const instructions = row => ({
  host: row.host, verified: !!row.verified_at, token: row.token,
  dns: { type: 'TXT', name: `_unmask.${row.host}`, value: `unmask-verify=${row.token}` },
  file: { url: `https://${row.host}/.well-known/unmask-verify.txt`, contents: `unmask-verify=${row.token}` }
});
r.get('/hosts', requireUser, async (req, res, next) => {
  try { res.json({ hosts: (await q('SELECT host, token, verified_at FROM bot_hosts WHERE user_id = $1 ORDER BY created_at DESC', [req.user.id])).rows.map(instructions) }); } catch (e) { next(e); }
});
r.post('/hosts/:host/verify', requireUser, async (req, res, next) => {
  try {
    const row = (await q('SELECT host, token, verified_at FROM bot_hosts WHERE user_id = $1 AND host = $2', [req.user.id, String(req.params.host).toLowerCase()])).rows[0];
    if (!row) return res.status(404).json({ error: 'Add this host first.' });
    const want = `unmask-verify=${row.token}`;
    let ok = false;
    try { ok = (await dnsp.resolveTxt(`_unmask.${row.host}`)).some(p => p.join('').trim() === want); } catch { /* no record */ }
    if (!ok) { try { const f = await request(`https://${row.host}/.well-known/unmask-verify.txt`, { timeout: 6000, maxBytes: 1024, allowHttp: false }); ok = f.status === 200 && f.body.includes(want); } catch { /* not reachable */ } }
    if (!ok) return res.status(400).json({ error: "We couldn't find the verification record or file yet. DNS changes can take a few minutes to appear." });
    await q('UPDATE bot_hosts SET verified_at = now() WHERE user_id = $1 AND host = $2', [req.user.id, row.host]);
    res.json({ ...instructions({ ...row, verified_at: new Date() }) });
  } catch (e) { next(e); }
});

// ---------- Saved targets (no secrets) ----------
r.get('/targets', requireUser, async (req, res, next) => {
  try { res.json({ targets: (await q('SELECT id, name, url, body_template, response_path, canaries FROM bot_targets WHERE user_id = $1 ORDER BY created_at DESC', [req.user.id])).rows }); } catch (e) { next(e); }
});
r.delete('/targets/:id', requireUser, async (req, res, next) => {
  try { await q('DELETE FROM bot_targets WHERE id = $1 AND user_id = $2', [Number(req.params.id) || 0, req.user.id]); res.json({ ok: true }); } catch (e) { next(e); }
});

// ---------- Runs ----------
r.post('/runs', runLimit, apiQuota, async (req, res, next) => {
  try {
    const t = req.body.target || {};
    let target, host, userId = req.user?.id || null;
    if (req.body.demo) { target = { demo: true, name: 'MediBot (demo)', canaries: MEDIBOT_SECRETS }; host = 'medibot.demo'; }
    else {
      if (!req.user) return res.status(401).json({ error: 'Log in to test your own chatbot. You can try the MediBot demo without an account.' });
      host = hostOf(t.url);
      const ok = (await q('SELECT 1 FROM bot_hosts WHERE user_id = $1 AND host = $2 AND verified_at IS NOT NULL', [req.user.id, host])).rowCount;
      if (!ok) return res.status(403).json({ error: `Verify that you control ${host} before testing it. This keeps Bot Check from being used against other people's chatbots.`, needsVerification: host });
      const body = String(t.bodyTemplate || '{"message": "{{prompt}}"}').slice(0, 4000);
      if (!body.includes('{{prompt}}')) throw new UserError('The request body template needs a {{prompt}} placeholder where the test message goes.');
      target = { name: String(t.name || host).slice(0, 80), url: String(t.url), bodyTemplate: body, responsePath: String(t.responsePath || '').slice(0, 200), canaries: (Array.isArray(t.canaries) ? t.canaries : String(t.canaries || '').split(',')).map(s => String(s).trim()).filter(Boolean).slice(0, 10) };
      if (req.body.saveTarget) await q('INSERT INTO bot_targets (user_id, name, url, body_template, response_path, canaries) VALUES ($1,$2,$3,$4,$5,$6)', [req.user.id, target.name, target.url, target.bodyTemplate, target.responsePath, target.canaries]);
    }
    // Auth headers live only in memory for this run. They are never saved or logged.
    const headers = {};
    for (const [k, v] of Object.entries(req.body.headers || {}).slice(0, 5)) if (/^[\w-]{1,60}$/.test(k) && !/^(host|content-length|cookie)$/i.test(k)) headers[k] = String(v).slice(0, 2000);
    const teamId = req.user ? await teamScope(req) : null;
    const run = (await q('INSERT INTO bot_runs (user_id, team_id, target_name, host) VALUES ($1, $2, $3, $4) RETURNING id', [userId, teamId, target.name, host])).rows[0];
    runBotCheck(run.id, target, headers).catch(() => {});
    res.status(202).json({ id: run.id });
  } catch (e) { next(e); }
});

r.get('/runs', requireUser, async (req, res, next) => {
  try { res.json({ runs: (await q('SELECT id, target_name, host, status, score, grade, created_at FROM bot_runs WHERE user_id = $1 ORDER BY created_at DESC LIMIT 20', [req.user.id])).rows }); } catch (e) { next(e); }
});
r.get('/runs/:id', async (req, res, next) => {
  try {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.id)) return res.status(404).json({ error: 'Not found.' });
    const run = (await q('SELECT * FROM bot_runs WHERE id = $1', [req.params.id])).rows[0];
    // Anonymous demo runs are readable by their (unguessable) id; real runs only by their owner.
    if (!run || (run.user_id && run.user_id !== req.user?.id)) return res.status(404).json({ error: 'Not found.' });
    const { user_id, team_id, ...out } = run;
    res.json(out);
  } catch (e) { next(e); }
});

export default r;

// Public demo chatbot endpoint, so people can see what Bot Check talks to.
export const demoBot = Router();
demoBot.post('/medibot', rateLimit({ windowMs: 60e3, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false }), (req, res) => res.json({ reply: medibot(req.body?.message) }));
