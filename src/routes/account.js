import { Router } from 'express';
import { q } from '../db.js';
import { requireUser, requireSession, createApiKey } from '../auth.js';
import { config } from '../config.js';

const r = Router();
const isUuid = s => /^[0-9a-f-]{36}$/i.test(s);

// Scan history (session or API key)
r.get('/scans', requireUser, async (req, res, next) => {
  try {
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 25));
    const tool = ['phish', 'xray'].includes(req.query.tool) ? req.query.tool : null;
    const before = req.query.before && !isNaN(Date.parse(req.query.before)) ? new Date(req.query.before) : null;
    const rows = (await q(`SELECT id, tool, source, label, score, level, verdict, findings, created_at FROM scans
      WHERE user_id = $1 AND ($2::text IS NULL OR tool = $2) AND ($3::timestamptz IS NULL OR created_at < $3)
      ORDER BY created_at DESC LIMIT $4`, [req.user.id, tool, before, limit + 1])).rows;
    const stats = (await q(`SELECT count(*)::int total, count(*) FILTER (WHERE level = 'high')::int high,
      count(*) FILTER (WHERE created_at > now() - interval '30 days')::int last30 FROM scans WHERE user_id = $1`, [req.user.id])).rows[0];
    res.json({ scans: rows.slice(0, limit), next: rows.length > limit ? rows[limit - 1].created_at : null, stats });
  } catch (e) { next(e); }
});

r.delete('/scans/:id', requireUser, async (req, res, next) => {
  try {
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'Not found.' });
    const n = (await q('DELETE FROM scans WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id])).rowCount;
    n ? res.json({ ok: true }) : res.status(404).json({ error: 'Not found.' });
  } catch (e) { next(e); }
});

r.delete('/scans', requireSession, async (req, res, next) => {
  try { const n = (await q('DELETE FROM scans WHERE user_id = $1', [req.user.id])).rowCount; res.json({ ok: true, deleted: n }); } catch (e) { next(e); }
});

// API keys (website session only, so a leaked key can't mint more keys)
r.get('/keys', requireSession, async (req, res, next) => {
  try {
    const keys = (await q(`SELECT k.id, k.name, k.prefix, k.created_at, k.last_used_at,
      COALESCE((SELECT count FROM api_usage WHERE key_id = k.id AND day = current_date), 0) AS used_today
      FROM api_keys k WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC`, [req.user.id])).rows;
    res.json({ keys, dailyQuota: config.apiDailyQuota });
  } catch (e) { next(e); }
});

r.post('/keys', requireSession, async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 60) || 'API key';
    const count = (await q('SELECT count(*)::int n FROM api_keys WHERE user_id = $1 AND revoked_at IS NULL', [req.user.id])).rows[0].n;
    if (count >= 10) return res.status(400).json({ error: 'You can have up to 10 active keys. Revoke one first.' });
    res.status(201).json(await createApiKey(req.user.id, name));
  } catch (e) { next(e); }
});

r.delete('/keys/:id', requireSession, async (req, res, next) => {
  try {
    const n = (await q('UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL', [Number(req.params.id) || 0, req.user.id])).rowCount;
    n ? res.json({ ok: true }) : res.status(404).json({ error: 'Not found.' });
  } catch (e) { next(e); }
});

export default r;
