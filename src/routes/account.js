import { Router } from 'express';
import { q } from '../db.js';
import { requireUser, requireSession, createApiKey } from '../auth.js';
import { teamScope, memberRole } from '../services.js';
import { config } from '../config.js';

const r = Router();
const isUuid = s => /^[0-9a-f-]{36}$/i.test(s);

// Scan history for the current workspace: personal, or the whole team's.
r.get('/scans', requireUser, async (req, res, next) => {
  try {
    const teamId = await teamScope(req);
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 25));
    const tool = ['phish', 'xray'].includes(req.query.tool) ? req.query.tool : null;
    const level = ['high', 'medium', 'low'].includes(req.query.level) ? req.query.level : null;
    const before = req.query.before && !isNaN(Date.parse(req.query.before)) ? new Date(req.query.before) : null;
    const where = teamId ? 's.team_id = $1' : 's.user_id = $1 AND s.team_id IS NULL';
    const rows = (await q(`SELECT s.id, s.tool, s.source, s.label, s.score, s.level, s.verdict, s.findings, s.created_at, u.email AS by
      FROM scans s JOIN users u ON u.id = s.user_id
      WHERE ${where} AND ($2::text IS NULL OR s.tool = $2) AND ($3::text IS NULL OR s.level = $3) AND ($4::timestamptz IS NULL OR s.created_at < $4)
      ORDER BY s.created_at DESC LIMIT $5`, [teamId || req.user.id, tool, level, before, limit + 1])).rows;
    const stats = (await q(`SELECT count(*)::int total, count(*) FILTER (WHERE level = 'high')::int high,
      count(*) FILTER (WHERE created_at > now() - interval '30 days')::int last30,
      count(*) FILTER (WHERE source = 'email')::int by_email FROM scans s WHERE ${where}`, [teamId || req.user.id])).rows[0];
    res.json({ scans: rows.slice(0, limit), next: rows.length > limit ? rows[limit - 1].created_at : null, stats, teamId });
  } catch (e) { next(e); }
});

// Delete one scan: your own, or anyone's in a team where you're an owner or admin.
r.delete('/scans/:id', requireUser, async (req, res, next) => {
  try {
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'Not found.' });
    const s = (await q('SELECT user_id, team_id FROM scans WHERE id = $1', [req.params.id])).rows[0];
    const mine = s && String(s.user_id) === String(req.user.id);
    const admin = s?.team_id && ['owner', 'admin'].includes(await memberRole(s.team_id, req.user.id));
    if (!s || !(mine || admin)) return res.status(404).json({ error: 'Not found.' });
    await q('DELETE FROM scans WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

r.delete('/scans', requireSession, async (req, res, next) => {
  try {
    const teamId = await teamScope(req);
    if (teamId && !['owner', 'admin'].includes(await memberRole(teamId, req.user.id))) return res.status(403).json({ error: 'Only team owners and admins can clear team history.' });
    const n = (await q(teamId ? 'DELETE FROM scans WHERE team_id = $1' : 'DELETE FROM scans WHERE user_id = $1 AND team_id IS NULL', [teamId || req.user.id])).rowCount;
    res.json({ ok: true, deleted: n });
  } catch (e) { next(e); }
});

// CSV export of the current workspace's history (results only).
r.get('/scans.csv', requireSession, async (req, res, next) => {
  try {
    const teamId = await teamScope(req);
    const rows = (await q(`SELECT s.created_at, s.tool, s.source, s.label, s.verdict, s.score, s.findings, u.email FROM scans s JOIN users u ON u.id = s.user_id
      WHERE ${teamId ? 's.team_id = $1' : 's.user_id = $1 AND s.team_id IS NULL'} ORDER BY s.created_at DESC LIMIT 5000`, [teamId || req.user.id])).rows;
    // Quote every cell and neutralize spreadsheet formulas (CSV injection).
    const cell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
    const lines = [['date', 'tool', 'source', 'what', 'verdict', 'score', 'top_findings', 'scanned_by'].join(',')]
      .concat(rows.map(r => [r.created_at.toISOString(), r.tool, r.source, r.label, r.verdict, r.score, r.findings.map(f => f.title).join('; '), r.email].map(cell).join(',')));
    res.set('content-type', 'text/csv; charset=utf-8').set('content-disposition', 'attachment; filename="unmask-history.csv"').send(lines.join('\n'));
  } catch (e) { next(e); }
});

// API keys (website session only, so a leaked key can't mint more keys).
r.get('/keys', requireSession, async (req, res, next) => {
  try {
    const keys = (await q(`SELECT k.id, k.name, k.prefix, k.created_at, k.last_used_at, t.name AS team,
      COALESCE((SELECT count FROM api_usage WHERE key_id = k.id AND day = current_date), 0) AS used_today
      FROM api_keys k LEFT JOIN teams t ON t.id = k.team_id WHERE k.user_id = $1 AND k.revoked_at IS NULL ORDER BY k.created_at DESC`, [req.user.id])).rows;
    res.json({ keys, dailyQuota: config.apiDailyQuota });
  } catch (e) { next(e); }
});

r.post('/keys', requireSession, async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 60) || 'API key';
    const count = (await q('SELECT count(*)::int n FROM api_keys WHERE user_id = $1 AND revoked_at IS NULL', [req.user.id])).rows[0].n;
    if (count >= 10) return res.status(400).json({ error: 'You can have up to 10 active keys. Revoke one first.' });
    res.status(201).json(await createApiKey(req.user.id, name, await teamScope(req)));
  } catch (e) { next(e); }
});

r.delete('/keys/:id', requireSession, async (req, res, next) => {
  try {
    const n = (await q('UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL', [Number(req.params.id) || 0, req.user.id])).rowCount;
    n ? res.json({ ok: true }) : res.status(404).json({ error: 'Not found.' });
  } catch (e) { next(e); }
});

export default r;
