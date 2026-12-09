import { Router } from 'express';
import crypto from 'crypto';
import { q } from '../db.js';
import { requireSession, sha256 } from '../auth.js';
import { memberRole, teamScope, checkHookUrl, postJson, alertPayload } from '../services.js';
import { sendMail, baseUrl, layout } from '../mailer.js';

export const teams = Router();
export const alerts = Router();
const isAdmin = role => role === 'owner' || role === 'admin';
const id = v => Number.parseInt(v, 10) || 0;

teams.use(requireSession);

teams.post('/', async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 60);
    if (!name) return res.status(400).json({ error: 'Give your team a name.' });
    const n = (await q("SELECT count(*)::int n FROM team_members WHERE user_id = $1 AND role = 'owner'", [req.user.id])).rows[0].n;
    if (n >= 5) return res.status(400).json({ error: 'You can own up to 5 teams.' });
    const t = (await q('INSERT INTO teams (name, created_by) VALUES ($1, $2) RETURNING id, name', [name, req.user.id])).rows[0];
    await q("INSERT INTO team_members (team_id, user_id, role) VALUES ($1, $2, 'owner')", [t.id, req.user.id]);
    await q('UPDATE users SET active_team_id = $1 WHERE id = $2', [t.id, req.user.id]);
    res.status(201).json(t);
  } catch (e) { next(e); }
});

// Switch between the personal workspace (null) and a team.
teams.post('/switch', async (req, res, next) => {
  try {
    const t = req.body.teamId ? id(req.body.teamId) : null;
    if (t && !(await memberRole(t, req.user.id))) return res.status(403).json({ error: "You're not a member of that team." });
    await q('UPDATE users SET active_team_id = $1 WHERE id = $2', [t, req.user.id]);
    res.json({ ok: true, activeTeam: t });
  } catch (e) { next(e); }
});

teams.get('/:id', async (req, res, next) => {
  try {
    const t = id(req.params.id), role = await memberRole(t, req.user.id);
    if (!role) return res.status(404).json({ error: 'Team not found.' });
    const team = (await q('SELECT id, name, created_at FROM teams WHERE id = $1', [t])).rows[0];
    const members = (await q(`SELECT u.id, u.email, u.name, m.role, m.joined_at FROM team_members m JOIN users u ON u.id = m.user_id
      WHERE m.team_id = $1 ORDER BY (m.role = 'owner') DESC, (m.role = 'admin') DESC, u.email`, [t])).rows;
    const invites = isAdmin(role) ? (await q('SELECT count(*)::int n FROM team_invites WHERE team_id = $1 AND used_at IS NULL AND expires_at > now()', [t])).rows[0].n : 0;
    res.json({ team, role, members, pendingInvites: invites, me: req.user.id });
  } catch (e) { next(e); }
});

teams.post('/:id/invites', async (req, res, next) => {
  try {
    const t = id(req.params.id), role = await memberRole(t, req.user.id);
    if (!isAdmin(role)) return res.status(403).json({ error: 'Only team owners and admins can invite people.' });
    const inviteRole = req.body.role === 'admin' && role === 'owner' ? 'admin' : 'member';
    const email = String(req.body.email || '').trim().slice(0, 200) || null;
    const token = crypto.randomBytes(24).toString('base64url');
    await q("INSERT INTO team_invites (token_hash, team_id, role, email, created_by, expires_at) VALUES ($1,$2,$3,$4,$5, now() + interval '7 days')", [sha256(token), t, inviteRole, email, req.user.id]);
    const link = `${baseUrl(req)}/join?token=${token}`;
    let emailed = false;
    if (email && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      const team = (await q('SELECT name FROM teams WHERE id = $1', [t])).rows[0];
      await sendMail({ to: email, subject: `You're invited to ${team.name} on Unmask`,
        text: `${req.user.email} invited you to the team "${team.name}" on Unmask, a phishing and prompt-injection scanner.\n\nJoin here (link expires in 7 days):\n${link}`,
        html: layout(`Join ${team.name} on Unmask`, [`${req.user.email} invited you to the team "${team.name}" on Unmask, a phishing and prompt-injection scanner.`, 'The link expires in 7 days and works once.'], { url: link, label: 'Accept invite' }) }).then(() => { emailed = true; }).catch(() => {});
    }
    res.status(201).json({ link, role: inviteRole, emailed, expiresInDays: 7 });
  } catch (e) { next(e); }
});

teams.post('/join', async (req, res, next) => {
  try {
    const inv = (await q(`UPDATE team_invites SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING team_id, role`, [sha256(String(req.body.token || ''))])).rows[0];
    if (!inv) return res.status(400).json({ error: 'This invite link is invalid, already used, or expired. Ask for a new one.' });
    await q('INSERT INTO team_members (team_id, user_id, role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING', [inv.team_id, req.user.id, inv.role]);
    await q('UPDATE users SET active_team_id = $1 WHERE id = $2', [inv.team_id, req.user.id]);
    const team = (await q('SELECT id, name FROM teams WHERE id = $1', [inv.team_id])).rows[0];
    res.json({ ok: true, team });
  } catch (e) { next(e); }
});

teams.patch('/:id/members/:uid', async (req, res, next) => {
  try {
    const t = id(req.params.id), uid = id(req.params.uid);
    if ((await memberRole(t, req.user.id)) !== 'owner') return res.status(403).json({ error: 'Only the team owner can change roles.' });
    if (uid === req.user.id) return res.status(400).json({ error: "You can't change your own role." });
    const role = req.body.role === 'admin' ? 'admin' : 'member';
    const n = (await q("UPDATE team_members SET role = $1 WHERE team_id = $2 AND user_id = $3 AND role <> 'owner'", [role, t, uid])).rowCount;
    n ? res.json({ ok: true }) : res.status(404).json({ error: 'Member not found.' });
  } catch (e) { next(e); }
});

teams.delete('/:id/members/:uid', async (req, res, next) => {
  try {
    const t = id(req.params.id), uid = id(req.params.uid);
    const mine = await memberRole(t, req.user.id), theirs = await memberRole(t, uid);
    if (!theirs) return res.status(404).json({ error: 'Member not found.' });
    if (theirs === 'owner') return res.status(400).json({ error: 'The owner can’t leave. Delete the team instead.' });
    if (uid !== req.user.id && !(isAdmin(mine) && (mine === 'owner' || theirs === 'member'))) return res.status(403).json({ error: "You don't have permission to remove this person." });
    await q('DELETE FROM team_members WHERE team_id = $1 AND user_id = $2', [t, uid]);
    await q('UPDATE users SET active_team_id = NULL WHERE id = $1 AND active_team_id = $2', [uid, t]);
    // Their API keys tied to this team stop writing into it.
    await q('UPDATE api_keys SET team_id = NULL WHERE user_id = $1 AND team_id = $2', [uid, t]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

teams.delete('/:id', async (req, res, next) => {
  try {
    const t = id(req.params.id);
    if ((await memberRole(t, req.user.id)) !== 'owner') return res.status(403).json({ error: 'Only the owner can delete the team.' });
    if (String(req.body.confirm || '').trim() !== 'delete') return res.status(400).json({ error: 'Type "delete" to confirm.' });
    await q('DELETE FROM teams WHERE id = $1', [t]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// ---------- Alerts for the current workspace ----------
alerts.use(requireSession);
async function scope(req, res, needAdmin) {
  const teamId = await teamScope(req);
  if (teamId && needAdmin && !isAdmin(await memberRole(teamId, req.user.id))) { res.status(403).json({ error: 'Only team owners and admins can manage team alerts.' }); return null; }
  return { teamId };
}
const mask = u => { try { const x = new URL(u); return `${x.hostname}/…${x.pathname.slice(-4)}`; } catch { return 'hidden'; } };

alerts.get('/', async (req, res, next) => {
  try {
    const s = await scope(req, res, false); if (!s) return;
    const rows = (await q(s.teamId ? 'SELECT id, url, min_level, last_status, created_at FROM alert_hooks WHERE team_id = $1 ORDER BY id' : 'SELECT id, url, min_level, last_status, created_at FROM alert_hooks WHERE user_id = $1 AND team_id IS NULL ORDER BY id', [s.teamId || req.user.id])).rows;
    res.json({ hooks: rows.map(h => ({ id: h.id, target: mask(h.url), minLevel: h.min_level, lastStatus: h.last_status, createdAt: h.created_at })) });
  } catch (e) { next(e); }
});
alerts.post('/', async (req, res, next) => {
  try {
    const s = await scope(req, res, true); if (!s) return;
    const url = String(req.body.url || '').trim(), bad = checkHookUrl(url);
    if (bad) return res.status(400).json({ error: bad });
    const min = req.body.minLevel === 'medium' ? 'medium' : 'high';
    const n = (await q(s.teamId ? 'SELECT count(*)::int n FROM alert_hooks WHERE team_id = $1' : 'SELECT count(*)::int n FROM alert_hooks WHERE user_id = $1 AND team_id IS NULL', [s.teamId || req.user.id])).rows[0].n;
    if (n >= 5) return res.status(400).json({ error: 'Up to 5 alert destinations per workspace.' });
    const row = (await q('INSERT INTO alert_hooks (user_id, team_id, url, min_level) VALUES ($1, $2, $3, $4) RETURNING id', [s.teamId ? null : req.user.id, s.teamId, url, min])).rows[0];
    res.status(201).json({ id: row.id, target: mask(url) });
  } catch (e) { next(e); }
});
async function ownHook(req, res) {
  const s = await scope(req, res, true); if (!s) return null;
  const h = (await q(s.teamId ? 'SELECT * FROM alert_hooks WHERE id = $1 AND team_id = $2' : 'SELECT * FROM alert_hooks WHERE id = $1 AND user_id = $2 AND team_id IS NULL', [id(req.params.id), s.teamId || req.user.id])).rows[0];
  if (!h) res.status(404).json({ error: 'Not found.' });
  return h;
}
alerts.delete('/:id', async (req, res, next) => {
  try { const h = await ownHook(req, res); if (!h) return; await q('DELETE FROM alert_hooks WHERE id = $1', [h.id]); res.json({ ok: true }); } catch (e) { next(e); }
});
alerts.post('/:id/test', async (req, res, next) => {
  try {
    const h = await ownHook(req, res); if (!h) return;
    const code = await postJson(h.url, alertPayload(h.url, { tool: 'phish', level: 'high', verdict: 'Test alert', score: 0, label: 'This is a test from Unmask. Alerts are working.', by: req.user.email, findings: [] })).catch(e => e.message);
    await q('UPDATE alert_hooks SET last_status = $1 WHERE id = $2', [`test: ${code}`.slice(0, 200), h.id]);
    typeof code === 'number' && code < 300 ? res.json({ ok: true, status: code }) : res.status(502).json({ error: `The webhook didn't accept the test (${code}). Check the address.` });
  } catch (e) { next(e); }
});
