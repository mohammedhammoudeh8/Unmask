import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { q } from '../db.js';
import { checkLogin, hashPassword, startSession, endSession, requireSession } from '../auth.js';
import crypto from 'crypto';
import { reputationEnabled } from '../reputation.js';
import { sendMail, baseUrl, layout, mailEnabled } from '../mailer.js';
import { sha256 } from '../auth.js';
import { aiEnabled } from '../ai.js';
import { config } from '../config.js';

const r = Router();
const tooMany = { error: 'Too many attempts. Wait a few minutes and try again.' };
const loginLimit = rateLimit({ windowMs: 15 * 60e3, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: tooMany });
const signupLimit = rateLimit({ windowMs: 60 * 60e3, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false, message: tooMany });

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
const pwProblem = pw => typeof pw !== 'string' || pw.length < 10 ? 'Use at least 10 characters for your password.' : pw.length > 200 ? 'That password is too long.' : null;

r.get('/me', async (req, res, next) => {
  try {
    let teams = [], active = null;
    if (req.user) {
      teams = (await q(`SELECT t.id, t.name, m.role FROM team_members m JOIN teams t ON t.id = m.team_id WHERE m.user_id = $1 ORDER BY t.name`, [req.user.id])).rows;
      active = req.user.active_team_id && teams.some(t => String(t.id) === String(req.user.active_team_id)) ? Number(req.user.active_team_id) : null;
    }
    res.json({
      user: req.user ? { email: req.user.email, name: req.user.name } : null, teams, activeTeam: active,
      reputation: reputationEnabled(), ai: aiEnabled(), email: mailEnabled(), inboundAddress: config.inboundAddress || null
    });
  } catch (e) { next(e); }
});

const forgotLimit = rateLimit({ windowMs: 60 * 60e3, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false, message: tooMany });

// Always answers the same way, so this can't be used to find out who has an account.
r.post('/forgot', forgotLimit, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim();
    const generic = { ok: true, message: 'If that email has an account, a reset link is on its way. It expires in 1 hour.' };
    if (!EMAIL.test(email)) return res.json(generic);
    const u = (await q('SELECT id, email FROM users WHERE lower(email) = lower($1)', [email])).rows[0];
    if (u) {
      const token = crypto.randomBytes(32).toString('base64url');
      await q("INSERT INTO password_resets (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '1 hour')", [sha256(token), u.id]);
      const link = `${baseUrl(req)}/reset?token=${token}`;
      await sendMail({
        to: u.email, subject: 'Reset your Unmask password',
        text: `Someone asked to reset the password for this Unmask account.\n\nReset it here (link expires in 1 hour):\n${link}\n\nIf this wasn't you, ignore this email. Your password won't change.`,
        html: layout('Reset your password', ['Someone asked to reset the password for this Unmask account. The link below expires in 1 hour.', "If this wasn't you, you can ignore this email. Your password won't change."], { url: link, label: 'Choose a new password' })
      });
    }
    res.json(generic);
  } catch (e) { next(e); }
});

r.post('/reset', loginLimit, async (req, res, next) => {
  try {
    const token = String(req.body.token || '');
    const bad = pwProblem(req.body.password); if (bad) return res.status(400).json({ error: bad });
    const row = (await q(`UPDATE password_resets SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING user_id`, [sha256(token)])).rows[0];
    if (!row) return res.status(400).json({ error: 'This reset link is invalid or has expired. Request a new one.' });
    await q('UPDATE users SET password_hash = $1 WHERE id = $2', [await hashPassword(req.body.password), row.user_id]);
    await q('DELETE FROM sessions WHERE user_id = $1', [row.user_id]);
    await q('DELETE FROM password_resets WHERE user_id = $1', [row.user_id]);
    await startSession(res, row.user_id);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

r.post('/signup', signupLimit, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim(), name = String(req.body.name || '').trim().slice(0, 80), pw = req.body.password;
    if (!EMAIL.test(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
    const bad = pwProblem(pw); if (bad) return res.status(400).json({ error: bad });
    const exists = (await q('SELECT 1 FROM users WHERE lower(email) = lower($1)', [email])).rowCount;
    if (exists) return res.status(409).json({ error: 'An account with that email already exists. Try logging in.' });
    const u = (await q('INSERT INTO users (email, name, password_hash) VALUES ($1, $2, $3) RETURNING id, email, name', [email, name, await hashPassword(pw)])).rows[0];
    await startSession(res, u.id);
    res.status(201).json({ user: { email: u.email, name: u.name } });
  } catch (e) { next(e); }
});

r.post('/login', loginLimit, async (req, res, next) => {
  try {
    const u = await checkLogin(String(req.body.email || '').trim(), String(req.body.password || ''));
    if (!u) return res.status(401).json({ error: 'Email or password is incorrect.' });
    await startSession(res, u.id);
    res.json({ user: { email: u.email, name: u.name } });
  } catch (e) { next(e); }
});

r.post('/logout', async (req, res, next) => { try { await endSession(req, res); res.json({ ok: true }); } catch (e) { next(e); } });

r.post('/password', requireSession, loginLimit, async (req, res, next) => {
  try {
    const u = await checkLogin(req.user.email, String(req.body.current || ''));
    if (!u) return res.status(401).json({ error: 'Your current password is incorrect.' });
    const bad = pwProblem(req.body.password); if (bad) return res.status(400).json({ error: bad });
    await q('UPDATE users SET password_hash = $1 WHERE id = $2', [await hashPassword(req.body.password), u.id]);
    await q('DELETE FROM sessions WHERE user_id = $1', [u.id]);
    await startSession(res, u.id);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

r.delete('/account', requireSession, loginLimit, async (req, res, next) => {
  try {
    const u = await checkLogin(req.user.email, String(req.body.password || ''));
    if (!u) return res.status(401).json({ error: 'Password is incorrect.' });
    // Teams this person owns go with them; other teams just lose a member.
    await q("DELETE FROM teams WHERE id IN (SELECT team_id FROM team_members WHERE user_id = $1 AND role = 'owner')", [u.id]);
    await q('DELETE FROM users WHERE id = $1', [u.id]);
    res.clearCookie('um_session', { path: '/' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

export default r;
