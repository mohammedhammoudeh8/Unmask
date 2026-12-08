import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { q } from '../db.js';
import { checkLogin, hashPassword, startSession, endSession, requireSession } from '../auth.js';
import { reputationEnabled } from '../reputation.js';

const r = Router();
const tooMany = { error: 'Too many attempts. Wait a few minutes and try again.' };
const loginLimit = rateLimit({ windowMs: 15 * 60e3, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: tooMany });
const signupLimit = rateLimit({ windowMs: 60 * 60e3, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false, message: tooMany });

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
const pwProblem = pw => typeof pw !== 'string' || pw.length < 10 ? 'Use at least 10 characters for your password.' : pw.length > 200 ? 'That password is too long.' : null;

r.get('/me', (req, res) => res.json({ user: req.user ? { email: req.user.email, name: req.user.name } : null, reputation: reputationEnabled() }));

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
    await q('DELETE FROM users WHERE id = $1', [u.id]);
    res.clearCookie('um_session', { path: '/' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

export default r;
