import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import { q } from './db.js';
import { config } from './config.js';

export const COOKIE = 'um_session';
export const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
const token = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
// Compared against when the email doesn't exist, so response time doesn't reveal which emails are registered.
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 12);

export const hashPassword = pw => bcrypt.hash(pw, 12);
export async function checkLogin(email, password) {
  const u = (await q('SELECT * FROM users WHERE lower(email) = lower($1)', [email])).rows[0];
  const ok = await bcrypt.compare(password, u ? u.password_hash : DUMMY_HASH);
  return ok && u ? u : null;
}

export async function startSession(res, userId) {
  const t = token();
  const expires = new Date(Date.now() + config.sessionDays * 864e5);
  await q('INSERT INTO sessions (id, user_id, expires_at) VALUES ($1, $2, $3)', [sha256(t), userId, expires]);
  res.cookie(COOKIE, t, { httpOnly: true, secure: config.isProd, sameSite: 'lax', expires, path: '/' });
}

export async function endSession(req, res) {
  const t = req.cookies?.[COOKIE];
  if (t) await q('DELETE FROM sessions WHERE id = $1', [sha256(t)]);
  res.clearCookie(COOKIE, { path: '/' });
}

export async function createApiKey(userId, name, teamId = null) {
  const key = 'um_live_' + token(24);
  const row = (await q('INSERT INTO api_keys (user_id, name, prefix, key_hash, team_id) VALUES ($1, $2, $3, $4, $5) RETURNING id, name, prefix, created_at, team_id',
    [userId, name, key.slice(0, 12), sha256(key), teamId])).rows[0];
  return { ...row, key };
}

// Figures out who is calling: an API key (Authorization: Bearer ...), a session cookie, or nobody.
export async function identify(req, res, next) {
  try {
    req.user = null; req.apiKey = null; req.via = 'anonymous';
    const bearer = (req.get('authorization') || '').match(/^Bearer\s+(\S+)$/i)?.[1] || req.get('x-api-key');
    if (bearer) {
      const k = (await q(`SELECT k.id, k.user_id, k.team_id, u.email, u.name FROM api_keys k JOIN users u ON u.id = k.user_id
                          WHERE k.key_hash = $1 AND k.revoked_at IS NULL`, [sha256(bearer)])).rows[0];
      if (!k) return res.status(401).json({ error: 'Invalid or revoked API key.' });
      req.user = { id: k.user_id, email: k.email, name: k.name, active_team_id: k.team_id }; req.apiKey = { id: k.id, team_id: k.team_id }; req.via = 'api';
      return next();
    }
    const t = req.cookies?.[COOKIE];
    if (t) {
      const u = (await q(`SELECT u.id, u.email, u.name, u.active_team_id FROM sessions s JOIN users u ON u.id = s.user_id
                          WHERE s.id = $1 AND s.expires_at > now()`, [sha256(t)])).rows[0];
      if (u) { req.user = u; req.via = 'session'; }
    }
    next();
  } catch (e) { next(e); }
}

// Cookie-authenticated writes must carry a custom header. Browsers won't let another
// site add it without a CORS preflight, which this server never approves.
export function csrf(req, res, next) {
  if (req.via !== 'session' || ['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (req.get('x-unmask') === '1') return next();
  res.status(403).json({ error: 'Missing request header. Refresh the page and try again.' });
}

export const requireUser = (req, res, next) => req.user ? next() : res.status(401).json({ error: 'Please log in.' });
export const requireSession = (req, res, next) => req.via === 'session' ? next() : res.status(401).json({ error: 'Please log in.' });

export async function apiQuota(req, res, next) {
  if (req.via !== 'api') return next();
  try {
    const r = (await q(`INSERT INTO api_usage (key_id, day, count) VALUES ($1, current_date, 1)
                        ON CONFLICT (key_id, day) DO UPDATE SET count = api_usage.count + 1 RETURNING count`, [req.apiKey.id])).rows[0];
    q('UPDATE api_keys SET last_used_at = now() WHERE id = $1', [req.apiKey.id]).catch(() => {});
    res.set('X-RateLimit-Limit', String(config.apiDailyQuota));
    res.set('X-RateLimit-Remaining', String(Math.max(0, config.apiDailyQuota - r.count)));
    if (r.count > config.apiDailyQuota) return res.status(429).json({ error: `Daily limit of ${config.apiDailyQuota} scans reached for this key.` });
    next();
  } catch (e) { next(e); }
}
