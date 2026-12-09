// Shared helpers for scans: workspaces, share links, anonymous trend events and alerts.
import crypto from 'crypto';
import https from 'https';
import dns from 'dns';
import net from 'net';
import { q } from './db.js';

// ---------- Which workspace a scan belongs to ----------
// Returns the team id only if the person is still a member; otherwise the personal workspace (null).
export async function teamScope(req) {
  const t = req.user?.active_team_id;
  if (!t) return null;
  const ok = (await q('SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2', [t, req.user.id])).rowCount;
  return ok ? Number(t) : null;
}
export async function memberRole(teamId, userId) {
  return (await q('SELECT role FROM team_members WHERE team_id = $1 AND user_id = $2', [teamId, userId])).rows[0]?.role || null;
}

// ---------- Results kept briefly in memory so they can be shared ----------
// The server only shares results it produced itself, so nobody can publish a fake
// "Unmask says this is safe" page on our domain.
const recent = new Map();
const TTL = 30 * 60e3;
export function rememberResult(tool, result) {
  const token = crypto.randomBytes(16).toString('base64url');
  recent.set(token, { tool, result, at: Date.now() });
  if (recent.size > 1000) recent.delete(recent.keys().next().value);
  return token;
}
export function recall(token) {
  const r = recent.get(String(token || ''));
  if (!r || Date.now() - r.at > TTL) { recent.delete(token); return null; }
  return r;
}

// A share stores the verdict and findings only: never the full message or file.
export function shareSnapshot(tool, r) {
  return {
    tool, score: r.score, verdict: r.verdict,
    findings: r.findings.map(f => ({ severity: f.severity, title: f.title, explanation: f.explanation, evidence: f.evidence || null, revealed: f.revealed || [], count: f.count || 1 })),
    goodSigns: r.goodSigns || [], stats: r.stats || null,
    format: r.source?.format || null, ai: r.ai ? { verdict: r.ai.verdict, confidence: r.ai.confidence } : null
  };
}
export async function createShare(tool, result) {
  const id = crypto.randomBytes(9).toString('base64url');
  await q("INSERT INTO shares (id, tool, result, expires_at) VALUES ($1, $2, $3, now() + interval '30 days')", [id, tool, JSON.stringify(shareSnapshot(tool, result))]);
  return id;
}

// ---------- Anonymous counters for the trends page ----------
export function logEvent(tool, source, r) {
  q('INSERT INTO scan_events (tool, source, level, score, finding_ids) VALUES ($1, $2, $3, $4, $5)',
    [tool, source, r.verdict.level, r.score, [...new Set(r.findings.map(f => f.id))]]).catch(() => {});
}

// ---------- Alerts (Slack, Discord or any HTTPS webhook) ----------
const PRIVATE = [
  ['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['127.0.0.0', 8], ['169.254.0.0', 16], ['0.0.0.0', 8], ['100.64.0.0', 10], ['224.0.0.0', 4], ['240.0.0.0', 4]
];
const ip4 = a => a.split('.').reduce((n, x) => (n << 8) + Number(x), 0) >>> 0;
export function isPrivateIp(addr) {
  if (net.isIPv4(addr)) return PRIVATE.some(([base, bits]) => (ip4(addr) >>> (32 - bits)) === (ip4(base) >>> (32 - bits)));
  const a = addr.toLowerCase();
  if (a.startsWith('::ffff:')) return isPrivateIp(a.slice(7));
  return a === '::1' || a === '::' || /^f[cd]/.test(a) || /^fe[89ab]/.test(a);
}

export function checkHookUrl(raw) {
  let u; try { u = new URL(String(raw || '').trim()); } catch { return 'Enter a full webhook address starting with https://'; }
  if (u.protocol !== 'https:') return 'Webhook addresses must start with https://';
  if (u.username || u.password) return 'Webhook addresses cannot contain a username or password.';
  if (u.port && u.port !== '443') return 'Webhook addresses must use the standard HTTPS port.';
  if (net.isIP(u.hostname) || u.hostname === 'localhost' || u.hostname.endsWith('.internal') || u.hostname.endsWith('.local')) return 'Use a public webhook address, like one from Slack or Discord.';
  return null;
}

// Sends JSON over HTTPS to a public host only. The address is checked after DNS
// lookup and pinned for the connection, so DNS tricks can't point us at internal
// services (SSRF). Redirects are not followed.
export function postJson(rawUrl, body, { timeout = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const bad = checkHookUrl(rawUrl); if (bad) return reject(new Error(bad));
    const u = new URL(rawUrl);
    const lookup = (host, opts, cb) => dns.lookup(host, { all: true }, (err, addrs) => {
      if (err) return cb(err);
      const ok = addrs.find(a => !isPrivateIp(a.address));
      if (!ok || addrs.some(a => isPrivateIp(a.address))) return cb(new Error('Webhook host resolves to a private address.'));
      opts.all ? cb(null, [ok]) : cb(null, ok.address, ok.family);
    });
    const data = Buffer.from(JSON.stringify(body));
    const reqq = https.request({ host: u.hostname, path: u.pathname + u.search, method: 'POST', lookup, timeout, headers: { 'content-type': 'application/json', 'content-length': data.length, 'user-agent': 'Unmask-Alerts/1.0' } }, res => {
      res.resume(); res.on('end', () => resolve(res.statusCode));
    });
    reqq.on('timeout', () => reqq.destroy(new Error('Webhook timed out.')));
    reqq.on('error', reject);
    reqq.end(data);
  });
}

export function alertPayload(url, a) {
  const line = `${a.level === 'high' ? '🔴' : '🟠'} Unmask: ${a.verdict} (${a.score}/100) in ${a.tool === 'phish' ? 'Phish Check' : 'Prompt X-Ray'}`;
  const detail = `${a.label}${a.by ? ' · scanned by ' + a.by : ''}\nTop findings: ${a.findings.slice(0, 3).join('; ') || 'none'}${a.link ? '\n' + a.link : ''}`;
  const host = new URL(url).hostname;
  if (host === 'hooks.slack.com') return { text: `${line}\n${detail}` };
  if (/(^|\.)discord(app)?\.com$/.test(host)) return { content: `**${line}**\n${detail}` };
  return { event: 'scan.flagged', ...a };
}

export async function fireAlerts({ userId, teamId }, a) {
  const hooks = (await q(teamId ? 'SELECT id, url, min_level FROM alert_hooks WHERE team_id = $1' : 'SELECT id, url, min_level FROM alert_hooks WHERE user_id = $1 AND team_id IS NULL', [teamId || userId])).rows;
  for (const h of hooks) {
    if (a.level === 'low' || (a.level === 'medium' && h.min_level !== 'medium')) continue;
    postJson(h.url, alertPayload(h.url, a))
      .then(code => q('UPDATE alert_hooks SET last_status = $1 WHERE id = $2', [`${code} at ${new Date().toISOString()}`, h.id]))
      .catch(e => q('UPDATE alert_hooks SET last_status = $1 WHERE id = $2', [`error: ${e.message}`.slice(0, 200), h.id]).catch(() => {}));
  }
}
