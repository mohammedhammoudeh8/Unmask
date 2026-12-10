import { Router } from 'express';
import multer from 'multer';
import rateLimit from 'express-rate-limit';
import { config } from '../config.js';
import { q } from '../db.js';
import { apiQuota } from '../auth.js';
import { analyzePhish, finalize, verdictFor as phishVerdictFor } from '../engine/phish.js';
import { scanText, verdictFor as xrayVerdictFor } from '../engine/xray.js';
import { scanFile, UserError } from '../engine/files.js';
import { readImage, isImage } from '../engine/images.js';
import { checkUrls, reputationEnabled } from '../reputation.js';
import { askAi, aiFinding, shouldReview, aiEnabled } from '../ai.js';
import { teamScope, rememberResult, recall, createShare, logEvent, fireAlerts } from '../services.js';
import { baseUrl } from '../mailer.js';
import { trends } from '../trends.js';
import { addLinkIntel, inspectLink, judgeLink } from '../linkinfo.js';
import { gradeDomain, normalizeDomain } from '../domaingrade.js';

const r = Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: config.maxUploadMb * 1024 * 1024, files: 1 } });
const anonLimit = rateLimit({ windowMs: 60e3, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false, skip: req => req.via === 'api', message: { error: 'Slow down a little. Try again in a minute.' } });
const ORDER = ['high', 'medium', 'low'];
const sortFindings = f => f.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.weight - a.weight);
export const bool = (v, d) => v === undefined || v === '' ? d : v === true || v === 'true' || v === '1' || v === 1;

// Simple hourly budget for AI reviews, per person (or per IP when anonymous). AI calls cost money.
const aiUse = new Map();
function aiAllowed(key) {
  const now = Date.now(), e = aiUse.get(key);
  if (!e || now - e.start > 3600e3) { aiUse.set(key, { start: now, n: 1 }); return true; }
  if (e.n >= config.aiHourlyLimit) return false;
  e.n++; return true;
}

async function withAi(tool, result, content, { force, budgetKey }) {
  if (!shouldReview(tool, result.score, force)) return result;
  if (!aiAllowed(budgetKey)) { result.ai = { skipped: 'hourly limit reached' }; return result; }
  try {
    const review = await askAi(tool, content);
    if (!review) { result.ai = { skipped: 'no usable answer' }; return result; }
    const f = aiFinding(tool, review);
    result.ai = review;
    if (!f) {
      (result.goodSigns ||= []).push({ title: 'AI review found nothing extra', explanation: 'An AI model reviewed this and did not flag it. The AI can only add warnings, never remove them, so the checks above still stand.' });
      return result;
    }
    const findings = sortFindings([...result.findings, f]);
    const score = Math.min(100, findings.reduce((s, x) => s + x.weight, 0));
    return { ...result, findings, score, verdict: tool === 'xray' ? xrayVerdictFor(score) : phishVerdictFor(score) };
  } catch { result.ai = { skipped: 'AI review unavailable right now' }; return result; }
}

export async function runPhish(text, { checkLinks = true, ai = false, budgetKey = 'anon', extraFindings = [] } = {}) {
  let result = analyzePhish(text);
  if (extraFindings.length) result = { ...result, ...finalize(sortFindings([...result.findings, ...extraFindings]), {}) };
  result.reputation = { enabled: reputationEnabled(), checked: 0 };
  if (result.reputation.enabled && checkLinks) {
    const rep = await checkUrls(result.links.filter(l => !l.official).map(l => l.url)).catch(() => ({}));
    const findings = [...result.findings];
    for (const l of result.links) {
      const x = rep[l.url]; if (!x) continue;
      l.reputation = x; result.reputation.checked++;
      const src = x.sources.map(s => `${s.name}: ${s.result}`).join('; ');
      if (x.status === 'malicious') { findings.push({ id: 'known_malicious', severity: 'high', weight: 50, title: 'Link is on a threat blocklist', explanation: `Security databases already list this link as dangerous (${src}). Do not open it.`, evidence: l.text }); result.highlights.push([l.start, l.end, 'high']); }
      else if (x.status === 'suspicious') findings.push({ id: 'reputation_suspicious', severity: 'medium', weight: 20, title: 'Link flagged by a security engine', explanation: `At least one scanner thinks this link is suspicious. ${src}.`, evidence: l.text });
    }
    if (result.reputation.checked && !findings.some(f => f.id === 'known_malicious' || f.id === 'reputation_suspicious'))
      result.goodSigns.push({ title: 'No links are on threat blocklists', explanation: `Checked ${result.reputation.checked} link${result.reputation.checked > 1 ? 's' : ''}. Brand-new scam sites often aren't listed yet, so the other checks still matter.` });
    result = { ...result, ...finalize(sortFindings(findings), {}) };
    result.highlights.sort((a, b) => a[0] - b[0]);
  }
  // Domain age and certificate checks. These don't visit the link itself, so they can't tip off a scammer.
  const intel = await addLinkIntel(result).catch(() => []);
  if (intel.length) result = { ...result, ...finalize(sortFindings([...result.findings, ...intel]), {}) };
  return withAi('phish', result, text, { force: ai, budgetKey });
}

export function xrayAiContent(result) {
  const hidden = [];
  for (const s of result.segments) for (const p of s.parts) {
    if ((p.kind === 'tag' || p.kind === 'variation') && p.text.trim()) hidden.push(`- [invisible ${p.kind} characters] ${p.text}`);
    else if (s.hidden && p.kind === 'text' && p.text.trim()) hidden.push(`- [${s.hidden}] ${p.text.trim()}`);
  }
  return `VISIBLE TEXT:\n${result.cleanText.slice(0, 6000)}\n\nHIDDEN CONTENT (${hidden.length} pieces):\n${hidden.join('\n').slice(0, 5000) || '(none)'}`;
}
export async function runXray(result, { ai = false, budgetKey = 'anon' } = {}) {
  return withAi('xray', result, xrayAiContent(result), { force: ai, budgetKey });
}

// Saves (if asked), records an anonymous trend event, fires alerts and makes the result shareable.
export async function finishScan(ctx, tool, result, label) {
  const { user, source, save } = ctx;
  logEvent(tool, source, result);
  result.shareToken = rememberResult(tool, result);
  result.scanId = null;
  if (!user || !save) return result;
  const teamId = ctx.teamId ?? null;
  const findings = result.findings.map(f => ({ severity: f.severity, title: f.title, count: f.count || 1 }));
  result.scanId = (await q(`INSERT INTO scans (user_id, team_id, tool, source, label, score, level, verdict, findings) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
    [user.id, teamId, tool, source, String(label).slice(0, 120), result.score, result.verdict.level, result.verdict.label, JSON.stringify(findings)])).rows[0].id;
  if (result.verdict.level !== 'low') fireAlerts({ userId: user.id, teamId }, { tool, level: result.verdict.level, verdict: result.verdict.label, score: result.score, label, by: user.email, findings: result.findings.map(f => f.title), link: ctx.link || null, scanId: result.scanId }).catch(() => {});
  return result;
}

const ctxFor = async (req) => ({
  user: req.user, source: req.via === 'api' ? (req.get('x-unmask-client') === 'extension' ? 'extension' : 'api') : 'web',
  save: bool(req.body?.save, req.via === 'session') && Boolean(req.user), teamId: req.user ? await teamScope(req) : null,
  link: req.user ? (() => { try { return baseUrl(req) + '/dashboard'; } catch { return null; } })() : null
});
const budgetKey = req => req.user ? 'u' + req.user.id : 'ip' + req.ip;
const getText = body => {
  const t = body?.text;
  if (typeof t !== 'string' || !t.trim()) throw new UserError('Send the content to scan in a "text" field.');
  if (t.length > config.maxTextChars) throw new UserError(`Text is too long. The limit is ${config.maxTextChars.toLocaleString()} characters.`);
  return t;
};

r.get('/status', (req, res) => res.json({ ok: true, version: '1.2.0', linkReputation: reputationEnabled(), aiReview: aiEnabled(), imageScanning: true }));

r.post('/phish', anonLimit, upload.single('image'), apiQuota, async (req, res, next) => {
  try {
    let text, extracted = null; const extra = [];
    if (req.file) {
      if (!isImage(req.file.buffer, req.file.originalname)) throw new UserError('Upload a screenshot or photo (PNG, JPG or WebP).');
      extracted = await readImage(req.file.buffer);
      const qrLines = extracted.qr.map(u => `QR code link: ${u}`);
      text = [extracted.text, ...qrLines].filter(Boolean).join('\n\n');
      if (!text.trim()) throw new UserError("Couldn't find any text or QR code in that image. Try a sharper screenshot.");
      if (extracted.qr.length) extra.push({ id: 'qr_code', severity: 'medium', weight: 12, title: 'Contains a QR code', explanation: 'QR codes hide where a link goes and push you onto your phone, where security tools are weaker. The decoded link is checked below like any other link.', evidence: extracted.qr.join(' · ') });
    } else text = getText(req.body);
    let result = await runPhish(text, { checkLinks: bool(req.body.checkLinks, true), ai: bool(req.body.ai, false), budgetKey: budgetKey(req), extraFindings: extra });
    result.text = req.file ? text : undefined; // the extracted text, so the page can show where flags are
    result.extracted = extracted;
    const label = req.body.label || (req.file ? `Screenshot (${req.file.originalname.replace(/[^\w .()-]/g, '_').slice(0, 60)})` : /^(from|subject|received|return-path):/im.test(text.slice(0, 500)) ? `Email (${text.length.toLocaleString()} characters)` : `Message (${text.length.toLocaleString()} characters)`);
    res.json(await finishScan(await ctxFor(req), 'phish', result, label));
  } catch (e) { next(e); }
});

r.post('/xray', anonLimit, upload.single('file'), apiQuota, async (req, res, next) => {
  try {
    let result;
    if (req.file) result = await scanFile(req.file.buffer, req.file.originalname.replace(/[^\w .()-]/g, '_').slice(0, 100));
    else result = scanText(getText(req.body));
    result = await runXray(result, { ai: bool(req.body.ai, false), budgetKey: budgetKey(req) });
    const label = req.body.label || result.source.filename || `Pasted ${result.source.format === 'html' ? 'HTML' : 'text'} (${(req.body.text || '').length.toLocaleString()} characters)`;
    res.json(await finishScan(await ctxFor(req), 'xray', result, label));
  } catch (e) { next(e); }
});

// Share links: made only from results this server produced in the last 30 minutes.
r.post('/share', rateLimit({ windowMs: 60 * 60e3, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false }), async (req, res, next) => {
  try {
    const hit = recall(req.body?.token);
    if (!hit) return res.status(400).json({ error: 'That result has expired. Run the scan again, then share it.' });
    const id = await createShare(hit.tool, hit.result);
    res.status(201).json({ id, url: `${baseUrl(req)}/r/${id}`, expiresInDays: 30 });
  } catch (e) { next(e); }
});
r.get('/share/:id', async (req, res, next) => {
  try {
    const row = (await q('SELECT tool, result, created_at, expires_at FROM shares WHERE id = $1 AND expires_at > now()', [String(req.params.id).slice(0, 40)])).rows[0];
    row ? res.json(row) : res.status(404).json({ error: 'This shared result has expired or never existed.' });
  } catch (e) { next(e); }
});

// Link inspector: actually follows the link (on request only) and reports where it ends up.
const linkLimit = rateLimit({ windowMs: 60e3, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, skip: req => req.via === 'api', message: { error: 'Slow down a little. Try again in a minute.' } });
r.post('/link', linkLimit, apiQuota, async (req, res, next) => {
  try {
    const raw = String(req.body?.url || '').trim().slice(0, 2000);
    if (!raw) throw new UserError('Send the link to inspect in a "url" field.');
    const info = await inspectLink(raw);
    const urls = [...new Set(info.hops.map(h => h.url))];
    const rep = await checkUrls(urls).catch(() => ({}));
    const worst = Object.values(rep).find(x => x.status === 'malicious') || Object.values(rep).find(x => x.status === 'suspicious') || null;
    const verdict = judgeLink(info, worst);
    const result = { tool: 'link', ...info, reputation: worst, reputationEnabled: reputationEnabled(), verdict: { level: verdict.level, label: verdict.label }, findings: verdict.flags };
    logEvent('link', req.via === 'api' ? 'api' : 'web', { verdict: { level: verdict.level }, score: verdict.level === 'high' ? 80 : verdict.level === 'medium' ? 35 : 0, findings: verdict.flags.map(f => ({ id: f.title.toLowerCase().replace(/[^a-z]+/g, '_').slice(0, 40) })) });
    res.json(result);
  } catch (e) { next(e); }
});

// Domain email-security grade (public, cached 10 minutes per domain).
const gradeCache = new Map();
r.get('/domain', linkLimit, apiQuota, async (req, res, next) => {
  try {
    const d = normalizeDomain(req.query.d || req.query.domain);
    if (!d) throw new UserError('Enter a domain name, like example.com');
    const hit = gradeCache.get(d);
    if (hit && Date.now() - hit.at < 10 * 60e3) return res.json(hit.data);
    let data;
    try { data = await gradeDomain(d); }
    catch (e) { throw new UserError(e.code === 'NXDOMAIN' ? `${d} doesn't exist. Check the spelling.` : e.code === 'ETIMEOUT' ? 'DNS lookups for that domain timed out. Try again.' : "Couldn't look up that domain's DNS records."); }
    gradeCache.set(d, { at: Date.now(), data }); if (gradeCache.size > 500) gradeCache.delete(gradeCache.keys().next().value);
    res.json(data);
  } catch (e) { next(e); }
});

r.get('/trends', async (req, res, next) => { try { res.set('Cache-Control', 'public, max-age=300'); res.json(await trends()); } catch (e) { next(e); } });

export default r;
