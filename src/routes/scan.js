import { Router } from 'express';
import multer from 'multer';
import rateLimit from 'express-rate-limit';
import { config } from '../config.js';
import { q } from '../db.js';
import { apiQuota } from '../auth.js';
import { analyzePhish, finalize } from '../engine/phish.js';
import { scanText } from '../engine/xray.js';
import { scanFile, UserError } from '../engine/files.js';
import { checkUrls, reputationEnabled } from '../reputation.js';

const r = Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: config.maxUploadMb * 1024 * 1024, files: 1 } });
// Anonymous visitors share a per-IP limit; API keys have a daily quota instead.
const anonLimit = rateLimit({ windowMs: 60e3, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false, skip: req => req.via === 'api', message: { error: 'Slow down a little. Try again in a minute.' } });

const bool = (v, d) => v === undefined || v === '' ? d : v === true || v === 'true' || v === '1' || v === 1;
const getText = body => {
  const t = body?.text;
  if (typeof t !== 'string' || !t.trim()) throw new UserError('Send the content to scan in a "text" field.');
  if (t.length > config.maxTextChars) throw new UserError(`Text is too long. The limit is ${config.maxTextChars.toLocaleString()} characters.`);
  return t;
};

async function save(req, tool, result, label) {
  // Saved by default from the website when logged in; API callers opt in with save=true.
  if (!req.user || !bool(req.body?.save, req.via === 'session')) return null;
  const findings = result.findings.map(f => ({ severity: f.severity, title: f.title, count: f.count || 1 }));
  const row = (await q(`INSERT INTO scans (user_id, tool, source, label, score, level, verdict, findings) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
    [req.user.id, tool, req.via === 'api' ? 'api' : 'web', String(label).slice(0, 120), result.score, result.verdict.level, result.verdict.label, JSON.stringify(findings)])).rows[0];
  return row.id;
}

r.get('/status', (req, res) => res.json({ ok: true, version: '1.0.0', linkReputation: reputationEnabled() }));

r.post('/phish', anonLimit, apiQuota, async (req, res, next) => {
  try {
    const text = getText(req.body);
    let result = analyzePhish(text);
    result.reputation = { enabled: reputationEnabled(), checked: 0 };
    if (result.reputation.enabled && bool(req.body.checkLinks, true)) {
      const targets = result.links.filter(l => !l.official).map(l => l.url);
      const rep = await checkUrls(targets).catch(() => ({}));
      const findings = [...result.findings];
      for (const l of result.links) {
        const x = rep[l.url]; if (!x) continue;
        l.reputation = x; result.reputation.checked++;
        if (x.status === 'malicious') {
          findings.push({ id: 'known_malicious', severity: 'high', weight: 50, title: 'Link is on a threat blocklist', explanation: 'Security databases already list this link as dangerous (' + x.sources.map(s => `${s.name}: ${s.result}`).join('; ') + '). Do not open it.', evidence: l.text });
          result.highlights.push([l.start, l.end, 'high']);
        } else if (x.status === 'suspicious') {
          findings.push({ id: 'reputation_suspicious', severity: 'medium', weight: 20, title: 'Link flagged by a security engine', explanation: 'At least one scanner thinks this link is suspicious. ' + x.sources.map(s => `${s.name}: ${s.result}`).join('; ') + '.', evidence: l.text });
        }
      }
      if (result.reputation.checked && !findings.some(f => f.id === 'known_malicious' || f.id === 'reputation_suspicious'))
        result.goodSigns.push({ title: 'No links are on threat blocklists', explanation: `Checked ${result.reputation.checked} link${result.reputation.checked > 1 ? 's' : ''}. Brand-new scam sites often aren't listed yet, so the other checks still matter.` });
      const ORDER = ['high', 'medium', 'low'];
      findings.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.weight - a.weight);
      result = { ...result, ...finalize(findings, {}) };
      result.highlights.sort((a, b) => a[0] - b[0]);
    }
    const label = req.body.label || (/^(from|subject|received|return-path):/im.test(text.slice(0, 500)) ? `Email (${text.length.toLocaleString()} characters)` : `Message (${text.length.toLocaleString()} characters)`);
    result.scanId = await save(req, 'phish', result, label);
    res.json(result);
  } catch (e) { next(e); }
});

r.post('/xray', anonLimit, upload.single('file'), apiQuota, async (req, res, next) => {
  try {
    let result;
    if (req.file) {
      const name = req.file.originalname.replace(/[^\w .()-]/g, '_').slice(0, 100);
      result = await scanFile(req.file.buffer, name);
    } else result = scanText(getText(req.body));
    const label = req.body.label || result.source.filename || `Pasted ${result.source.format === 'html' ? 'HTML' : 'text'} (${(req.body.text || '').length.toLocaleString()} characters)`;
    result.scanId = await save(req, 'xray', result, label);
    res.json(result);
  } catch (e) { next(e); }
});

export default r;
