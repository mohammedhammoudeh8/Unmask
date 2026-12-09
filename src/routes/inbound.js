// Email-forwarding scanner. People forward a suspicious email (or a screenshot, or
// a document) to your scan address; your email provider posts it here; Unmask
// scans it and emails the verdict back.
//
// Supported inputs:
//   POST /api/inbound/postmark?token=SECRET   Postmark inbound webhook JSON
//   POST /api/inbound/raw?token=SECRET        a raw RFC 822 email (Cloudflare Email Workers, Mailgun "store and notify", etc.)
import express, { Router } from 'express';
import crypto from 'crypto';
import { simpleParser } from 'mailparser';
import { config } from '../config.js';
import { q } from '../db.js';
import { sha256 } from '../auth.js';
import { scanFile } from '../engine/files.js';
import { readImage, isImage } from '../engine/images.js';
import { runPhish, runXray, finishScan } from './scan.js';
import { createShare } from '../services.js';
import { sendMail, baseUrl, layout, escHtml } from '../mailer.js';

const r = Router();
const MAX = '25mb';

function tokenOk(req) {
  if (!config.inboundSecret) return false;
  const a = Buffer.from(String(req.query.token || req.get('x-inbound-token') || '')), b = Buffer.from(config.inboundSecret);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const gate = (req, res, next) => tokenOk(req) ? next() : res.status(404).json({ error: 'Not found.' });

// ---------- Normalize provider formats into one shape ----------
function fromPostmark(b) {
  const headers = Object.fromEntries((b.Headers || []).map(h => [String(h.Name).toLowerCase(), String(h.Value)]));
  return {
    from: (b.FromFull?.Email || b.From || '').toLowerCase(), subject: b.Subject || '', text: b.TextBody || '', html: b.HtmlBody || '', headers,
    attachments: (b.Attachments || []).map(a => ({ filename: a.Name || 'attachment', contentType: (a.ContentType || '').toLowerCase(), content: Buffer.from(a.Content || '', 'base64') }))
  };
}
async function fromRaw(buf) {
  const m = await simpleParser(buf);
  const headers = {}; for (const [k, v] of m.headers) headers[k.toLowerCase()] = typeof v === 'string' ? v : (v?.text || v?.value || JSON.stringify(v));
  return {
    from: (m.from?.value?.[0]?.address || '').toLowerCase(), subject: m.subject || '', text: m.text || '', html: m.html || '', headers,
    attachments: (m.attachments || []).map(a => ({ filename: a.filename || 'attachment', contentType: (a.contentType || '').toLowerCase(), content: a.content }))
  };
}

// Rebuilds an attached email as "headers + blank line + body" so the sender checks (SPF/DKIM/DMARC) can run.
async function emlToText(buf) {
  const m = await simpleParser(buf);
  const head = (m.headerLines || []).map(h => h.line.replace(/\r?\n/g, '\n')).join('\n');
  const body = m.text || (m.html ? m.html.replace(/<style[\s\S]*?<\/style>/gi, '').replace(/<a [^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, '$2 ($1)').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ') : '');
  return `${head}\n\n${body}`;
}

const MARKERS = [/^-{5,}\s*Forwarded message\s*-{5,}\s*$/im, /^Begin forwarded message:\s*$/im, /^-{3,}\s*Original Message\s*-{3,}\s*$/im, /^_{10,}\s*$/m];
// Pulls the forwarded message out of an inline forward ("---------- Forwarded message ---------").
export function extractInlineForward(text) {
  let t = String(text || '').replace(/\r\n/g, '\n');
  for (const re of MARKERS) {
    const m = t.match(re);
    if (m) { t = t.slice(m.index + m[0].length); break; }
  }
  t = t.replace(/^> ?/gm, '').replace(/^\s+/, '');
  // Outlook writes "Sent:" where other clients write "Date:"; keep the header block intact either way.
  return t;
}

const isLoop = (msg) => {
  const h = msg.headers;
  if (h['auto-submitted'] && !/^no$/i.test(h['auto-submitted'])) return 'auto-submitted';
  if (/bulk|junk|list/i.test(h.precedence || '')) return 'bulk';
  if (h['x-unmask-reply']) return 'our reply';
  const ours = (config.mailFrom.match(/<([^>]+)>/)?.[1] || config.mailFrom).toLowerCase();
  if (!msg.from || msg.from === ours || /mailer-daemon|postmaster|no-?reply/i.test(msg.from)) return 'system sender';
  if (config.inboundAddress && msg.from === config.inboundAddress.toLowerCase()) return 'self';
  return null;
};

async function underDailyLimit(from) {
  const row = (await q(`INSERT INTO inbound_senders (sender_hash, day, count) VALUES ($1, current_date, 1)
    ON CONFLICT (sender_hash, day) DO UPDATE SET count = inbound_senders.count + 1 RETURNING count`, [sha256(from)])).rows[0];
  return row.count <= config.inboundDailyLimit;
}

export async function processInbound(msg, req) {
  const loop = isLoop(msg);
  if (loop) return { skipped: loop };
  if (!(await underDailyLimit(msg.from))) return { skipped: 'daily limit' };

  const user = (await q('SELECT id, email, name, active_team_id FROM users WHERE lower(email) = $1', [msg.from])).rows[0] || null;
  let teamId = null;
  if (user?.active_team_id) teamId = (await q('SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2', [user.active_team_id, user.id])).rowCount ? Number(user.active_team_id) : null;
  let site = null; try { site = baseUrl(req); } catch { /* no APP_URL: replies just skip links */ }
  const ctx = { user, source: 'email', save: Boolean(user), teamId, link: site ? site + '/dashboard' : null };
  const budgetKey = 'mail:' + sha256(msg.from).slice(0, 16);
  const results = [];

  const emls = msg.attachments.filter(a => a.contentType === 'message/rfc822' || /\.eml$/i.test(a.filename));
  const images = msg.attachments.filter(a => a.contentType.startsWith('image/') && isImage(a.content, a.filename)).slice(0, 3);
  const docs = msg.attachments.filter(a => !emls.includes(a) && !a.contentType.startsWith('image/') && /\.(pdf|docx|html?|txt|md|eml)$/i.test(a.filename)).slice(0, 3);

  // 1. The suspicious email: an attached .eml (full headers) or an inline forward.
  let mode = null, emailText = null;
  if (emls.length) { mode = 'attached'; emailText = await emlToText(emls[0].content); }
  else {
    const body = msg.text || (msg.html || '').replace(/<[^>]+>/g, ' ');
    const fwd = extractInlineForward(body);
    if (fwd.trim().length > 20 && !images.length && !docs.length) { mode = 'inline'; emailText = fwd; }
    else if (fwd.trim().length > 20 && /forwarded message|original message|begin forwarded/i.test(body)) { mode = 'inline'; emailText = fwd; }
  }
  if (emailText) {
    const res = await runPhish(emailText.slice(0, config.maxTextChars), { budgetKey });
    const label = `Forwarded email${msg.subject ? ': ' + msg.subject.replace(/^(fwd?|fw):\s*/i, '') : ''}`;
    results.push({ kind: 'email', name: msg.subject || 'Forwarded email', mode, result: await finishScan(ctx, 'phish', res, label) });
  }
  // 2. Screenshots: OCR + QR, then Phish Check.
  for (const img of images) {
    try {
      const ex = await readImage(img.content);
      const text = [ex.text, ...ex.qr.map(u => `QR code link: ${u}`)].filter(Boolean).join('\n\n');
      if (!text.trim()) continue;
      const res = await runPhish(text, { budgetKey });
      results.push({ kind: 'screenshot', name: img.filename, result: await finishScan(ctx, 'phish', res, `Screenshot: ${img.filename}`) });
    } catch { /* unreadable image */ }
  }
  // 3. Documents: Prompt X-Ray.
  for (const d of docs) {
    try {
      const res = await runXray(await scanFile(d.content, d.filename), { budgetKey });
      results.push({ kind: 'document', name: d.filename, result: await finishScan(ctx, 'xray', res, `Emailed file: ${d.filename}`) });
    } catch { /* unsupported or broken file */ }
  }

  for (const x of results) x.share = site ? `${site}/r/${await createShare(x.result.tool, x.result)}` : null;
  await sendMail(buildReply(msg, results, Boolean(user)));
  return { scanned: results.map(x => ({ kind: x.kind, name: x.name, score: x.result.score, verdict: x.result.verdict.label, share: x.share })) };
}

export function buildReply(msg, results, hasAccount) {
  const subjectBase = msg.subject ? ` · Re: ${msg.subject}`.slice(0, 120) : '';
  if (!results.length) {
    const text = "We couldn't find anything to scan in your email.\n\nTo check a suspicious email, forward it here (or attach it as a file for the most thorough check). You can also send a screenshot of a text message, or attach a PDF or Word file to check it for hidden AI instructions.";
    return { to: msg.from, subject: `Unmask: nothing to scan${subjectBase}`, text, html: layout('Nothing to scan', [escHtml(text).replace(/\n\n/g, '</p><p style="margin:0 0 14px">')]) };
  }
  const worst = results.reduce((a, b) => (b.result.score > a.result.score ? b : a));
  const subject = `Unmask: ${worst.result.verdict.label} (${worst.result.score}/100)${subjectBase}`;
  const lines = [], parts = [];
  for (const x of results) {
    const r = x.result, top = r.findings.slice(0, 5);
    lines.push(`${x.kind === 'email' ? 'The email' : x.kind === 'screenshot' ? 'Screenshot ' + x.name : 'File ' + x.name}: ${r.verdict.label} (${r.score}/100)`, r.verdict.advice,
      ...top.map(f => `  - [${f.severity}] ${f.title}`), x.share ? `Full details: ${x.share}` : '', '');
    const color = { high: '#b4123c', medium: '#a35200', low: '#0b7a6e' }[r.verdict.level];
    parts.push(`<div style="border-left:5px solid ${color};padding:10px 14px;margin:0 0 16px;background:#f7f5fb;border-radius:0 8px 8px 0">
<div style="font-size:13px;color:#5d5a68">${escHtml(x.kind === 'email' ? 'The forwarded email' : x.kind === 'screenshot' ? 'Screenshot: ' + x.name : 'File: ' + x.name)}</div>
<div style="font-size:20px;font-weight:700;color:${color}">${escHtml(r.verdict.label)} · ${r.score}/100</div>
<div style="font-size:14px;margin:4px 0 8px">${escHtml(r.verdict.advice)}</div>
${top.length ? `<ul style="margin:0;padding-left:18px;font-size:14px">${top.map(f => `<li>${escHtml(f.title)}</li>`).join('')}</ul>` : '<div style="font-size:14px">No red flags found.</div>'}
${x.share ? `<a href="${escHtml(x.share)}" style="font-size:14px;color:#6a1fd1">See full details</a>` : ''}</div>`);
  }
  if (results.some(x => x.mode === 'inline')) lines.push('Tip: for the most thorough sender check, forward the email "as attachment" so the original headers come along.');
  lines.push(hasAccount ? 'This result was saved to your Unmask history.' : 'Create a free Unmask account with this email address to keep a history of what you forward.');
  const tip = results.some(x => x.mode === 'inline') ? '<p style="font-size:13px;color:#5d5a68">Tip: for the most thorough sender check, forward the email <b>as attachment</b> so the original headers come along.</p>' : '';
  const html = layout(`${worst.result.verdict.label} (${worst.result.score}/100)`, [parts.join('') + tip + `<p style="font-size:13px;color:#5d5a68">${hasAccount ? 'Saved to your Unmask history.' : 'Create a free Unmask account with this email address to keep a history of what you forward.'}</p>`]);
  return { to: msg.from, subject, text: lines.join('\n'), html };
}

const handle = parse => async (req, res, next) => {
  try { res.json(await processInbound(await parse(req), req)); }
  catch (e) { next(e); }
};
r.post('/postmark', gate, express.json({ limit: MAX }), handle(req => fromPostmark(req.body)));
r.post('/raw', gate, express.raw({ type: () => true, limit: MAX }), handle(req => fromRaw(req.body)));

export default r;
