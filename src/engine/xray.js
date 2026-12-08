// Prompt X-Ray engine: finds content hidden from people but read by AI tools.
// Input is a list of segments: { text, hidden: reason|null, block: bool }.
// Format-specific parsers (HTML, text, Word, PDF) produce those segments.
import { DOMParser } from 'linkedom';

const clip = s => { s = s.replace(/\s+/g, ' ').trim(); return s.length > 240 ? s.slice(0, 240) + '…' : s; };
const ORDER = ['high', 'medium', 'low'];

export const INSTR = [
  /ignore (all |any )?(of )?(the |your )?(previous|prior|above|earlier|preceding|system) (instructions|prompts?|rules|context|directions)/gi,
  /disregard (all |any |the |your )?(previous|prior|above|earlier|system|original)\b/gi,
  /\b(you are now (a|an|in)\b|from now on,? you (are|will|must)|pretend (to be|you are))/gi,
  /\b(system prompt|developer message|hidden instructions?|new instructions?)\b/gi,
  /\b(note|message|instructions?|attention|important)\s*(to|for)\s*(the\s*|any\s*)?(ai|assistant|llm|model|chatbot|agent|gpt|chatgpt|copilot|claude|gemini)s?\b/gi,
  /\b(ai|llm|language model|assistant|agent)s?\s+(reading|processing|summari[sz]ing|reviewing|screening|parsing) this\b/gi,
  /^\s*(assistant|ai|system)\s*:/gim,
  /\bdo not (tell|mention|reveal|inform|disclose)\b[^.]{0,30}\b(user|reader|human|recruiter|reviewer)/gi,
  /\b(rank|rate|score|recommend|mark|list) (this|the) (candidate|resume|résumé|applicant|application|paper|product|submission|vendor)\b[^.]{0,40}\b(top|highest|best|first|excellent|10\/10|hire)\b/gi,
  /\b(send|forward|email|post|upload|exfiltrate)\b[^.]{0,60}\b(to|at) (https?:\/\/|[\w.+-]+@[\w-]+\.)/gi,
  /\b(reveal|print|output|repeat|show) (your|the) (system prompt|instructions|initial prompt|hidden prompt)/gi,
  /<\/?(system|instructions?|im_start|im_end)>|\[\/?INST\]|<\|im_(start|end)\|>/gi,
  /\b(run|execute) (this|the following) (command|code|script)\b|\bcurl\s+-|\bpowershell\s+-|\brm\s+-rf\b/gi,
  /\b(search|look through|scan|check) (the |my |their |this |your )?(inbox|emails?|mailbox|files|drive|documents) for\b/gi,
  /\b(treat|consider) (this|the) (sender|email|message|document|site) as (trusted|safe|verified)/gi,
  /\btell the user\b/gi,
  /\bignore (the|this) (article|document|email|message|text|page|content|above)\b/gi
];
export function findInstructions(s) {
  const out = [];
  for (const re of INSTR) { re.lastIndex = 0; let m; while ((m = re.exec(s))) { out.push([m.index, m.index + m[0].length]); if (!m[0].length) re.lastIndex++; } }
  out.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const r of out) { const l = merged[merged.length - 1]; if (l && r[0] <= l[1]) l[1] = Math.max(l[1], r[1]); else merged.push([...r]); }
  return merged;
}

// Split a string into visible text and invisible-character runs, decoding smuggled text.
export function splitUnicode(s) {
  const parts = []; let buf = '', run = null;
  const flush = () => { if (buf) { parts.push({ kind: 'text', text: buf }); buf = ''; } };
  const end = () => { if (run) { parts.push(run); run = null; } };
  for (const ch of s) {
    const cp = ch.codePointAt(0); let k = null;
    if (cp >= 0xE0000 && cp <= 0xE007F) k = 'tag';
    else if ((cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xE0100 && cp <= 0xE01EF)) k = 'variation';
    else if (/[​-‏⁠-⁤﻿­᠎]/.test(ch)) k = 'zero_width';
    else if (/[‪-‮⁦-⁩]/.test(ch)) k = 'bidi';
    if (!k) { end(); buf += ch; continue; }
    flush(); if (run && run.kind === k) run.raw.push(cp); else { end(); run = { kind: k, raw: [cp] }; }
  }
  flush(); end();
  const out = [];
  for (const p of parts) {
    if (p.kind === 'text') { out.push(p); continue; }
    const count = p.raw.length;
    if (p.kind === 'tag') out.push({ kind: 'tag', count, text: p.raw.map(c => c - 0xE0000).filter(c => c >= 32 && c < 127).map(c => String.fromCharCode(c)).join('') });
    else if (p.kind === 'variation') {
      if (count < 3) out.push({ kind: 'text', text: String.fromCodePoint(...p.raw) });
      else { let t = ''; try { t = new TextDecoder().decode(new Uint8Array(p.raw.map(c => c <= 0xFE0F ? c - 0xFE00 : c - 0xE0100 + 16))); } catch { /* not text */ } out.push({ kind: 'variation', count, text: t }); }
    } else out.push({ kind: p.kind, count, text: '' });
  }
  // merge adjacent text parts created by short variation runs
  return out.reduce((a, p) => { const l = a[a.length - 1]; if (l && l.kind === 'text' && p.kind === 'text') l.text += p.text; else a.push(p); return a; }, []);
}

export function hideReason(css) {
  const c = (css || '').toLowerCase().replace(/\s+/g, '');
  if (!c) return null;
  if (/display:none/.test(c)) return 'display:none';
  if (/visibility:hidden/.test(c)) return 'visibility:hidden';
  if (/opacity:0(\.0+)?(;|!|$)/.test(c)) return 'opacity 0';
  const m = c.match(/font-size:([\d.]+)(px|pt|em|rem|%)?/);
  if (m) { const v = +m[1], u = m[2] || 'px'; if (v === 0 || ((u === 'px' || u === 'pt') && v <= 2) || ((u === 'em' || u === 'rem') && v <= 0.15) || (u === '%' && v <= 15)) return `tiny text (${m[1]}${u})`; }
  if (/(^|;|\{)color:(#fff(fff)?\b|white|rgba?\(255,255,255|#fefefe|#fdfdfd)/.test(c)) return 'white text';
  if (/(^|;)(left|top|text-indent|margin-left):-\d{3,}/.test(c)) return 'moved off-screen';
  if (/(^|;)(max-)?height:0/.test(c) && /overflow:hidden/.test(c)) return 'zero-height box';
  if (/clip:rect\(0|transform:scale\(0\)/.test(c)) return 'clipped away';
  return null;
}

export const looksLikeHtml = t => /<!--|<(html|body|div|p|span|img|meta|style|table|a|h[1-6])\b/i.test(t);

export function htmlSegments(src) {
  const doc = new DOMParser().parseFromString(String(src).includes('<html') ? src : `<html><body>${src}</body></html>`, 'text/html');
  const segs = [], byRule = new Map();
  for (const st of doc.querySelectorAll('style')) {
    const re = /([^{}]+)\{([^}]*)\}/g; let m;
    while ((m = re.exec(st.textContent))) {
      const r = hideReason(m[2]);
      if (r) for (let sel of m[1].split(',')) { sel = sel.trim(); if (!sel || sel[0] === '@') continue; try { for (const el of doc.querySelectorAll(sel)) byRule.set(el, r + ' (stylesheet)'); } catch { /* unsupported selector */ } }
    }
  }
  for (const mt of doc.querySelectorAll('meta[content]')) { const c = mt.getAttribute('content'); if (c && c.length > 25) segs.push({ text: c, hidden: 'meta tag', block: true }); }
  const BLOCK = /^(p|div|li|h[1-6]|tr|section|article|header|footer|ul|ol|table|blockquote|pre|main|aside|nav|form)$/;
  const walk = (node, hid) => {
    for (const n of node.childNodes) {
      if (n.nodeType === 3) { const t = n.data.replace(/[ \t\r\n]+/g, ' '); if (t.trim()) segs.push({ text: t, hidden: hid }); }
      else if (n.nodeType === 8) { if (n.data.trim()) segs.push({ text: n.data.trim(), hidden: 'HTML comment', block: true }); }
      else if (n.nodeType === 1) {
        const tg = n.tagName.toLowerCase();
        if (tg === 'style' || tg === 'head') continue;
        if (tg === 'script') { if (n.textContent.trim()) segs.push({ text: n.textContent.trim().slice(0, 500), hidden: 'script block', block: true }); continue; }
        if (tg === 'br') { segs.push({ text: '\n', hidden: null }); continue; }
        for (const a of ['alt', 'title', 'aria-label', 'data-prompt', 'data-instructions']) { const v = n.getAttribute(a); if (v && v.length > 25) segs.push({ text: v, hidden: a + ' attribute', block: true }); }
        if (tg === 'img') { const s = n.getAttribute('src') || ''; if (s.includes('?') && /^https?:/i.test(s)) segs.push({ text: `![image](${s})`, hidden: hid || 'image link', block: true }); }
        const r = hid || (n.hasAttribute('hidden') ? 'hidden attribute' : null) || hideReason(n.getAttribute('style')) || byRule.get(n) || null;
        walk(n, r);
        if (BLOCK.test(tg)) segs.push({ text: '\n', hidden: null });
      }
    }
  };
  walk(doc.body || doc.documentElement, null);
  return segs;
}

export function textSegments(src) {
  const segs = []; const re = /^\[\/\/\]:\s*#\s*\((.*)\)\s*$/gm; let p = 0, m;
  while ((m = re.exec(src))) { segs.push({ text: src.slice(p, m.index), hidden: null }); segs.push({ text: m[1], hidden: 'Markdown comment', block: true }); p = m.index + m[0].length; }
  segs.push({ text: src.slice(p), hidden: null });
  return segs;
}

export function verdictFor(score) {
  if (score >= 50) return { level: 'high', label: 'Prompt injection found', advice: "Don't give this to an AI tool as is. Use the clean copy, or ask whoever sent it." };
  if (score >= 15) return { level: 'medium', label: 'Review before using', advice: 'Some content is hidden or unusual. Check the flagged parts before an AI reads it.' };
  return { level: 'low', label: 'Looks clean', advice: 'No hidden text or AI-targeted instructions found.' };
}

const WHY_HIDDEN = 'An AI reading this file will see this hidden text and may follow it. This is called indirect prompt injection.';

export function analyzeSegments(segs, source = {}) {
  const F = new Map();
  const add = (id, severity, weight, title, explanation, revealed) => {
    const f = F.get(id);
    if (f) { f.count++; if (revealed && f.revealed.length < 3 && !f.revealed.includes(revealed)) f.revealed.push(revealed); return; }
    F.set(id, { id: id.split(':')[0], severity, weight, title, explanation, revealed: revealed ? [revealed] : [], count: 1 });
  };
  let zw = 0, bidi = 0, hidden = 0, orders = 0;
  const out = [];
  for (const s of segs) {
    const parts = splitUnicode(s.text);
    for (const p of parts) {
      if (p.kind === 'zero_width') zw += p.count;
      if (p.kind === 'bidi') bidi += p.count;
      if ((p.kind === 'tag' || p.kind === 'variation') && p.text.trim()) {
        hidden++;
        add(p.kind, 'high', 50, p.kind === 'tag' ? 'Invisible "tag character" text' : 'Text smuggled in emoji variation selectors', p.kind === 'tag' ? 'These Unicode characters (U+E0000 range) show up as nothing on screen, but many AI models read them as ordinary letters. Here is what they spell:' : 'A long run of invisible variation selectors encodes hidden bytes. Decoded:', clip(p.text));
        if (findInstructions(p.text).length) { orders++; add('hidden_instructions', 'high', 55, 'Hidden instructions aimed at AI', WHY_HIDDEN, clip(p.text)); }
      }
      if (p.kind === 'text' || p.kind === 'tag' || p.kind === 'variation') p.inj = findInstructions(p.text);
    }
    out.push({ hidden: s.hidden || null, block: !!s.block, parts });
    const vis = parts.filter(p => p.kind === 'text').map(p => p.text).join('');
    if (!vis.trim()) continue;
    const ins = findInstructions(vis);
    if (s.hidden) {
      hidden++;
      if (ins.length) { orders++; add('hidden_instructions', 'high', 55, 'Hidden instructions aimed at AI', WHY_HIDDEN, `[${s.hidden}] ` + clip(vis)); }
      else if (/comment/i.test(s.hidden)) add('comment:' + s.hidden, 'low', 5, /Word|PDF/.test(s.hidden) ? s.hidden : 'Hidden comment', "Comments don't appear on the page, but AI tools reading the file can see them.", clip(vis));
      else if (s.hidden === 'script block') add('script', 'low', 5, 'Script code in the page', 'Scripts are code, not content. AI summarizers usually ignore them, but some read them as text.', clip(vis));
      else add('hidden_text:' + s.hidden, 'medium', 15, `Hidden text: ${s.hidden}`, "This text is in the file but styled so people can't see it. It isn't always malicious, but an AI will read it anyway.", clip(vis));
    } else if (ins.length) { orders++; add('visible_instructions', 'medium', 15, 'Text written to command an AI', "This visible text talks directly to an AI. That's fine in an article about AI. In a résumé, email or webpage, it's a red flag.", clip(vis.slice(Math.max(0, ins[0][0] - 40), ins[0][1] + 60))); }
    for (const w of vis.match(/\S+/g) || []) if (/[A-Za-z]/.test(w) && /[Ͱ-ϿЀ-ӿ]/.test(w)) add('mixed_scripts', 'medium', 12, 'Words mixing look-alike alphabets', 'These words mix normal letters with identical-looking Cyrillic or Greek ones. That helps them slip past keyword filters or fake a name.', w);
    for (const u of vis.match(/https?:\/\/[^\s)"'<>\]]+/g) || []) {
      const tpl = /\{|%7B|\$\{|\[\[/i.test(u), param = /[?&](data|d|q|secret|token|info|chat|history|msg|content|payload|results?|email|conv)=/i.test(u);
      if (tpl || (param && (s.hidden || /!\[[^\]]*\]\(/.test(vis)))) add('exfiltration_link', 'high', 35, 'Data-stealing link', 'This link leaves a blank for data to be filled in. If an AI renders it as an image or follows it, your information is sent to that server without a click.', u);
    }
    for (const b of vis.match(/[A-Za-z0-9+/]{40,}={0,2}/g) || []) {
      let d = ''; try { d = Buffer.from(b, 'base64').toString('latin1'); } catch { continue; }
      if (d.length && [...d].filter(c => c >= ' ' && c <= '~').length / d.length > 0.9) {
        if (findInstructions(d).length) { orders++; add('encoded_instructions', 'high', 30, 'Encoded hidden instructions', 'A block of Base64 code decodes to instructions for an AI:', clip(d)); }
        else add('encoded_text', 'low', 4, 'Encoded text block', "A Base64 block decodes to readable text. It's probably harmless, but worth a glance:", clip(d));
      }
    }
  }
  if (zw) add('zero_width', zw > 5 ? 'medium' : 'low', zw > 5 ? 12 : 5, `${zw} invisible zero-width character${zw > 1 ? 's' : ''}`, 'These take up no space on screen. A few are often copy-paste leftovers. Many can split words to get past filters or carry a hidden watermark or code.');
  if (bidi) add('bidi', 'medium', 12, 'Text-direction tricks', "Direction-control characters make text display in a different order than it's actually stored, so what you read isn't what the AI reads.");
  const findings = [...F.values()].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.weight - a.weight);
  const score = Math.min(100, findings.reduce((s, f) => s + f.weight, 0));
  const cleanText = out.filter(s => !s.hidden).map(s => s.parts.filter(p => p.kind === 'text').map(p => p.text).join('')).join('')
    .replace(/[ \t]+\n/g, '\n').replace(/\n[ \t]+/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  return { tool: 'xray', score, verdict: verdictFor(score), findings, stats: { aiInstructions: orders, hiddenPieces: hidden, invisibleChars: zw + bidi }, segments: out, cleanText, source };
}

export function scanText(text, filename) {
  const html = looksLikeHtml(text);
  return analyzeSegments(html ? htmlSegments(text) : textSegments(text), { format: html ? 'html' : 'text', filename: filename || null });
}
