// File parsers for Prompt X-Ray: Word (.docx) and PDF -> segments.
import JSZip from 'jszip';
import { getDocument, OPS } from 'pdfjs-dist/legacy/build/pdf.mjs';
import { analyzeSegments, scanText } from './xray.js';

const xmlText = s => s.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16))).replace(/&amp;/g, '&');

export async function docxSegments(buf) {
  const zip = await JSZip.loadAsync(buf);
  const doc = zip.file('word/document.xml');
  if (!doc) throw new UserError("That doesn't look like a Word (.docx) file.");
  const xml = await doc.async('string');
  const segs = [];
  for (const p of xml.match(/<w:p[ >][\s\S]*?<\/w:p>/g) || []) {
    for (const r of p.match(/<w:r[ >][\s\S]*?<\/w:r>/g) || []) {
      const pr = (r.match(/<w:rPr>[\s\S]*?<\/w:rPr>/) || [''])[0];
      let hidden = null;
      if (/<w:vanish\s*\/>|<w:vanish\s+w:val="(true|1|on)"/.test(pr)) hidden = 'Word hidden-text setting';
      const color = (pr.match(/<w:color\s+w:val="([0-9A-Fa-f]{6})"/) || [])[1];
      if (!hidden && color && /^(FFFFFF|FEFEFE|FDFDFD)$/i.test(color)) hidden = 'white text';
      const sz = (pr.match(/<w:sz\s+w:val="(\d+)"/) || [])[1];
      if (!hidden && sz && +sz <= 4) hidden = `tiny text (${+sz / 2}pt)`;
      let t = '';
      for (const m of r.matchAll(/<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>|<w:tab\/>|<w:br\/>/g)) t += m[1] !== undefined ? xmlText(m[1]) : m[0] === '<w:tab/>' ? '\t' : '\n';
      if (t) segs.push({ text: t, hidden });
    }
    segs.push({ text: '\n', hidden: null });
  }
  const comments = zip.file('word/comments.xml');
  if (comments) for (const c of (await comments.async('string')).match(/<w:comment[ >][\s\S]*?<\/w:comment>/g) || []) {
    const t = [...c.matchAll(/<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>/g)].map(m => xmlText(m[1])).join('');
    if (t.trim()) segs.push({ text: t, hidden: 'Word comment', block: true });
  }
  const core = zip.file('docProps/core.xml');
  if (core) for (const m of (await core.async('string')).matchAll(/<(dc:description|cp:keywords|dc:subject|dc:title)[^>]*>([\s\S]*?)<\/\1>/g)) {
    const t = xmlText(m[2]); if (t.length > 25) segs.push({ text: t, hidden: `document properties (${m[1].split(':')[1]})`, block: true });
  }
  return segs;
}

// PDF: walk each page's drawing operators to catch text drawn invisibly
// (render mode 3), in white, or at a tiny size, plus annotations and metadata.
const isWhite = args => {
  if (typeof args[0] === 'string') return /^#?(fff|ffffff|fefefe|fdfdfd)$/i.test(args[0]);
  const v = args.map(Number);
  if (v.length === 1) return v[0] >= 0.98 || v[0] >= 250;
  if (v.length === 3) return v.every(x => x >= 0.98) || v.every(x => x >= 250);
  if (v.length === 4) return v.every(x => x <= 0.02);
  return false;
};

export async function pdfSegments(buf, { maxPages = 50 } = {}) {
  let pdf;
  try { pdf = await getDocument({ data: new Uint8Array(buf), isEvalSupported: false, disableFontFace: true, useSystemFonts: false, verbosity: 0 }).promise; }
  catch (e) { throw new UserError(/password/i.test(e.message) ? 'That PDF is password-protected.' : "Couldn't read that PDF."); }
  const segs = [];
  try {
    const meta = await pdf.getMetadata().catch(() => null);
    for (const k of ['Subject', 'Keywords', 'Title']) { const v = meta?.info?.[k]; if (typeof v === 'string' && v.length > 25) segs.push({ text: v, hidden: `document properties (${k.toLowerCase()})`, block: true }); }
    const pages = Math.min(pdf.numPages, maxPages);
    for (let i = 1; i <= pages; i++) {
      const page = await pdf.getPage(i);
      const ops = await page.getOperatorList();
      const stack = []; let g = { white: false, mode: 0, size: 12, tm: 1, ctm: 1 };
      let cur = null;
      const emit = (t, hidden) => { if (cur && cur.hidden === hidden) cur.text += t; else { cur = { text: t, hidden }; segs.push(cur); } };
      const reason = () => g.mode === 3 || g.mode === 7 ? 'invisible PDF text' : g.white ? 'white text' : Math.abs(g.size * g.tm * g.ctm) < 1.5 ? `tiny text (${Math.abs(g.size * g.tm * g.ctm).toFixed(1)}pt)` : null;
      for (let j = 0; j < ops.fnArray.length; j++) {
        const fn = ops.fnArray[j], a = ops.argsArray[j] || [];
        switch (fn) {
          case OPS.save: stack.push({ ...g }); break;
          case OPS.restore: if (stack.length) g = stack.pop(); break;
          case OPS.transform: g.ctm *= Math.hypot(a[0], a[1]) || 1; break;
          case OPS.setFillRGBColor: case OPS.setFillGray: case OPS.setFillCMYKColor: case OPS.setFillColor: case OPS.setFillColorN: g.white = isWhite(a); break;
          case OPS.setTextRenderingMode: g.mode = a[0]; break;
          case OPS.setFont: g.size = a[1]; break;
          case OPS.setTextMatrix: g.tm = Math.hypot(a[0], a[1]) || 1; if (cur) emit(' ', null); break;
          case OPS.beginText: g.tm = 1; break;
          case OPS.nextLine: case OPS.nextLineShowText: case OPS.setLeadingMoveText: emit('\n', null); break;
          case OPS.moveText: if (a[1]) emit('\n', null); else if (a[0] > 1) emit(' ', null); break;
          case OPS.showText: case OPS.showSpacedText: {
            let t = '';
            for (const gl of a[0] || []) { if (typeof gl === 'number') { if (gl < -200) t += ' '; } else if (gl) t += gl.unicode || ''; }
            if (t) emit(t, reason());
            break;
          }
          default:
        }
      }
      emit('\n\n', null);
      for (const an of await page.getAnnotations().catch(() => [])) {
        const t = an.contentsObj?.str || an.contents || '';
        if (t && t.trim()) segs.push({ text: t, hidden: 'PDF annotation', block: true });
      }
      page.cleanup();
    }
    if (pdf.numPages > maxPages) segs.push({ text: `\n[Only the first ${maxPages} of ${pdf.numPages} pages were scanned.]`, hidden: null });
  } finally { await pdf.destroy(); }
  return segs;
}

export class UserError extends Error { constructor(m) { super(m); this.status = 400; } }

const TEXT_EXT = /\.(txt|md|markdown|html?|eml|json|csv|xml|rtf|log)$/i;

// Entry point for uploaded files.
export async function scanFile(buf, filename = 'file') {
  if (/\.docx$/i.test(filename) || (buf[0] === 0x50 && buf[1] === 0x4b && /\.docx$/i.test(filename))) return analyzeSegments(await docxSegments(buf), { format: 'docx', filename });
  if (/\.pdf$/i.test(filename) || buf.subarray(0, 5).toString() === '%PDF-') return analyzeSegments(await pdfSegments(buf), { format: 'pdf', filename });
  if (TEXT_EXT.test(filename) || !buf.subarray(0, 2000).includes(0)) return scanText(buf.toString('utf8'), filename);
  throw new UserError('Unsupported file type. Use .txt, .md, .html, .eml, .json, .csv, .docx or .pdf.');
}
