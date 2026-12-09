// Sends email through Resend's HTTP API. With no RESEND_API_KEY set, emails are
// written to the server log instead, which is handy for local development.
import { config } from './config.js';

export const outbox = []; // last few dev-mode emails, read by tests

export const mailEnabled = () => Boolean(config.resendKey);

export async function sendMail({ to, subject, text, html, replyTo }) {
  if (!config.resendKey) {
    outbox.push({ to, subject, text }); if (outbox.length > 50) outbox.shift();
    if (process.env.NODE_ENV !== 'test') console.log(`[mail:dev] to=${to} subject="${subject}"\n${text}\n`);
    return { dev: true };
  }
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST', signal: AbortSignal.timeout(8000),
    headers: { authorization: `Bearer ${config.resendKey}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: config.mailFrom, to: [to], subject, text, html, reply_to: replyTo, headers: { 'Auto-Submitted': 'auto-replied', 'X-Unmask-Reply': '1' } })
  });
  if (!res.ok) throw new Error(`Email failed (${res.status}): ${(await res.text()).slice(0, 200)}`);
  return res.json();
}

// Base URL for links in emails and share pages. In production this must come from
// APP_URL, never the request's Host header, so nobody can make us email out a link to their site.
export function baseUrl(req) {
  if (config.appUrl) return config.appUrl;
  if (config.isProd) throw new Error('Set APP_URL to your site address (e.g. https://unmask.onrender.com).');
  return `${req.protocol}://${req.get('host')}`;
}

const escHtml = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Simple branded email layout. All dynamic values are escaped.
export function layout(title, paragraphs, button) {
  const body = paragraphs.map(p => `<p style="margin:0 0 14px;font-size:15px;line-height:1.55;color:#15141a">${p}</p>`).join('');
  const btn = button ? `<p style="margin:22px 0"><a href="${escHtml(button.url)}" style="background:#6a1fd1;color:#fff;text-decoration:none;padding:12px 20px;border-radius:999px;font-weight:600;display:inline-block">${escHtml(button.label)}</a></p>` : '';
  return `<div style="font-family:Arial,Helvetica,sans-serif;max-width:560px;margin:0 auto;padding:24px">
<div style="background:#24104f;color:#fff;padding:14px 20px;border-radius:12px 12px 0 0;font-weight:700;font-size:18px">Unmask</div>
<div style="border:1px solid #e2ddec;border-top:0;border-radius:0 0 12px 12px;padding:22px 20px">
<h1 style="font-size:22px;margin:0 0 14px;color:#15141a">${escHtml(title)}</h1>${body}${btn}</div>
<p style="font-size:12px;color:#5d5a68;margin-top:14px">Unmask's checks lower risk but can't guarantee a message or file is safe.</p></div>`;
}
export { escHtml };
