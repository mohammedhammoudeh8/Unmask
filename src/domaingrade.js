// Domain email-security grader: checks the DNS records that stop other people from
// sending email as your domain, and explains how to fix each gap.
import { promises as dnsp } from 'dns';
import { request } from './net.js';

const COMMON_DKIM = ['google', 'selector1', 'selector2', 'default', 'k1', 'k2', 's1', 's2', 'dkim', 'mail', 'smtp', 'mxvault', 'zoho', 'fm1', 'protonmail', 'everlytickey1', 'mandrill', 'sendgrid', 'pm', 'resend'];
const PROVIDERS = [[/google\.com$|googlemail\.com$/, 'Google Workspace'], [/outlook\.com$|protection\.outlook\.com$/, 'Microsoft 365'], [/zoho\./, 'Zoho Mail'], [/protonmail\.ch$/, 'Proton Mail'], [/secureserver\.net$/, 'GoDaddy'], [/mimecast/, 'Mimecast'], [/pphosted\.com$/, 'Proofpoint'], [/messagingengine\.com$/, 'Fastmail'], [/icloud\.com$/, 'iCloud Mail']];

export function normalizeDomain(raw) {
  let d = String(raw || '').trim().toLowerCase();
  d = d.replace(/^[a-z]+:\/\//, '').replace(/^[^@]*@/, '').split(/[/?#:]/)[0].replace(/\.$/, '').replace(/^www\./, '');
  if (!/^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d)) return null;
  return d;
}

const txt = async (r, name) => { try { return (await r.resolveTxt(name)).map(parts => parts.join('')); } catch (e) { if (['ENODATA', 'ENOTFOUND'].includes(e.code)) return []; throw e; } };

// Counts DNS lookups an SPF record triggers (the limit is 10), following include: and redirect=.
async function spfLookups(r, record, depth = 0, seen = new Set()) {
  let n = 0;
  for (const term of record.split(/\s+/).slice(1)) {
    const t = term.replace(/^[+~?-]/, '');
    if (/^(a|mx|ptr|exists)(:|\/|$)/i.test(t)) n++;
    const inc = t.match(/^include:(.+)$/i) || t.match(/^redirect=(.+)$/i);
    if (inc) {
      n++;
      const dom = inc[1].toLowerCase();
      if (depth < 5 && !seen.has(dom)) {
        seen.add(dom);
        const sub = (await txt(r, dom).catch(() => [])).find(x => /^v=spf1\b/i.test(x));
        if (sub) n += await spfLookups(r, sub, depth + 1, seen);
      }
    }
    if (n > 30) break;
  }
  return n;
}

export async function gradeDomain(domain, { resolver = dnsp, fetchPolicy = defaultPolicyFetch } = {}) {
  const checks = [];
  const add = (key, status, title, detail, fix = null, points = 0) => checks.push({ key, status, title, detail, fix, points });

  // Mail servers
  let mx = [];
  try { mx = (await resolver.resolveMx(domain)).sort((a, b) => a.priority - b.priority); } catch (e) { if (!['ENODATA', 'ENOTFOUND'].includes(e.code)) throw e; }
  const nullMx = mx.length === 1 && mx[0].exchange === '';
  const receivesMail = mx.length > 0 && !nullMx;
  const provider = receivesMail ? (PROVIDERS.find(([re]) => mx.some(m => re.test(m.exchange.toLowerCase())))?.[1] || null) : null;
  if (receivesMail) add('mx', 'pass', 'Receives email', `Mail goes to ${mx.slice(0, 2).map(m => m.exchange).join(', ')}${provider ? ` (${provider})` : ''}.`);
  else add('mx', 'info', "Doesn't receive email", 'No mail servers are listed. Domains that never send email should still publish a strict SPF and DMARC record so nobody can fake mail from them.');

  // SPF
  const spfs = (await txt(resolver, domain)).filter(x => /^v=spf1\b/i.test(x));
  const spfFix = receivesMail ? (provider === 'Google Workspace' ? 'v=spf1 include:_spf.google.com ~all' : provider === 'Microsoft 365' ? 'v=spf1 include:spf.protection.outlook.com -all' : 'v=spf1 include:<your email provider> ~all') : 'v=spf1 -all';
  if (!spfs.length) add('spf', 'fail', 'No SPF record', "SPF lists which servers are allowed to send email for your domain. Without it, anyone can send mail that claims to be from you and receivers can't tell.", { type: 'TXT', name: domain, value: spfFix }, -30);
  else if (spfs.length > 1) add('spf', 'fail', 'More than one SPF record', 'Having two SPF records makes both invalid. Merge them into a single record.', { type: 'TXT', name: domain, value: 'Combine into one record that starts with v=spf1' }, -20);
  else {
    const s = spfs[0], all = (s.match(/([+~?-]?)all\b/i) || [])[1];
    const lookups = await spfLookups(resolver, s);
    if (all === '+' || (all === '' && /\ball\b/i.test(s))) add('spf', 'fail', 'SPF allows anyone to send (+all)', '"+all" tells receivers that every server on the internet may send as you, which defeats the point of SPF.', { type: 'TXT', name: domain, value: s.replace(/\+?all\b/i, '~all') }, -30);
    else if (all === '?') add('spf', 'warn', 'SPF is neutral (?all)', '"?all" gives no instruction for unlisted servers, so it offers almost no protection.', { type: 'TXT', name: domain, value: s.replace(/\?all\b/i, '~all') }, -15);
    else if (!all) add('spf', 'warn', 'SPF has no "all" rule', 'Without an "all" rule at the end, mail from unlisted servers is not flagged.', { type: 'TXT', name: domain, value: s + ' ~all' }, -10);
    else add('spf', 'pass', `SPF is set (${all}all)`, `${all === '-' ? 'Unlisted servers are rejected.' : 'Unlisted servers are marked as suspicious.'} Record: ${s}`);
    if (lookups > 10) add('spf_lookups', 'fail', `SPF needs ${lookups} DNS lookups (limit is 10)`, 'Receivers stop at 10 lookups and treat the record as broken ("permerror"), so SPF stops protecting you. Remove unused include: entries or use a flattening service.', null, -15);
  }

  // DMARC
  const dmarc = (await txt(resolver, '_dmarc.' + domain)).find(x => /^v=DMARC1\b/i.test(x));
  const tag = (rec, t) => (rec.match(new RegExp(`(?:^|;)\\s*${t}\\s*=\\s*([^;]+)`, 'i')) || [])[1]?.trim();
  const dmarcFix = { type: 'TXT', name: '_dmarc.' + domain, value: `v=DMARC1; p=${receivesMail ? 'quarantine' : 'reject'}; rua=mailto:dmarc-reports@${domain}` };
  if (!dmarc) add('dmarc', 'fail', 'No DMARC record', 'DMARC tells receivers what to do with mail that fails SPF and DKIM checks for your domain. Without it, spoofed email using your exact address usually still gets delivered.', dmarcFix, -30);
  else {
    const p = (tag(dmarc, 'p') || '').toLowerCase(), pct = Number(tag(dmarc, 'pct') || 100), rua = tag(dmarc, 'rua');
    if (p === 'reject' || p === 'quarantine') add('dmarc', 'pass', `DMARC policy: ${p}`, `Mail that fails authentication is ${p === 'reject' ? 'rejected' : 'sent to spam'}. Record: ${dmarc}`);
    else add('dmarc', 'warn', 'DMARC is in monitor mode (p=none)', 'p=none only collects reports. Spoofed mail is still delivered. Once your reports show your real mail passing, move to quarantine, then reject.', { ...dmarcFix, value: dmarc.replace(/p\s*=\s*none/i, 'p=quarantine') }, -15);
    if (pct < 100) add('dmarc_pct', 'warn', `DMARC only applies to ${pct}% of mail`, 'The pct tag means the policy is skipped for the rest. Raise it to 100 when you can.', null, -5);
    if (!rua) add('dmarc_rua', 'warn', 'No DMARC reports', 'Add rua=mailto:... so you get daily reports showing who is sending as your domain, including anyone faking it.', { ...dmarcFix, value: dmarc.replace(/;?\s*$/, `; rua=mailto:dmarc-reports@${domain}`) }, -3);
  }

  // A domain with no mail, SPF or DMARC records might not exist at all.
  if (!mx.length && !spfs.length && !dmarc && typeof resolver.resolveNs === 'function') {
    try { await resolver.resolveNs(domain); } catch (e) { if (e.code === 'ENOTFOUND') throw Object.assign(new Error('nx'), { code: 'NXDOMAIN' }); }
  }

  // DKIM (selectors can't be listed, so try common ones)
  if (receivesMail || spfs.length) {
    const found = [];
    await Promise.all(COMMON_DKIM.map(async sel => { const r = await txt(resolver, `${sel}._domainkey.${domain}`).catch(() => []); if (r.some(x => /p=/i.test(x) || /v=DKIM1/i.test(x))) found.push(sel); }));
    if (found.length) add('dkim', 'pass', 'DKIM signing found', `Found DKIM keys for selector${found.length > 1 ? 's' : ''}: ${found.join(', ')}. Mail from you is digitally signed.`);
    else add('dkim', 'warn', "Couldn't find DKIM", `DKIM digitally signs your mail. We checked ${COMMON_DKIM.length} common selectors and found none. Your provider may use a custom one, so check its admin console for "DKIM" and turn it on.`, null, -5);
  }

  // MTA-STS and TLS reporting (receiving-side encryption)
  if (receivesMail) {
    const sts = (await txt(resolver, '_mta-sts.' + domain)).find(x => /^v=STSv1/i.test(x));
    if (sts) {
      const policy = await fetchPolicy(domain).catch(() => null);
      const mode = policy?.match(/mode:\s*(\w+)/i)?.[1];
      add('mta_sts', policy ? 'pass' : 'warn', policy ? `MTA-STS enabled (mode: ${mode || 'unknown'})` : 'MTA-STS record without a policy file', policy ? 'Other mail servers must use encrypted, verified connections when delivering to you.' : `The DNS record exists but https://mta-sts.${domain}/.well-known/mta-sts.txt couldn't be read.`, null, policy ? 0 : -2);
    } else add('mta_sts', 'info', 'No MTA-STS', 'MTA-STS forces encrypted delivery of email to you. It is an extra layer that is good to have once SPF, DKIM and DMARC are solid.', { type: 'TXT', name: '_mta-sts.' + domain, value: 'v=STSv1; id=20260101 (plus a policy file at https://mta-sts.' + domain + '/.well-known/mta-sts.txt)' }, -3);
    const tlsrpt = (await txt(resolver, '_smtp._tls.' + domain)).find(x => /^v=TLSRPTv1/i.test(x));
    if (!tlsrpt) add('tls_rpt', 'info', 'No TLS reporting', 'TLS-RPT sends you reports when other servers have trouble delivering mail to you securely.', { type: 'TXT', name: '_smtp._tls.' + domain, value: `v=TLSRPTv1; rua=mailto:tls-reports@${domain}` }, -2);
    else add('tls_rpt', 'pass', 'TLS reporting on', 'You get reports about encrypted delivery problems.');
  }

  // BIMI (brand logo in inboxes): nice to have, never penalized
  const bimi = (await txt(resolver, 'default._bimi.' + domain)).find(x => /^v=BIMI1/i.test(x));
  if (bimi) add('bimi', 'pass', 'BIMI logo published', 'Supporting inboxes can show your logo next to your mail.');

  const score = Math.max(0, 100 + checks.reduce((s, c) => s + c.points, 0));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';
  const order = { fail: 0, warn: 1, info: 2, pass: 3 };
  checks.sort((a, b) => order[a.status] - order[b.status]);
  const fails = checks.filter(c => c.status === 'fail').length;
  const summary = grade === 'A' ? 'Strong protection against people sending email as this domain.' : fails ? `Someone could likely send convincing fake email as ${domain}. Fix the red items first.` : 'Decent protection, with a few gaps worth closing.';
  return { domain, grade, score, summary, receivesMail, provider, checks: checks.map(({ points, ...c }) => c), checkedAt: new Date().toISOString() };
}

async function defaultPolicyFetch(domain) {
  const r = await request(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, { timeout: 5000, maxBytes: 8192, allowHttp: false });
  return r.status === 200 && /version:\s*STSv1/i.test(r.body) ? r.body : null;
}
