// Phish Check engine: scores an email or text message for phishing signs.
// Pure function, no network access. Link reputation is added by the API layer.

export const BRANDS = {
  paypal: ['paypal.com', 'paypal.me'], apple: ['apple.com', 'icloud.com', 'me.com'],
  microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com', 'office365.com', 'sharepoint.com'],
  amazon: ['amazon.com', 'amazon.co.uk', 'amazon.ca', 'amazonses.com', 'a.co'], netflix: ['netflix.com'],
  google: ['google.com', 'gmail.com', 'youtube.com', 'goo.gl'], chase: ['chase.com', 'jpmorgan.com'],
  wellsfargo: ['wellsfargo.com', 'wf.com'], bankofamerica: ['bankofamerica.com', 'bofa.com'],
  usps: ['usps.com', 'usps.gov'], ups: ['ups.com'], fedex: ['fedex.com'], dhl: ['dhl.com'], irs: ['irs.gov'],
  docusign: ['docusign.com', 'docusign.net'], coinbase: ['coinbase.com'], venmo: ['venmo.com'], zelle: ['zellepay.com'],
  facebook: ['facebook.com', 'facebookmail.com', 'meta.com'], instagram: ['instagram.com'], linkedin: ['linkedin.com'],
  dropbox: ['dropbox.com'], adobe: ['adobe.com'], walmart: ['walmart.com'], geeksquad: ['bestbuy.com', 'geeksquad.com'],
  norton: ['norton.com', 'gen.digital'], mcafee: ['mcafee.com'], ebay: ['ebay.com']
};
const NAMES = [['PayPal', /paypal/i, 'paypal'], ['Apple', /\bapple\b|icloud/i, 'apple'], ['Microsoft', /microsoft|office ?365/i, 'microsoft'], ['Amazon', /amazon/i, 'amazon'], ['Netflix', /netflix/i, 'netflix'], ['Chase', /\bchase (bank|account|card|online)/i, 'chase'], ['Wells Fargo', /wells ?fargo/i, 'wellsfargo'], ['Bank of America', /bank of america/i, 'bankofamerica'], ['USPS', /\busps\b|postal service/i, 'usps'], ['UPS', /\bUPS\b/, 'ups'], ['FedEx', /fedex/i, 'fedex'], ['DHL', /\bdhl\b/i, 'dhl'], ['the IRS', /\bIRS\b|internal revenue/i, 'irs'], ['DocuSign', /docusign/i, 'docusign'], ['Coinbase', /coinbase/i, 'coinbase'], ['Venmo', /venmo/i, 'venmo'], ['Zelle', /\bzelle\b/i, 'zelle'], ['Facebook', /facebook/i, 'facebook'], ['Instagram', /instagram/i, 'instagram'], ['LinkedIn', /linkedin/i, 'linkedin'], ['Dropbox', /dropbox/i, 'dropbox'], ['Adobe', /adobe/i, 'adobe'], ['Walmart', /walmart/i, 'walmart'], ['Geek Squad', /geek ?squad/i, 'geeksquad'], ['Norton', /norton/i, 'norton'], ['McAfee', /mcafee/i, 'mcafee'], ['eBay', /\bebay\b/i, 'ebay']];
const LABEL = Object.fromEntries(NAMES.map(n => [n[2], n[0]]));
const FREE = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'aol.com', 'icloud.com', 'proton.me', 'protonmail.com', 'gmx.com', 'mail.com', 'yandex.com'];
const SHORT = ['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly', 'shorturl.at', 'ow.ly', 'buff.ly', 'tiny.cc', 's.id', 't.ly', 'rebrand.ly', 'v.gd'];
const RISKY_TLD = ['zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'live', 'shop', 'online', 'site', 'icu', 'cfd', 'sbs', 'rest', 'buzz', 'monster', 'cam', 'lol', 'quest', 'support', 'help'];

const PHRASES = [
  { id: 'cred', sev: 'high', w: 18, re: /\b(verify your (account|identity|information|details)|confirm your (password|account|identity|details|billing)|update your (payment|billing|account) (info|information|details|method)|enter your (password|pin|ssn)|social security number|(one-time|verification) (code|passcode))\b/gi, t: 'Asks you to hand over login or personal details', why: 'Real companies almost never ask you to "verify" or "confirm" a password or code through a link in a message. This is the core move of credential phishing.' },
  { id: 'pay', sev: 'high', w: 18, re: /\b(gift ?cards?|wire transfer|bitcoin|crypto(currency)?|western union|moneygram|cash ?app|send (the )?payment|outstanding (balance|invoice)|overdue (payment|invoice))\b/gi, t: 'Pushes an unusual way to pay', why: 'Gift cards, wire transfers and crypto are hard to trace and impossible to reverse, which is why scammers ask for them.' },
  { id: 'threat', sev: 'medium', w: 15, re: /\b(suspended|locked|deactivat(ed|ion)|limited|restricted|disabled|unusual (sign-?in|login|activity)|unauthori[sz]ed (access|login|transaction|charge)|will be (closed|terminated|deleted)|legal action)\b/gi, t: 'Threatens your account', why: 'Scare tactics like "your account is locked" are meant to make you panic and click before you think.' },
  { id: 'urgent', sev: 'medium', w: 12, re: /\b(immediately|urgent(ly)?|within (12|24|48|72) hours|act now|right away|final (notice|warning)|expires? (today|soon)|last chance|as soon as possible)\b/gi, t: 'Creates a false deadline', why: 'A ticking clock is a pressure tactic. Real problems can wait the five minutes it takes to check through the official site or app.' },
  { id: 'ship', sev: 'medium', w: 12, re: /\b((package|parcel|shipment|delivery) (could not|cannot|was unable|is on hold|has been held|failed)|redelivery|incomplete (address|shipping))\b/gi, t: 'Fake delivery problem', why: '"Your package is on hold" texts are among the most common scams. Carriers don\'t text links asking you to fix an address or pay a fee.' },
  { id: 'prize', sev: 'medium', w: 12, re: /\b(you('ve| have) won|winner|claim your (prize|reward|refund)|free (iphone|gift)|lottery|you have been selected)\b/gi, t: 'Too-good-to-be-true offer', why: 'Unexpected prizes and refunds are bait to get you to click or pay a "processing fee."' },
  { id: 'qr', sev: 'medium', w: 12, re: /\b(scan (the|this) qr|qr code)\b/gi, t: 'Sends you to a QR code', why: 'QR codes hide where a link really goes and move you to your phone, where security filters are weaker. This trick is called "quishing."' },
  { id: 'charge', sev: 'medium', w: 12, re: /\b(has been (renewed|charged)|was charged|auto-?renew(ed|al)|will be charged)\b/gi, t: 'Surprise charge you never made', why: 'A charge you don\'t recognize is designed to make you upset enough to call or click right away. Check your actual bank or card app instead.' },
  { id: 'greet', sev: 'low', w: 8, re: /\bdear (valued )?(customer|user|client|member|account holder|sir ?\/ ?madam|sir or madam)\b/gi, t: 'Generic greeting', why: 'Companies you have an account with usually use your name. A generic greeting suggests a mass-mailed message.' },
  { id: 'secret', sev: 'medium', w: 10, re: /\b(don'?t tell anyone|keep this (confidential|between us)|do not share this with)\b/gi, t: 'Asks you to keep it secret', why: 'Secrecy cuts you off from someone who could warn you. It shows up a lot in boss-impersonation and romance scams.' }
];

const ORDER = ['high', 'medium', 'low'];
const lev = (a, b) => { const d = Array.from({ length: a.length + 1 }, (_, i) => [i]); for (let j = 1; j <= b.length; j++) d[0][j] = j; for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); return d[a.length][b.length]; };
const norm = s => s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/[1|]/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/4/g, 'a');
export const regDom = h => { const p = h.split('.'); return p.length > 2 && /^(co|com|org|net|gov|ac|edu)$/.test(p[p.length - 2]) && p[p.length - 1].length === 2 ? p.slice(-3).join('.') : p.slice(-2).join('.'); };
const legitFor = (h, k) => BRANDS[k].some(d => h === d || h.endsWith('.' + d));
const anyLegit = h => Object.keys(BRANDS).some(k => legitFor(h, k));
const brandInHost = h => { const t = h.split(/[.-]/); return Object.keys(BRANDS).find(k => !legitFor(h, k) && t.some(x => x === k || (k.length >= 5 && x.includes(k)))); };
const lookalike = h => { const lab = regDom(h).split('.')[0]; const n = norm(lab); return Object.keys(BRANDS).find(k => !legitFor(h, k) && lab !== k && (n === k || (k.length >= 5 && lev(lab, k) <= (k.length >= 8 ? 2 : 1)))); };
export const isOfficial = anyLegit;
// Risk of a single hostname on its own (used by the link inspector).
export function hostRisk(h) {
  h = String(h || '').toLowerCase();
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) return { title: 'Goes to a bare IP address', explanation: 'Legitimate companies link to their own named website, not a string of numbers.' };
  if (h.includes('xn--')) return { title: 'Uses disguised characters', explanation: 'The address contains foreign letters that can look identical to normal ones.' };
  const b = brandInHost(h);
  if (b) return { title: `Pretends to be ${LABEL[b] || b}`, explanation: `This goes to ${regDom(h)}, not ${BRANDS[b][0]}.` };
  const lk = lookalike(h);
  if (lk) return { title: `Lookalike of ${LABEL[lk] || lk}`, explanation: `${regDom(h)} is one or two characters away from ${BRANDS[lk][0]}.` };
  return null;
}
const reEsc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export const URL_RE = /\b((?:https?:\/\/|www\.)[^\s<>"'\])]+|(?<![@\w.-])[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|info|xyz|top|zip|mov|click|live|shop|online|site|support|help|link|io|co|me|ly|gl|us|biz|app|icu|cfd|sbs|tk|ml|ga|cf|gq|ru|cn)(?:\/[^\s<>"')\]]*)?)/gi;

export function verdictFor(score) {
  if (score >= 50) return { level: 'high', label: 'Likely phishing', advice: "Treat this as a scam. Don't click, reply or call." };
  if (score >= 20) return { level: 'medium', label: 'Suspicious', advice: 'Some warning signs. Verify through the official app or website before doing anything.' };
  return { level: 'low', label: 'No major red flags', advice: 'Nothing obvious stood out, but stay alert if it asks for money or logins.' };
}

export function analyzePhish(text) {
  text = String(text || '');
  const F = new Map(), R = [], good = [];
  const add = (id, severity, weight, title, explanation, evidence) => { if (!F.has(id)) F.set(id, { id: id.split(':')[0], severity, weight, title, explanation, evidence: evidence || null }); };
  const mark = (re, sev, base, src) => { re.lastIndex = 0; let m; const out = []; while ((m = re.exec(src))) { const s = base + m.index; R.push([s, s + m[0].length, sev]); out.push(m[0]); if (!m[0].length) re.lastIndex++; } return out; };

  let headers = '', bodyStart = 0;
  if (/^(from|to|subject|received|return-path|reply-to|date|delivered-to|message-id|authentication-results|mime-version|x-[\w-]+):/i.test(text.trimStart())) {
    const e = text.search(/\r?\n[ \t]*\r?\n/);
    headers = e < 0 ? text : text.slice(0, e); bodyStart = e < 0 ? text.length : e;
  }
  const body = text.slice(bodyStart);
  const hv = n => { const m = headers.match(new RegExp('^' + n + ':[ \\t]*(.*(?:\\r?\\n[ \\t]+.*)*)', 'im')); return m ? m[1].replace(/\s+/g, ' ').trim() : ''; };
  const addr = v => { const m = v.match(/<([^>]+)>/) || v.match(/[\w.+-]+@[\w.-]+/); return m ? (m[1] || m[0]).toLowerCase() : ''; };
  const dom = a => a.includes('@') ? a.split('@')[1].replace(/[>\s]/g, '') : '';

  let sender = { state: 'not_provided', spf: null, dkim: null, dmarc: null, from: null };
  if (headers) {
    const from = hv('From'), fa = addr(from), fd = dom(fa), disp = from.replace(/<[^>]*>/, '').replace(/["']/g, '').trim(), subj = hv('Subject');
    const rt = dom(addr(hv('Reply-To'))), rp = dom(addr(hv('Return-Path')));
    const auth = (headers.match(/^Authentication-Results:.*(?:\r?\n[ \t]+.*)*/gim) || []).join(' ');
    const spf = (auth.match(/spf=(\w+)/i) || [])[1] || null, dkim = (auth.match(/dkim=(\w+)/i) || [])[1] || null, dmarc = (auth.match(/dmarc=(\w+)/i) || [])[1] || null;
    sender = { state: auth ? 'checked' : 'partial', spf, dkim, dmarc, from: fa || null };
    if (/fail|softfail/i.test(spf || '')) { add('spf', 'high', 18, 'Sender failed the SPF check', `SPF lists which servers may send mail for a domain. This message came from a server that isn't on the list (spf=${spf}).`, 'spf=' + spf); sender.state = 'failed'; mark(/spf=(soft)?fail/gi, 'high', 0, text); }
    if (/fail|none/i.test(dkim || '')) { add('dkim', 'medium', 12, 'No valid DKIM signature', `DKIM is a digital signature proving the message wasn't altered and really came from the domain. Here it's ${dkim}.`, 'dkim=' + dkim); sender.state = 'failed'; mark(/dkim=(fail|none)/gi, 'medium', 0, text); }
    if (/fail/i.test(dmarc || '')) { add('dmarc', 'high', 22, 'Failed DMARC: the "From" domain is not verified', "DMARC ties SPF and DKIM to the address you see. A fail means the sender couldn't prove it owns the From address.", 'dmarc=' + dmarc); sender.state = 'failed'; mark(/dmarc=fail/gi, 'high', 0, text); }
    if (/pass/i.test(spf || '') && /pass/i.test(dkim || '') && /pass/i.test(dmarc || '')) good.push({ title: 'Sender passed SPF, DKIM and DMARC', explanation: `The mail really came from ${fd || 'the sending domain'}. That proves who sent it, not that they're honest, so still check the domain itself.` });
    if (fd) {
      const b = brandInHost(fd) || lookalike(fd);
      if (b) { add('from_lookalike', 'high', 22, `Sender's address imitates ${LABEL[b] || b}`, `The email comes from ${fd}. Real ${LABEL[b] || b} email comes from ${BRANDS[b][0]}. Scammers register lookalike domains to fool a quick glance.`, fd); mark(new RegExp(reEsc(fd), 'gi'), 'high', 0, text); }
      const claim = NAMES.find(n => n[1].test(disp + ' ' + subj));
      if (claim && !legitFor(fd, claim[2]) && !b) {
        const free = FREE.includes(fd);
        add('from_name', 'high', 22, free ? `Claims to be ${claim[0]} but uses a free ${fd} account` : `Name says ${claim[0]}, address doesn't`, `The display name or subject says ${claim[0]}, but the actual address is ${fa}. Display names can be set to anything. Only the part after @ counts.`, fa);
      }
      if (rt && regDom(rt) !== regDom(fd)) { add('reply_to', 'medium', 15, 'Replies go somewhere else', `Hitting Reply would send your answer to ${rt}, not ${fd}. Scammers do this so they get your reply even when the From address is spoofed.`, 'Reply-To: ' + rt); mark(/^Reply-To:.*$/gim, 'medium', 0, text); }
      if (rp && regDom(rp) !== regDom(fd) && !anyLegit(rp)) add('return_path', 'low', 6, "Bounce address doesn't match the sender", `The hidden Return-Path is ${rp}, a different domain from ${fd}. Bulk mailers sometimes do this legitimately, but combined with other flags it's a warning sign.`, 'Return-Path: ' + rp);
    }
  }

  const links = [];
  const ure = new RegExp(URL_RE.source, 'gi');
  let m;
  while ((m = ure.exec(body))) {
    const raw = m[0].replace(/[.,;:!?]+$/, '');
    let u; try { u = new URL(/^https?:/i.test(raw) ? raw : 'http://' + raw); } catch { continue; }
    const h = u.hostname.toLowerCase(), s = bodyStart + m.index, e = s + raw.length;
    const L = { url: u.href, text: raw, host: h, start: s, end: e, severity: null, official: anyLegit(h) };
    if (links.length < 50) links.push(L);
    const flag = (id, sev, w, t, why) => { add(id + ':' + h, sev, w, t, why, raw); if (L.severity !== 'high') L.severity = sev === 'high' ? 'high' : (L.severity || sev); };
    if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) flag('ip_link', 'high', 18, 'Link goes to a bare IP address', 'Legitimate companies link to their own named website, not a string of numbers.');
    if (h.includes('xn--')) flag('punycode', 'high', 20, 'Link uses disguised characters', '"xn--" means the address contains foreign letters that can look identical to normal ones, like a Cyrillic "а" posing as "a".');
    if (u.username || /^https?:\/\/[^/]*@/i.test(raw)) flag('at_trick', 'high', 18, 'Link hides its real destination with "@"', 'Everything before an @ in a web address is ignored. "paypal.com@evil.site" actually goes to evil.site.');
    const b = brandInHost(h);
    if (b) flag('brand_link', 'high', 22, `Link pretends to be ${LABEL[b] || b}`, `This link goes to ${regDom(h)}, not ${BRANDS[b][0]}. Putting a brand name at the front of an address (${h}) is a classic trick. What matters is the end of the domain.`);
    else { const lk = lookalike(h); if (lk) flag('lookalike_link', 'high', 22, `Lookalike of ${LABEL[lk] || lk}`, `${regDom(h)} is one or two characters away from ${BRANDS[lk][0]}. Swaps like 1 for l or rn for m are easy to miss.`); }
    if (SHORT.includes(h)) flag('shortener', 'medium', 10, 'Shortened link hides where it goes', `${h} links can point anywhere. You can't see the real destination until you've already clicked.`);
    const tld = h.split('.').pop();
    if (RISKY_TLD.includes(tld)) flag('risky_tld', 'medium', 10, `Uses a ".${tld}" address`, `Cheap domain endings like .${tld} are heavily abused for throwaway scam sites. Not every one is bad, but big companies rarely use them.`);
    if (!anyLegit(h) && /(log-?in|sign-?in|verify|secure|account|update|wallet|password|billing)/i.test(h + u.pathname) && !b) flag('login_lure', 'medium', 10, 'Login-style link on an unknown site', 'The address uses words like "login", "verify" or "secure" but isn\'t on the company\'s real domain.');
    if (/^http:\/\//i.test(raw)) flag('no_https', 'low', 4, "Link isn't encrypted", 'It starts with http:// instead of https://. Anything typed on that page could be read in transit.');
    if (h.split('.').length >= 5) flag('deep_subdomain', 'low', 5, 'Unusually long chain of subdomains', 'Long chains like a.b.c.d.site.com are often used to push the real domain out of view on a phone screen.');
    const hs = L.severity || (L.official ? null : 'low');
    if (hs) R.push([s, e, hs]);
  }

  const are = /<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  while ((m = are.exec(text))) { try { const hh = new URL(m[1]).hostname, shown = (m[2].replace(/<[^>]+>/g, '').match(/([a-z0-9-]+\.)+[a-z]{2,}/i) || [])[0]; if (shown && regDom(shown.toLowerCase()) !== regDom(hh)) add('anchor_mismatch:' + hh, 'high', 20, 'Link text lies about the destination', `The link shows ${shown} but actually opens ${hh}.`, shown + ' → ' + hh); } catch { /* bad URL */ } }

  const keys = [...F.keys()];
  for (const n of NAMES.filter(n => n[1].test(body))) {
    if (links.length && !links.some(l => legitFor(l.host, n[2])) && !keys.some(k => k.startsWith('brand_link:') || k.startsWith('lookalike_link:')))
      add('brand_no_link:' + n[2], 'medium', 12, `Talks about ${n[0]}, but no link goes to ${n[0]}`, `None of the links point to ${BRANDS[n[2]][0]}. A real ${n[0]} message would link to its own site.`, links.map(l => l.host).slice(0, 2).join(', '));
  }

  for (const p of PHRASES) { const hits = mark(p.re, p.sev, bodyStart, body); if (hits.length) add(p.id, p.sev, p.w, p.t, p.why, [...new Set(hits.map(x => x.toLowerCase()))].slice(0, 3).join(' · ')); }

  const PH = /(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]\d{4}/g;
  const ph = body.match(PH);
  if (ph && /\b(call|contact|dial|reach)\b/i.test(body) && /\b(renew(ed|al)?|subscription|charged|order|cancel|refund|invoice)\b/i.test(body)) {
    add('callback', 'high', 40, 'Callback scam pattern', 'A surprise charge plus a phone number to "cancel" is a well-known setup. The person who answers will try to get remote access to your computer or your bank login. Never call a number from the message; look up the company yourself.', ph[0]);
    mark(PH, 'high', bodyStart, body);
  }
  const plain = body.replace(new RegExp(URL_RE.source, 'gi'), ' ');
  const att = plain.match(/\b[\w-]+\.(html?|zip|rar|7z|iso|img|exe|scr|js|vbs|bat|lnk|one|xlsm|docm)\b/i);
  if (att) { add('attachment', 'high', 18, 'Risky attachment type', `${att[0]} is a file type that can run code or open a fake login page. Don't open it unless you were expecting exactly that file.`, att[0]); mark(new RegExp(reEsc(att[0]), 'g'), 'high', bodyStart, body); }

  const findings = [...F.values()].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.weight - a.weight);
  return finalize(findings, { tool: 'phish', links, sender, goodSigns: good, highlights: R.sort((a, b) => a[0] - b[0]), length: text.length });
}

// Shared by the API layer when reputation adds findings.
export function finalize(findings, rest) {
  const score = Math.max(0, Math.min(100, findings.reduce((s, f) => s + f.weight, 0)));
  return { ...rest, score, verdict: verdictFor(score), findings };
}
