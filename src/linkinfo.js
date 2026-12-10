// Link intelligence: how old a domain is (RDAP), its HTTPS certificate, and, only
// when someone asks, where a link really leads (redirect chain, page signals).
import { q } from './db.js';
import { sha256 } from './auth.js';
import { request, certInfo } from './net.js';
import { regDom, hostRisk, isOfficial } from './engine/phish.js';

const DAY = 864e5;
export const linkIntelEnabled = () => process.env.LINK_INTEL !== 'off';

async function cached(key, ttlHours, fn) {
  const h = sha256(key);
  const row = (await q(`SELECT result FROM url_cache WHERE url_hash = $1 AND checked_at > now() - ($2 || ' hours')::interval`, [h, String(ttlHours)])).rows[0];
  if (row) return row.result;
  const val = await fn();
  if (val && !val.error) await q('INSERT INTO url_cache (url_hash, result) VALUES ($1, $2) ON CONFLICT (url_hash) DO UPDATE SET result = $2, checked_at = now()', [h, val]);
  return val;
}

// Registration date from RDAP, the modern WHOIS. rdap.org forwards to the right registry.
export function domainAge(domain) {
  return cached('rdap:' + domain, 24 * 7, async () => {
    try {
      const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { signal: AbortSignal.timeout(6000), headers: { accept: 'application/rdap+json' } });
      if (res.status === 404) return { registered: null, unregistered: true };
      if (!res.ok) return { error: 'RDAP ' + res.status };
      const d = await res.json();
      const ev = (d.events || []).find(e => e.eventAction === 'registration');
      const registrar = (d.entities || []).find(e => (e.roles || []).includes('registrar'));
      const name = registrar?.vcardArray?.[1]?.find(v => v[0] === 'fn')?.[3] || null;
      return { registered: ev ? new Date(ev.eventDate).toISOString() : null, registrar: name };
    } catch { return { error: 'lookup failed' }; }
  });
}
export const ageDays = iso => iso ? Math.floor((Date.now() - Date.parse(iso)) / DAY) : null;
export const describeAge = d => d == null ? 'unknown' : d < 1 ? 'today' : d < 60 ? `${d} day${d === 1 ? '' : 's'} ago` : d < 730 ? `${Math.round(d / 30)} months ago` : `${Math.floor(d / 365)} years ago`;

// Adds domain-age and certificate findings to a Phish Check result, for up to 3 unofficial domains.
export async function addLinkIntel(result) {
  if (!linkIntelEnabled()) return [];
  const domains = [...new Set(result.links.filter(l => !l.official && !/^\d+\.\d+\.\d+\.\d+$/.test(l.host)).map(l => regDom(l.host)))].slice(0, 3);
  const findings = [];
  await Promise.all(domains.map(async d => {
    const [age, cert] = await Promise.all([domainAge(d), certInfo(d, { timeout: 4000 })]);
    const days = ageDays(age?.registered);
    for (const l of result.links) if (regDom(l.host) === d) l.intel = { domain: d, registered: age?.registered || null, ageDays: days, registrar: age?.registrar || null, cert };
    if (age?.unregistered) findings.push({ id: 'unregistered_domain', severity: 'high', weight: 25, title: `${d} isn't a registered domain`, explanation: "The link's domain doesn't exist (or was already taken down). Legitimate companies don't send links to domains that aren't registered.", evidence: d });
    else if (days != null && days < 30) findings.push({ id: 'new_domain', severity: 'high', weight: 25, title: `Website registered ${describeAge(days)}`, explanation: `${d} was created very recently. Scam sites are usually brand-new because older ones get blocked quickly. Real companies' sites are typically years old.`, evidence: `${d}: registered ${age.registered.slice(0, 10)}` });
    else if (days != null && days < 180) findings.push({ id: 'young_domain', severity: 'medium', weight: 12, title: `Website is only ${describeAge(days).replace(' ago', '')} old`, explanation: `${d} was registered within the last six months. That alone isn't proof of a scam, but combined with other red flags it's a strong warning.`, evidence: `${d}: registered ${age.registered.slice(0, 10)}` });
    if (cert && !cert.error && cert.trusted === false) findings.push({ id: 'bad_cert', severity: 'medium', weight: 10, title: `${d} has an untrusted security certificate`, explanation: `Browsers would warn about this site (${cert.error || 'certificate not trusted'}). Legitimate login and payment pages always have a valid certificate.`, evidence: d });
  }));
  return findings;
}

const META_REFRESH = /<meta[^>]+http-equiv=["']?refresh["']?[^>]+content=["']?\s*\d+\s*;\s*url=([^"'>]+)/i;
const JS_REDIRECT = /(?:window\.|document\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.replace\(\s*["']([^"']+)["']\s*\)/i;

// Follows a link hop by hop (max 8), on request only, and reports what's at the end.
export async function inspectLink(raw) {
  let url = /^https?:\/\//i.test(raw) ? raw.trim() : 'http://' + raw.trim();
  const hops = [];
  let page = null, error = null;
  for (let i = 0; i < 8; i++) {
    let res;
    try { res = await request(url, { headers: { accept: 'text/html,*/*;q=0.8' }, maxBytes: 96 * 1024 }); }
    catch (e) { error = e.message; hops.push({ url, error: e.message }); break; }
    const u = new URL(url);
    const hop = { url, status: res.status, host: u.hostname, risk: hostRisk(u.hostname) };
    hops.push(hop);
    let next = null;
    if (res.status >= 300 && res.status < 400 && res.headers.location) { next = res.headers.location; hop.via = 'redirect'; }
    else if (/html/i.test(res.headers['content-type'] || '')) {
      const m = res.body.match(META_REFRESH) || res.body.match(JS_REDIRECT);
      const target = m && (m[1] || m[2]);
      if (target && !/^javascript:/i.test(target) && i < 7) { next = target; hop.via = m === res.body.match(META_REFRESH) ? 'meta refresh' : 'script'; }
      else {
        const title = (res.body.match(/<title[^>]*>([\s\S]{0,200}?)<\/title>/i) || [])[1];
        page = {
          title: title ? title.replace(/\s+/g, ' ').trim() : null,
          passwordField: /<input[^>]+type=["']?password/i.test(res.body),
          cardField: /(card ?number|cc-number|cvv|cvc|expir)/i.test(res.body) && /<input/i.test(res.body),
          tls: u.protocol === 'https:' ? (res.tlsAuthorized ? 'valid' : `untrusted (${res.tlsError})`) : 'none (http)'
        };
      }
    } else page = { contentType: res.headers['content-type'] || null, download: /attachment/i.test(res.headers['content-disposition'] || '') };
    if (!next) break;
    try { url = new URL(next, url).href; } catch { break; }
  }
  const final = hops.filter(h => !h.error).at(-1) || null;
  const finalDomain = final ? regDom(final.host) : null;
  const [age, cert] = finalDomain ? await Promise.all([domainAge(finalDomain), certInfo(final.host)]) : [null, null];
  return { input: raw, hops, final: final?.url || null, finalDomain, page, error, domain: finalDomain ? { registered: age?.registered || null, ageDays: ageDays(age?.registered), registrar: age?.registrar || null, unregistered: !!age?.unregistered } : null, cert };
}

// Plain-English verdict for an inspected link.
export function judgeLink(info, reputation) {
  const flags = [];
  const final = info.hops.filter(h => h.host).at(-1)?.host;
  const crossDomain = new Set(info.hops.filter(h => h.host).map(h => regDom(h.host))).size > 1;
  if (reputation?.status === 'malicious') flags.push(['high', 'On a threat blocklist', reputation.sources.map(s => `${s.name}: ${s.result}`).join('; ')]);
  for (const h of info.hops) if (h.risk) flags.push(['high', h.risk.title, h.risk.explanation]);
  if (info.domain?.unregistered) flags.push(['high', 'Domain is not registered', 'The final domain does not exist.']);
  else if (info.domain?.ageDays != null && info.domain.ageDays < 30) flags.push(['high', `Domain registered ${describeAge(info.domain.ageDays)}`, 'Brand-new domains are a hallmark of scam sites.']);
  else if (info.domain?.ageDays != null && info.domain.ageDays < 180) flags.push(['medium', `Domain is only ${describeAge(info.domain.ageDays).replace(' ago', '')} old`, 'Young domains deserve extra caution.']);
  if (info.page?.passwordField && !(final && isOfficial(final))) flags.push([info.domain?.ageDays != null && info.domain.ageDays < 365 ? 'high' : 'medium', 'Page asks for a password', "Only enter passwords on sites you reached by typing the company's address yourself."]);
  if (info.page?.cardField) flags.push(['medium', 'Page asks for card details', 'Be very sure who runs this site before entering payment information.']);
  if (info.page?.download) flags.push(['medium', 'Link downloads a file', 'Unexpected downloads are a common way to deliver malware.']);
  if (info.hops.length > 3 || (crossDomain && info.hops.length > 1)) flags.push(['medium', `Bounces through ${info.hops.length - 1} redirect${info.hops.length > 2 ? 's' : ''}`, 'Chains of redirects across different domains are used to hide where a link really goes.']);
  if (info.cert?.trusted === false) flags.push(['medium', 'Untrusted security certificate', info.cert.error || 'Browsers would show a warning.']);
  const reached = info.hops.some(h => !h.error);
  if (!reached) flags.push(['medium', "Couldn't open the link", `${info.error || 'The site did not respond.'} Dead scam links are common, since they get taken down fast, but don't treat this as a sign it's safe.`]);
  const level = flags.some(f => f[0] === 'high') ? 'high' : flags.length ? 'medium' : 'low';
  const label = !reached && level !== 'high' ? "Couldn't reach this link" : { high: 'Dangerous link', medium: 'Be careful', low: 'No red flags found' }[level];
  return { level, label, flags: flags.map(([severity, title, explanation]) => ({ severity, title, explanation })) };
}
