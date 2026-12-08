// Link reputation: Google Safe Browsing + VirusTotal, cached for 24 hours.
// Only looks URLs up; it never submits them for scanning, since VirusTotal
// submissions become visible to other VirusTotal users.
import { q } from './db.js';
import { config } from './config.js';
import { sha256 } from './auth.js';

const TTL_HOURS = 24;
export const reputationEnabled = () => Boolean(config.safeBrowsingKey || config.virusTotalKey);

async function safeBrowsing(urls) {
  const res = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(config.safeBrowsingKey)}`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(5000),
    body: JSON.stringify({
      client: { clientId: 'unmask', clientVersion: '1.0.0' },
      threatInfo: { threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'], platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: urls.map(url => ({ url })) }
    })
  });
  if (!res.ok) throw new Error('Safe Browsing ' + res.status);
  const data = await res.json();
  const hits = {};
  for (const m of data.matches || []) (hits[m.threat.url] ||= []).push(m.threatType.toLowerCase().replace(/_/g, ' '));
  return hits;
}

async function virusTotal(url) {
  const id = Buffer.from(url).toString('base64url');
  const res = await fetch(`https://www.virustotal.com/api/v3/urls/${id}`, { headers: { 'x-apikey': config.virusTotalKey }, signal: AbortSignal.timeout(5000) });
  if (res.status === 404) return { known: false };
  if (!res.ok) throw new Error('VirusTotal ' + res.status);
  const s = (await res.json()).data?.attributes?.last_analysis_stats || {};
  return { known: true, malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0 };
}

export async function checkUrls(urls, { max = 8 } = {}) {
  const list = [...new Set(urls)].slice(0, max);
  const out = {};
  if (!reputationEnabled() || !list.length) return out;
  const fresh = [];
  const cached = (await q(`SELECT url_hash, result FROM url_cache WHERE url_hash = ANY($1) AND checked_at > now() - interval '${TTL_HOURS} hours'`, [list.map(sha256)])).rows;
  const byHash = Object.fromEntries(cached.map(r => [r.url_hash, r.result]));
  for (const u of list) { const c = byHash[sha256(u)]; if (c) out[u] = { ...c, cached: true }; else fresh.push(u); }
  if (!fresh.length) return out;

  let sb = null;
  if (config.safeBrowsingKey) sb = await safeBrowsing(fresh).catch(() => null);
  // VirusTotal's free tier allows 4 lookups a minute, so only the first few new links are checked there.
  const vt = {};
  if (config.virusTotalKey) await Promise.all(fresh.slice(0, 4).map(async u => { vt[u] = await virusTotal(u).catch(() => null); }));

  for (const u of fresh) {
    const sources = [], threats = sb?.[u] || [];
    let status = 'unknown';
    if (sb) sources.push({ name: 'Google Safe Browsing', result: threats.length ? threats.join(', ') : 'no match' });
    const v = vt[u];
    if (v) sources.push({ name: 'VirusTotal', result: v.known ? `${v.malicious} of ${v.malicious + v.suspicious + v.harmless} engines flag it` : 'not seen before' });
    if (threats.length || (v && v.malicious >= 2)) status = 'malicious';
    else if (v && (v.malicious === 1 || v.suspicious >= 2)) status = 'suspicious';
    else if (sb || (v && v.known)) status = 'no_known_threats';
    const result = { status, sources, threats };
    out[u] = result;
    if (sb || v) await q(`INSERT INTO url_cache (url_hash, result) VALUES ($1, $2) ON CONFLICT (url_hash) DO UPDATE SET result = $2, checked_at = now()`, [sha256(u), result]);
  }
  return out;
}
