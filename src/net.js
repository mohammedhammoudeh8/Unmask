// Safe outbound requests to addresses that came from users (links to inspect,
// chatbots to test, MTA-STS policies). Only public hosts on standard ports,
// checked after DNS lookup and pinned for the connection, so nobody can use
// Unmask to reach internal services (SSRF). Redirects are never followed here;
// callers decide hop by hop.
import http from 'http';
import https from 'https';
import tls from 'tls';
import dns from 'dns';
import net from 'net';
import { isPrivateIp } from './services.js';

export const UA = 'Mozilla/5.0 (compatible; UnmaskScanner/1.2; +https://github.com/mohammedhammoudeh8/Unmask)';

export function safeLookup(host, opts, cb) {
  if (typeof opts === 'function') { cb = opts; opts = {}; }
  dns.lookup(host, { all: true }, (err, addrs) => {
    if (err) return cb(err);
    if (!addrs.length || addrs.some(a => isPrivateIp(a.address))) return cb(Object.assign(new Error('That address points to a private network.'), { code: 'PRIVATE' }));
    opts.all ? cb(null, addrs) : cb(null, addrs[0].address, addrs[0].family);
  });
}

export function checkPublicUrl(raw, { allowHttp = true } = {}) {
  let u; try { u = new URL(String(raw).trim()); } catch { return [null, 'Enter a full web address, like https://example.com']; }
  if (!(u.protocol === 'https:' || (allowHttp && u.protocol === 'http:'))) return [null, `Only ${allowHttp ? 'http and https' : 'https'} addresses are supported.`];
  if (u.username || u.password) return [null, 'Addresses with a username or password are not supported.'];
  if (u.port && !['80', '443'].includes(u.port)) return [null, 'Only standard web ports (80 and 443) are supported.'];
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.internal') || h.endsWith('.local') || (net.isIP(h) && isPrivateIp(h))) return [null, 'Private and local addresses are not allowed.'];
  return [u, null];
}

// One request, no redirects. Reads at most maxBytes of the body.
export function request(rawUrl, { method = 'GET', headers = {}, body = null, timeout = 8000, maxBytes = 64 * 1024, allowHttp = true } = {}) {
  return new Promise((resolve, reject) => {
    const [u, bad] = checkPublicUrl(rawUrl, { allowHttp });
    if (bad) return reject(new Error(bad));
    const lib = u.protocol === 'https:' ? https : http;
    const data = body == null ? null : Buffer.from(body);
    const req = lib.request({
      host: u.hostname, port: u.port || undefined, path: u.pathname + u.search, method, lookup: safeLookup, timeout,
      servername: net.isIP(u.hostname) ? undefined : u.hostname, rejectUnauthorized: false,
      headers: { 'user-agent': UA, accept: '*/*', ...headers, ...(data ? { 'content-length': data.length } : {}) }
    }, res => {
      const chunks = []; let size = 0;
      res.on('data', c => { size += c.length; if (size <= maxBytes) chunks.push(c); else { chunks.push(c.subarray(0, Math.max(0, maxBytes - (size - c.length)))); res.destroy(); } });
      const done = () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8'), tlsAuthorized: res.socket?.authorized, tlsError: res.socket?.authorizationError || null });
      res.on('end', done); res.on('close', done);
    });
    req.on('timeout', () => req.destroy(new Error('The site took too long to respond.')));
    req.on('error', e => reject(e.code === 'PRIVATE' ? e : new Error(friendlyNetError(e))));
    req.end(data);
  });
}

export function friendlyNetError(e) {
  if (e.code === 'ENOTFOUND' || e.code === 'EAI_AGAIN') return "That website's address doesn't exist (no DNS record).";
  if (e.code === 'ECONNREFUSED') return 'The site refused the connection.';
  if (e.code === 'ECONNRESET') return 'The site dropped the connection.';
  return e.message || 'Network error.';
}

// TLS certificate details for a host (no HTTP request is made).
export function certInfo(host, { timeout = 5000 } = {}) {
  return new Promise((resolve) => {
    const sock = tls.connect({ host, port: 443, servername: host, lookup: safeLookup, rejectUnauthorized: false, timeout }, () => {
      const c = sock.getPeerCertificate();
      const out = c && c.valid_from ? {
        issuer: c.issuer?.O || c.issuer?.CN || 'unknown', subject: c.subject?.CN || null,
        validFrom: new Date(c.valid_from).toISOString(), validTo: new Date(c.valid_to).toISOString(),
        trusted: sock.authorized, error: sock.authorizationError ? String(sock.authorizationError) : null
      } : { error: 'No certificate' };
      sock.end(); resolve(out);
    });
    sock.on('timeout', () => { sock.destroy(); resolve({ error: 'No HTTPS response' }); });
    sock.on('error', e => resolve({ error: e.code === 'PRIVATE' ? 'Private address' : friendlyNetError(e) }));
  });
}
