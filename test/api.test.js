// Integration tests. Needs a Postgres database; set TEST_DATABASE_URL
// (default postgres://unmask:unmask@localhost:5432/unmask_test). Tables are wiped first.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';

process.env.LINK_INTEL = 'off';
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL || 'postgres://unmask:unmask@localhost:5432/unmask_test';
process.env.GOOGLE_SAFE_BROWSING_KEY = 'test-key';
process.env.VIRUSTOTAL_KEY = '';
process.env.API_DAILY_QUOTA = '3';

const { createApp } = await import('../src/app.js');
const { migrate, pool, q } = await import('../src/db.js');

// Fake Google Safe Browsing: anything on evil.example is "phishing".
const realFetch = globalThis.fetch;
let sbCalls = 0;
globalThis.fetch = async (url, opts) => {
  if (String(url).startsWith('https://safebrowsing.googleapis.com')) {
    sbCalls++;
    const body = JSON.parse(opts.body);
    const matches = body.threatInfo.threatEntries.filter(e => e.url.includes('evil.example')).map(e => ({ threat: { url: e.url }, threatType: 'SOCIAL_ENGINEERING' }));
    return new Response(JSON.stringify(matches.length ? { matches } : {}), { status: 200 });
  }
  return realFetch(url, opts);
};

let server, base, cookie = '';
const call = async (path, { method, body, headers = {}, form, auth = true } = {}) => {
  method ||= body !== undefined || form ? 'POST' : 'GET';
  const h = { ...headers };
  if (auth && cookie) { h.cookie = cookie; h['x-unmask'] = '1'; }
  let payload;
  if (form) payload = form; else if (body !== undefined) { h['content-type'] = 'application/json'; payload = JSON.stringify(body); }
  const res = await realFetch(base + path, { method, headers: h, body: payload });
  const sc = res.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
  return { status: res.status, headers: res.headers, json: await res.json().catch(() => null) };
};

before(async () => {
  await q('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  await migrate();
  server = createApp().listen(0);
  base = `http://localhost:${server.address().port}`;
});
after(async () => { server.close(); await pool.end(); });

test('anonymous scans work and are not saved', async () => {
  const r = await call('/api/v1/phish', { body: { text: 'Verify your account now at http://evil.example/login' } });
  assert.equal(r.status, 200);
  assert.equal(r.json.scanId, null);
  assert.ok(r.json.findings.some(f => f.id === 'known_malicious'), 'blocklist hit becomes a finding');
  assert.equal(r.json.links[0].reputation.status, 'malicious');
});

test('link lookups are cached', async () => {
  const before = sbCalls;
  await call('/api/v1/phish', { body: { text: 'Verify your account now at http://evil.example/login' } });
  assert.equal(sbCalls, before);
});

test('signup validation and duplicate email', async () => {
  assert.equal((await call('/api/auth/signup', { body: { email: 'bad', password: 'x' } })).status, 400);
  assert.equal((await call('/api/auth/signup', { body: { email: 'a@example.com', password: 'short' } })).status, 400);
  const ok = await call('/api/auth/signup', { body: { email: 'A@Example.com', password: 'a long enough password', name: 'Ann' } });
  assert.equal(ok.status, 201);
  const dup = await call('/api/auth/signup', { body: { email: 'a@example.com', password: 'a long enough password' }, auth: false });
  assert.equal(dup.status, 409);
});

test('session writes need the CSRF header', async () => {
  const r = await realFetch(base + '/api/v1/phish', { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body: JSON.stringify({ text: 'hi there' }) });
  assert.equal(r.status, 403);
});

test('logged-in scans are saved without content', async () => {
  const r = await call('/api/v1/phish', { body: { text: 'Dear customer, gift card payment needed' } });
  assert.ok(r.json.scanId);
  const f = new FormData(); f.append('file', new Blob([fs.readFileSync(new URL('./fixtures/resume-hidden.pdf', import.meta.url))]), 'resume.pdf');
  const x = await call('/api/v1/xray', { method: 'POST', form: f });
  assert.equal(x.status, 200);
  assert.equal(x.json.verdict.level, 'high');
  const h = await call('/api/scans');
  assert.equal(h.json.scans.length, 2);
  assert.equal(h.json.scans[0].label, 'resume.pdf');
  const row = (await q('SELECT * FROM scans LIMIT 1')).rows[0];
  assert.ok(!JSON.stringify(row).includes('gift card payment needed'), 'content is never stored');
});

test('API keys: create, use, quota, revoke', async () => {
  const k = await call('/api/keys', { method: 'POST', body: { name: 'ci' } });
  assert.equal(k.status, 201);
  assert.match(k.json.key, /^um_live_/);
  assert.equal((await q('SELECT count(*)::int n FROM api_keys WHERE key_hash = $1', [k.json.key])).rows[0].n, 0, 'raw key not stored');
  const api = (extra = {}) => call('/api/v1/xray', { auth: false, headers: { authorization: 'Bearer ' + k.json.key }, body: { text: 'hello', ...extra } });
  const a = await api({ save: true });
  assert.equal(a.status, 200); assert.ok(a.json.scanId);
  assert.equal((await api()).json.scanId, null, 'API does not save by default');
  await api();
  assert.equal((await api()).status, 429, 'daily quota of 3 enforced');
  const keyMint = await call('/api/keys', { method: 'POST', auth: false, headers: { authorization: 'Bearer ' + k.json.key }, body: { name: 'x' } });
  assert.equal(keyMint.status, 401, 'an API key cannot create more keys');
  await call('/api/keys/' + k.json.id, { method: 'DELETE' });
  assert.equal((await api()).status, 401, 'revoked key rejected');
});

test('users cannot see or delete each other\'s scans', async () => {
  const mine = (await call('/api/scans')).json.scans[0].id;
  cookie = '';
  await call('/api/auth/signup', { body: { email: 'b@example.com', password: 'another long password' } });
  assert.equal((await call('/api/scans')).json.scans.length, 0);
  assert.equal((await call('/api/scans/' + mine, { method: 'DELETE' })).status, 404);
});

test('login, wrong password, logout', async () => {
  cookie = '';
  assert.equal((await call('/api/auth/login', { body: { email: 'a@example.com', password: 'wrong password!!' } })).status, 401);
  assert.equal((await call('/api/auth/login', { body: { email: 'a@example.com', password: 'a long enough password' } })).status, 200);
  assert.equal((await call('/api/auth/me')).json.user.email, 'A@Example.com');
  await call('/api/auth/logout', { method: 'POST' });
  cookie = '';
  assert.equal((await call('/api/scans')).status, 401);
});

test('input limits and errors', async () => {
  assert.equal((await call('/api/v1/phish', { body: {} })).status, 400);
  assert.equal((await call('/api/v1/phish', { body: { text: 'x'.repeat(200_001) } })).status, 400);
  assert.equal((await call('/api/nope')).status, 404);
  const s = await call('/api/v1/status');
  assert.equal(s.json.linkReputation, true);
});
