// Shared helpers: top bar, footer, API calls and result rendering.
(() => {
  const U = (window.U = {});
  U.$ = s => document.querySelector(s);
  U.esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  U.api = async (path, { method = 'GET', body, form } = {}) => {
    const opt = { method, headers: { 'x-unmask': '1' }, credentials: 'same-origin' };
    if (form) opt.body = form;
    else if (body !== undefined) { opt.headers['content-type'] = 'application/json'; opt.body = JSON.stringify(body); }
    let res;
    try { res = await fetch(path, opt); } catch { throw new Error("Couldn't reach the server. Check your connection."); }
    let data = {};
    try { data = await res.json(); } catch { /* empty body */ }
    if (!res.ok) { const e = new Error(data.error || `Request failed (${res.status})`); e.status = res.status; throw e; }
    return data;
  };

  // Installable app + "Share to Unmask" (see /sw.js).
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
  U.takeShared = async () => {
    if (!new URLSearchParams(location.search).has('shared') || !('caches' in window)) return null;
    history.replaceState(null, '', location.pathname);
    const cache = await caches.open('unmask-share');
    const img = await cache.match('/shared/image'), txt = await cache.match('/shared/text');
    await cache.delete('/shared/image'); await cache.delete('/shared/text');
    if (img) { const blob = await img.blob(); return { image: new File([blob], decodeURIComponent(img.headers.get('x-name') || 'shared.png'), { type: blob.type }) }; }
    if (txt) return { text: await txt.text() };
    return null;
  };
  U.me = U.api('/api/auth/me').catch(() => ({ user: null, reputation: false }));

  const LOGO = '<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M3 11c4-3 8-4 13-4s9 1 13 4c0 7-3 13-8 14-2 0-3-2-5-2s-3 2-5 2C6 24 3 18 3 11z" fill="#fff"/><ellipse cx="11" cy="14" rx="3.2" ry="2.2" fill="#24104f"/><ellipse cx="21" cy="14" rx="3.2" ry="2.2" fill="#24104f"/><path d="M16 7v18" stroke="#be9bff" stroke-width="2"/></svg>';
  const page = document.body.dataset.page;
  const link = (href, text, key, cls = '') => `<a href="${href}"${key === page ? ' aria-current="page"' : ''}${cls ? ` class="${cls}"` : ''}>${text}</a>`;
  const bar = document.getElementById('bar');
  if (bar) {
    bar.className = 'bar';
    bar.innerHTML = `<div class="wrap"><a class="logo" href="/">${LOGO}Unmask</a><nav class="nav" aria-label="Main">${link('/phish', 'Phish Check', 'phish')}${link('/xray', 'Prompt X-Ray', 'xray')}${link('/botcheck', 'Bot Check', 'botcheck')}${link('/tools', 'More tools', 'tools')}<span id="navUser"></span></nav></div>`;
    U.me.then(({ user }) => {
      const nu = document.getElementById('navUser');
      nu.outerHTML = user ? link('/dashboard', 'Dashboard', 'dashboard') + '<a href="#" id="logout">Log out</a>' : link('/login', 'Log in', 'login') + link('/signup', 'Sign up free', 'signup', 'cta');
      const lo = document.getElementById('logout');
      if (lo) lo.addEventListener('click', async e => { e.preventDefault(); await U.api('/api/auth/logout', { method: 'POST' }).catch(() => {}); location.href = '/'; });
    });
  }
  const foot = document.getElementById('foot');
  if (foot) {
    foot.className = 'foot';
    foot.innerHTML = `<div class="wrap"><span class="grow">© ${new Date().getFullYear()} Unmask. Pattern-based checks lower risk but can't guarantee a message or file is safe.</span><a href="/phish">Phish Check</a><a href="/xray">Prompt X-Ray</a><a href="/link">Link Inspector</a><a href="/domain">Email Security Grade</a><a href="/trends">Trends</a><a href="/extension">Browser extension</a><a href="/docs">API docs</a><a href="/privacy">Privacy</a></div>`;
  }

  // Result rendering shared by both tools
  const SEV = { high: 'High risk', medium: 'Caution', low: 'Minor' };
  U.renderVerdict = (r, cols) => {
    const w = U.$('#vword'); w.textContent = r.verdict.label; w.className = 'vword ' + r.verdict.level;
    U.$('#vsub').textContent = r.verdict.advice;
    U.$('#score').innerHTML = `${r.score}<small> risk /100</small>`;
    const pin = U.$('#pin'); if (pin) pin.style.left = Math.max(1, Math.min(99, r.score)) + '%';
    if (cols) document.querySelectorAll('.meter,.scale').forEach(el => el.style.setProperty('--cols', cols));
  };
  U.renderStats = items => { U.$('#stats').innerHTML = items.map(([v, l]) => `<div class="stat"><b>${U.esc(v)}</b><span>${U.esc(l)}</span></div>`).join(''); };
  U.renderFindings = (findings, goods = []) => {
    let h = findings.map(f => `<li class="flag ${f.severity}"><h3><span class="sev">${SEV[f.severity]}</span>${U.esc(f.title)}${f.count > 1 ? ` (${f.count})` : ''}</h3><p>${U.esc(f.explanation)}</p>${f.evidence ? `<p><code>${U.esc(f.evidence)}</code></p>` : ''}${(f.revealed || []).map(x => `<span class="rev">${U.esc(x)}</span>`).join('')}</li>`).join('');
    h += goods.map(g => `<li class="flag good"><h3><span class="sev">Good sign</span>${U.esc(g.title)}</h3><p>${U.esc(g.explanation)}</p></li>`).join('');
    U.$('#flags').innerHTML = h || '<li class="flag good"><h3><span class="sev">Clear</span>No red flags found</h3></li>';
  };
  U.busy = (btn, on, label) => { btn.disabled = on; if (on) { btn.dataset.l = btn.textContent; btn.innerHTML = `<span class="spin"></span> ${label}`; } else btn.textContent = btn.dataset.l || btn.textContent; };
  U.copy = async (text, statusEl) => {
    try { await navigator.clipboard.writeText(text); statusEl.textContent = 'Copied.'; }
    catch { statusEl.textContent = "Your browser blocked copying. Select the text and copy it manually."; }
    setTimeout(() => { statusEl.textContent = ''; }, 3000);
  };
  // Share button: turns the last result into a public link (verdict and findings only).
  U.shareBox = (getToken) => {
    const box = document.getElementById('shareBox'); if (!box) return;
    box.innerHTML = '<button class="btn" type="button" id="shareBtn">Share result</button><span class="small" id="shareOut"></span>';
    document.getElementById('shareBtn').addEventListener('click', async e => {
      const out = document.getElementById('shareOut'), token = getToken();
      if (!token) { out.textContent = 'Run a scan first.'; return; }
      U.busy(e.currentTarget, true, 'Creating link…');
      try {
        const d = await U.api('/api/v1/share', { method: 'POST', body: { token } });
        out.innerHTML = `<input type="text" readonly class="sharelink" value="${U.esc(d.url)}" aria-label="Share link"> <button class="btn" type="button" id="copyShare">Copy</button> <span class="tiny">Shows the verdict and findings only. Expires in 30 days.</span>`;
        document.getElementById('copyShare').addEventListener('click', () => U.copy(d.url, document.querySelector('#shareOut .tiny')));
      } catch (err) { out.textContent = err.message; }
      finally { U.busy(document.getElementById('shareBtn'), false); }
    });
  };
  // Text handed over by the browser extension arrives in the URL fragment (never sent to the server until you scan).
  U.takeHashText = () => {
    const m = location.hash.match(/^#text=(.*)$/s); if (!m) return null;
    history.replaceState(null, '', location.pathname);
    try { return decodeURIComponent(m[1]); } catch { return null; }
  };
  U.when = d => new Date(d).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
})();
