(() => {
  const { $, esc } = U;
  const TOOL = { phish: 'Phish Check', xray: 'Prompt X-Ray' };
  let tool = '', next = null;

  U.me.then(({ user }) => {
    if (!user) { location.replace('/login?next=/dashboard'); return; }
    $('#hello').textContent = user.name ? `Hi, ${user.name}` : 'Your dashboard';
    $('#who').textContent = `Signed in as ${user.email}`;
    loadScans(true); loadKeys();
  });

  async function loadScans(reset) {
    const st = $('#histStatus');
    try {
      const qs = new URLSearchParams({ limit: 25 }); if (tool) qs.set('tool', tool); if (!reset && next) qs.set('before', next);
      const d = await U.api('/api/scans?' + qs);
      next = d.next;
      $('#dstats').innerHTML = [[d.stats.total, 'scans'], [d.stats.high, 'high risk'], [d.stats.last30, 'last 30 days']].map(([v, l]) => `<div><b>${v}</b><span>${l}</span></div>`).join('');
      const rows = d.scans.map(s => {
        const top = s.findings[0];
        return `<tr data-id="${esc(s.id)}"><td data-l="When">${esc(U.when(s.created_at))}</td><td data-l="Tool">${TOOL[s.tool]}${s.source === 'api' ? ' <span class="tiny">API</span>' : ''}</td><td data-l="What">${esc(s.label)}</td><td data-l="Result"><span class="lvl ${esc(s.level)}">${esc(s.verdict)}</span></td><td data-l="Score" class="num">${s.score}</td><td data-l="Top finding">${top ? esc(top.title) + (s.findings.length > 1 ? ` <span class="tiny">+${s.findings.length - 1} more</span>` : '') : '<span class="muted">None</span>'}</td><td data-l=""><button class="btn del" type="button" aria-label="Delete this scan">Delete</button></td></tr>`;
      }).join('');
      const tb = $('#hist tbody');
      if (reset) tb.innerHTML = rows; else tb.insertAdjacentHTML('beforeend', rows);
      const none = !tb.children.length;
      $('#histEmpty').classList.toggle('hidden', !none); $('#hist').classList.toggle('hidden', none);
      $('#more').classList.toggle('hidden', !next); $('#clearAll').classList.toggle('hidden', none);
    } catch (e) { st.textContent = e.message; }
  }

  $('#filter').addEventListener('click', e => {
    const b = e.target.closest('button'); if (!b) return;
    tool = b.dataset.t; next = null;
    document.querySelectorAll('#filter .btn').forEach(x => x.classList.toggle('on', x === b));
    loadScans(true);
  });
  $('#more').addEventListener('click', () => loadScans(false));
  $('#hist').addEventListener('click', async e => {
    const b = e.target.closest('.del'); if (!b) return;
    const tr = b.closest('tr');
    try { await U.api('/api/scans/' + tr.dataset.id, { method: 'DELETE' }); tr.remove(); $('#histStatus').textContent = 'Deleted.'; } catch (err) { $('#histStatus').textContent = err.message; }
  });
  // Two-step confirm instead of a browser dialog.
  $('#clearAll').addEventListener('click', async e => {
    const b = e.currentTarget;
    if (!b.dataset.armed) { b.dataset.armed = '1'; b.textContent = 'Click again to delete everything'; setTimeout(() => { delete b.dataset.armed; b.textContent = 'Delete all history'; }, 4000); return; }
    try { const d = await U.api('/api/scans', { method: 'DELETE' }); $('#histStatus').textContent = `Deleted ${d.deleted} scans.`; loadScans(true); } catch (err) { $('#histStatus').textContent = err.message; }
  });

  async function loadKeys() {
    try {
      const d = await U.api('/api/keys');
      $('#keys').innerHTML = d.keys.map(k => `<li data-id="${k.id}"><div><b>${esc(k.name)}</b><code>${esc(k.prefix)}…</code><span class="tiny">Created ${esc(U.when(k.created_at))} · ${k.last_used_at ? 'last used ' + esc(U.when(k.last_used_at)) : 'never used'} · ${k.used_today} today</span></div><button class="btn danger revoke" type="button">Revoke</button></li>`).join('') || '<li class="empty">No API keys yet.</li>';
      $('#quota').textContent = `Each key can run ${d.dailyQuota.toLocaleString()} scans a day.`;
    } catch (e) { $('#keys').innerHTML = `<li class="msg err">${esc(e.message)}</li>`; }
  }
  $('#keyForm').addEventListener('submit', async e => {
    e.preventDefault();
    try {
      const d = await U.api('/api/keys', { method: 'POST', body: { name: $('#keyName').value } });
      $('#keyName').value = ''; $('#newKeyVal').textContent = d.key; $('#newKey').classList.remove('hidden'); loadKeys();
    } catch (err) { $('#keys').insertAdjacentHTML('afterbegin', `<li class="msg err">${esc(err.message)}</li>`); }
  });
  $('#copyKey').addEventListener('click', () => U.copy($('#newKeyVal').textContent, $('#keyCopied')));
  $('#keys').addEventListener('click', async e => {
    const b = e.target.closest('.revoke'); if (!b) return;
    if (!b.dataset.armed) { b.dataset.armed = '1'; b.textContent = 'Confirm revoke'; setTimeout(() => { delete b.dataset.armed; b.textContent = 'Revoke'; }, 4000); return; }
    try { await U.api('/api/keys/' + b.closest('li').dataset.id, { method: 'DELETE' }); loadKeys(); } catch (err) { b.textContent = err.message; }
  });

  $('#pwForm').addEventListener('submit', async e => {
    e.preventDefault();
    const m = $('#pwMsg');
    try { await U.api('/api/auth/password', { method: 'POST', body: { current: $('#curPw').value, password: $('#newPw').value } }); m.innerHTML = '<div class="msg ok">Password updated. Other devices were signed out.</div>'; e.target.reset(); }
    catch (err) { m.innerHTML = `<div class="msg err">${esc(err.message)}</div>`; }
  });
  $('#delBtn').addEventListener('click', async () => {
    try { await U.api('/api/auth/account', { method: 'DELETE', body: { password: $('#delPw').value } }); location.href = '/'; }
    catch (err) { $('#delMsg').innerHTML = `<div class="msg err">${esc(err.message)}</div>`; }
  });
})();
