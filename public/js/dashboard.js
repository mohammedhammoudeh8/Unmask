(() => {
  const { $, esc } = U;
  const TOOL = { phish: 'Phish Check', xray: 'Prompt X-Ray' };
  const SRC = { api: 'API', email: 'Email', extension: 'Extension' };
  let me = null, tool = '', level = '', next = null;
  const team = () => me.teams.find(t => t.id === me.activeTeam) || null;
  const isAdmin = () => ['owner', 'admin'].includes(team()?.role);
  // Two-click confirm instead of a browser dialog.
  const armed = (b, label, run) => {
    if (!b.dataset.armed) { const old = b.textContent; b.dataset.armed = '1'; b.textContent = label; setTimeout(() => { delete b.dataset.armed; if (b.isConnected) b.textContent = old; }, 4000); return; }
    run();
  };

  async function boot() {
    me = await U.api('/api/auth/me');
    if (!me.user) { location.replace('/login?next=/dashboard'); return; }
    $('#hello').textContent = me.user.name ? `Hi, ${me.user.name}` : 'Your dashboard';
    $('#who').textContent = `Signed in as ${me.user.email}`;
    $('#ws').innerHTML = `<option value="">Personal</option>` + me.teams.map(t => `<option value="${t.id}"${t.id === me.activeTeam ? ' selected' : ''}>${esc(t.name)}</option>`).join('');
    $('#wsRole').textContent = team() ? `You're ${team().role === 'owner' ? 'the owner' : 'a' + (team().role === 'admin' ? 'n admin' : ' member')}` : '';
    $('#histTitle').textContent = team() ? `${team().name} history` : 'Scan history';
    document.querySelectorAll('.byCol').forEach(el => el.classList.toggle('hidden', !team()));
    if (me.inboundAddress) {
      $('#fwdBand').classList.remove('hidden');
      $('#fwdCard').innerHTML = `<b>Scan by email.</b> Forward any suspicious email, screenshot or document to <b>${esc(me.inboundAddress)}</b> from ${esc(me.user.email)}. You'll get the verdict by reply, and it's saved here${team() ? ' in ' + esc(team().name) : ''}.`;
    }
    loadScans(true); loadKeys(); loadHooks(); loadTeam();
  }

  $('#ws').addEventListener('change', async e => {
    try { await U.api('/api/teams/switch', { method: 'POST', body: { teamId: e.target.value || null } }); boot(); }
    catch (err) { $('#histStatus').textContent = err.message; }
  });

  async function loadScans(reset) {
    try {
      const qs = new URLSearchParams({ limit: 25 }); if (tool) qs.set('tool', tool); if (level) qs.set('level', level); if (!reset && next) qs.set('before', next);
      const d = await U.api('/api/scans?' + qs);
      next = d.next;
      $('#dstats').innerHTML = [[d.stats.total, 'scans'], [d.stats.high, 'high risk'], [d.stats.last30, 'last 30 days'], ...(d.stats.by_email ? [[d.stats.by_email, 'by email']] : [])].map(([v, l]) => `<div><b>${v}</b><span>${l}</span></div>`).join('');
      const rows = d.scans.map(s => {
        const top = s.findings[0];
        return `<tr data-id="${esc(s.id)}"><td data-l="When">${esc(U.when(s.created_at))}</td><td data-l="Tool">${TOOL[s.tool]}${SRC[s.source] ? ` <span class="tiny">${SRC[s.source]}</span>` : ''}</td><td data-l="What">${esc(s.label)}</td>${team() ? `<td data-l="By">${esc(s.by)}</td>` : ''}<td data-l="Result"><span class="lvl ${esc(s.level)}">${esc(s.verdict)}</span></td><td data-l="Score" class="num">${s.score}</td><td data-l="Top finding">${top ? esc(top.title) + (s.findings.length > 1 ? ` <span class="tiny">+${s.findings.length - 1} more</span>` : '') : '<span class="muted">None</span>'}</td><td data-l="">${!team() || isAdmin() || s.by === me.user.email ? '<button class="btn del" type="button" aria-label="Delete this scan">Delete</button>' : ''}</td></tr>`;
      }).join('');
      const tb = $('#hist tbody');
      if (reset) tb.innerHTML = rows; else tb.insertAdjacentHTML('beforeend', rows);
      const none = !tb.children.length;
      $('#histEmpty').classList.toggle('hidden', !none); $('#hist').classList.toggle('hidden', none);
      $('#more').classList.toggle('hidden', !next);
      $('#clearAll').classList.toggle('hidden', none || (team() && !isAdmin()));
      $('#csv').classList.toggle('hidden', none);
    } catch (e) { $('#histStatus').textContent = e.message; }
  }
  $('#filter').addEventListener('click', e => {
    const b = e.target.closest('button'); if (!b) return;
    tool = b.dataset.t; next = null;
    document.querySelectorAll('#filter .btn').forEach(x => x.classList.toggle('on', x === b));
    loadScans(true);
  });
  $('#lvl').addEventListener('change', e => { level = e.target.value; next = null; loadScans(true); });
  $('#more').addEventListener('click', () => loadScans(false));
  $('#hist').addEventListener('click', async e => {
    const b = e.target.closest('.del'); if (!b) return;
    const tr = b.closest('tr');
    try { await U.api('/api/scans/' + tr.dataset.id, { method: 'DELETE' }); tr.remove(); $('#histStatus').textContent = 'Deleted.'; } catch (err) { $('#histStatus').textContent = err.message; }
  });
  $('#clearAll').addEventListener('click', e => armed(e.currentTarget, 'Click again to delete everything', async () => {
    try { const d = await U.api('/api/scans', { method: 'DELETE' }); $('#histStatus').textContent = `Deleted ${d.deleted} scans.`; loadScans(true); } catch (err) { $('#histStatus').textContent = err.message; }
  }));

  // ---------- Team ----------
  async function loadTeam() {
    const body = $('#teamBody');
    if (!team()) {
      body.innerHTML = `<p>Share scan history, alerts and API keys with coworkers. Everyone in a team sees the team's results.</p>
        <form id="newTeam" class="row mt14"><label class="sr" for="teamName">Team name</label><input type="text" id="teamName" class="grow" placeholder="Team name, e.g. Front desk" maxlength="60"><button class="btn primary" type="submit">Create team</button></form>
        <div id="teamMsg"></div>
        ${me.teams.length ? `<p class="small mt14">Your teams: ${me.teams.map(t => esc(t.name)).join(', ')}. Switch with the Workspace menu at the top.</p>` : ''}`;
      $('#newTeam').addEventListener('submit', async e => {
        e.preventDefault();
        try { await U.api('/api/teams', { method: 'POST', body: { name: $('#teamName').value } }); boot(); }
        catch (err) { $('#teamMsg').innerHTML = `<div class="msg err">${esc(err.message)}</div>`; }
      });
      return;
    }
    try {
      const d = await U.api('/api/teams/' + team().id);
      const owner = d.role === 'owner';
      body.innerHTML = `<ul class="keys members">${d.members.map(m => `<li data-uid="${m.id}"><div><b>${esc(m.name || m.email)}</b>${m.name ? `<span class="tiny">${esc(m.email)}</span>` : ''}</div>
          <div class="row">${owner && m.role !== 'owner' ? `<label class="sr" for="r${m.id}">Role</label><select id="r${m.id}" class="ws small-select role"><option value="member"${m.role === 'member' ? ' selected' : ''}>Member</option><option value="admin"${m.role === 'admin' ? ' selected' : ''}>Admin</option></select>` : `<span class="tag">${esc(m.role)}</span>`}
          ${m.role !== 'owner' && (m.id === d.me || owner || (d.role === 'admin' && m.role === 'member')) ? `<button class="btn danger rm" type="button">${m.id === d.me ? 'Leave' : 'Remove'}</button>` : ''}</div></li>`).join('')}</ul>
        ${['owner', 'admin'].includes(d.role) ? `<h3 class="h3 mt24">Invite someone</h3>
        <form id="invForm" class="row"><label class="sr" for="invEmail">Email (optional)</label><input type="email" id="invEmail" class="grow" placeholder="Email (optional: we'll send the invite)">
          ${owner ? '<label class="sr" for="invRole">Role</label><select id="invRole" class="ws small-select"><option value="member">Member</option><option value="admin">Admin</option></select>' : ''}
          <button class="btn primary" type="submit">Create invite</button></form>
        <div id="invOut"></div><p class="tiny mt8">Invite links work once and expire in 7 days.${d.pendingInvites ? ` ${d.pendingInvites} pending.` : ''}</p>` : ''}
        ${owner ? '<details class="mt24 danger-zone"><summary>Delete team</summary><p class="small mt8">Deletes the team and all of its scan history and alerts. Type <b>delete</b> to confirm.</p><div class="row mt8"><label class="sr" for="delTeam">Confirm</label><input type="text" id="delTeam" class="grow"><button class="btn danger" id="delTeamBtn" type="button">Delete team</button></div><div id="delTeamMsg"></div></details>' : ''}`;
      body.querySelectorAll('.role').forEach(s => s.addEventListener('change', async e => {
        const uid = e.target.closest('li').dataset.uid;
        try { await U.api(`/api/teams/${team().id}/members/${uid}`, { method: 'PATCH', body: { role: e.target.value } }); } catch (err) { alertMsg(err.message); }
      }));
      body.querySelectorAll('.rm').forEach(b => b.addEventListener('click', e => armed(e.currentTarget, 'Confirm', async () => {
        const uid = Number(b.closest('li').dataset.uid);
        try { await U.api(`/api/teams/${team().id}/members/${uid}`, { method: 'DELETE' }); uid === d.me ? boot() : loadTeam(); } catch (err) { alertMsg(err.message); }
      })));
      const inv = $('#invForm');
      if (inv) inv.addEventListener('submit', async e => {
        e.preventDefault();
        try {
          const r = await U.api(`/api/teams/${team().id}/invites`, { method: 'POST', body: { email: $('#invEmail').value, role: $('#invRole')?.value } });
          $('#invOut').innerHTML = `<div class="newkey"><p><b>Invite link</b> (${esc(r.role)})${r.emailed ? ', also emailed' : ''}:</p><code>${esc(r.link)}</code><div class="row mt8"><button class="btn dark" id="copyInv" type="button">Copy link</button><span class="tiny" id="invCopied"></span></div></div>`;
          $('#copyInv').addEventListener('click', () => U.copy(r.link, $('#invCopied')));
        } catch (err) { $('#invOut').innerHTML = `<div class="msg err">${esc(err.message)}</div>`; }
      });
      const del = $('#delTeamBtn');
      if (del) del.addEventListener('click', async () => {
        try { await U.api('/api/teams/' + team().id, { method: 'DELETE', body: { confirm: $('#delTeam').value } }); boot(); }
        catch (err) { $('#delTeamMsg').innerHTML = `<div class="msg err">${esc(err.message)}</div>`; }
      });
    } catch (e) { body.innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
  }
  const alertMsg = m => { $('#teamBody').insertAdjacentHTML('afterbegin', `<div class="msg err">${esc(m)}</div>`); };

  // ---------- Alerts ----------
  async function loadHooks() {
    const canEdit = !team() || isAdmin();
    $('#hookForm').classList.toggle('hidden', !canEdit);
    try {
      const d = await U.api('/api/alerts');
      $('#hooks').innerHTML = d.hooks.map(h => `<li data-id="${h.id}"><div><b>${esc(h.target)}</b><span class="tiny">${h.minLevel === 'medium' ? 'Caution and high risk' : 'High risk only'}${h.lastStatus ? ' · last: ' + esc(h.lastStatus) : ''}</span></div>${canEdit ? '<div class="row"><button class="btn test" type="button">Send test</button><button class="btn danger rmh" type="button">Remove</button></div>' : ''}</li>`).join('') || `<li class="empty">No alerts set up${canEdit ? '' : '. Team admins can add them'}.</li>`;
    } catch (e) { $('#hooks').innerHTML = `<li class="msg err">${esc(e.message)}</li>`; }
  }
  $('#hookForm').addEventListener('submit', async e => {
    e.preventDefault();
    try { await U.api('/api/alerts', { method: 'POST', body: { url: $('#hookUrl').value, minLevel: $('#hookLevel').value } }); $('#hookUrl').value = ''; $('#hookMsg').innerHTML = ''; loadHooks(); }
    catch (err) { $('#hookMsg').innerHTML = `<div class="msg err">${esc(err.message)}</div>`; }
  });
  $('#hooks').addEventListener('click', async e => {
    const li = e.target.closest('li'); if (!li?.dataset.id) return;
    if (e.target.closest('.test')) {
      const b = e.target.closest('.test'); U.busy(b, true, 'Sending…');
      try { await U.api(`/api/alerts/${li.dataset.id}/test`, { method: 'POST' }); $('#hookMsg').innerHTML = '<div class="msg ok">Test sent. Check your channel.</div>'; }
      catch (err) { $('#hookMsg').innerHTML = `<div class="msg err">${esc(err.message)}</div>`; }
      finally { U.busy(b, false); loadHooks(); }
    }
    if (e.target.closest('.rmh')) armed(e.target.closest('.rmh'), 'Confirm', async () => { await U.api('/api/alerts/' + li.dataset.id, { method: 'DELETE' }).catch(() => {}); loadHooks(); });
  });

  // ---------- API keys ----------
  async function loadKeys() {
    try {
      const d = await U.api('/api/keys');
      $('#keys').innerHTML = d.keys.map(k => `<li data-id="${k.id}"><div><b>${esc(k.name)}</b><code>${esc(k.prefix)}…</code><span class="tiny">${k.team ? 'Team: ' + esc(k.team) + ' · ' : 'Personal · '}Created ${esc(U.when(k.created_at))} · ${k.last_used_at ? 'last used ' + esc(U.when(k.last_used_at)) : 'never used'} · ${k.used_today} today</span></div><button class="btn danger revoke" type="button">Revoke</button></li>`).join('') || '<li class="empty">No API keys yet.</li>';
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
  $('#keys').addEventListener('click', e => {
    const b = e.target.closest('.revoke'); if (!b) return;
    armed(b, 'Confirm revoke', async () => { try { await U.api('/api/keys/' + b.closest('li').dataset.id, { method: 'DELETE' }); loadKeys(); } catch (err) { b.textContent = err.message; } });
  });

  // ---------- Account ----------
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

  boot().catch(e => { $('#who').textContent = e.message; });
})();
