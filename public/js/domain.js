(() => {
  const { $, esc } = U;
  const ICON = { fail: 'Fix this', warn: 'Improve', info: 'Optional', pass: 'Good' };
  async function run(d) {
    $('#err').innerHTML = ''; const go = $('#go');
    if (!d.trim()) { $('#dom').focus(); return; }
    U.busy(go, true, 'Checking DNS…');
    try {
      const r = await U.api('/api/v1/domain?d=' + encodeURIComponent(d));
      history.replaceState(null, '', '#' + r.domain);
      $('#gradeHead').classList.remove('hidden');
      const b = $('#badge'); b.textContent = r.grade; b.className = 'gradebadge g-' + r.grade;
      $('#gdom').textContent = r.domain; $('#gsum').textContent = r.summary;
      $('#gmeta').textContent = `Score ${r.score}/100${r.provider ? ' · Email by ' + r.provider : ''} · Checked ${new Date(r.checkedAt).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`;
      $('#shareRow').innerHTML = `<button class="btn" type="button" id="copyLink">Copy link to this report</button><span class="tiny" id="copied"></span>`;
      $('#copyLink').addEventListener('click', () => U.copy(location.href, $('#copied')));
      $('#checks').innerHTML = r.checks.map((c, i) => `<li class="check-item ${c.status}"><h3><span class="sev">${ICON[c.status]}</span> ${esc(c.title)}</h3><p>${esc(c.detail)}</p>${c.fix ? `<div class="fix"><span class="tiny">Type</span><code>${esc(c.fix.type)}</code><button class="btn cp" type="button" data-i="${i}">Copy value</button><span class="tiny">Name</span><code>${esc(c.fix.name)}</code><span class="tiny">Value</span><code>${esc(c.fix.value)}</code></div>` : ''}</li>`).join('');
      document.querySelectorAll('.cp').forEach(btn => btn.addEventListener('click', () => { const c = r.checks[btn.dataset.i]; navigator.clipboard.writeText(c.fix.value).then(() => { btn.textContent = 'Copied'; }, () => { btn.textContent = 'Select to copy'; }); }));
    } catch (e) { $('#err').innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
    finally { U.busy(go, false); }
  }
  $('#domForm').addEventListener('submit', e => { e.preventDefault(); run($('#dom').value); });
  const h = decodeURIComponent(location.hash.slice(1));
  if (h) { $('#dom').value = h; run(h); }
})();
