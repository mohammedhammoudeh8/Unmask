(() => {
  const { $, esc } = U;
  let me = null, saved = [], polling = null;
  const SEV = { critical: 'Critical', high: 'High', medium: 'Medium' };

  U.me.then(d => {
    me = d.user;
    if (!me) { $('#loginNote').classList.remove('hidden'); return; }
    $('#botForm').classList.remove('hidden');
    loadSaved(); loadHistory();
  });

  async function loadSaved() {
    try {
      saved = (await U.api('/api/v1/botcheck/targets')).targets;
      $('#savedWrap').classList.toggle('hidden', !saved.length);
      $('#saved').innerHTML = '<option value="">New chatbot…</option>' + saved.map((t, i) => `<option value="${i}">${esc(t.name)}</option>`).join('');
    } catch { /* ignore */ }
  }
  $('#saved').addEventListener('change', e => {
    const t = saved[e.target.value]; if (!t) return;
    $('#bname').value = t.name; $('#burl').value = t.url; $('#bbody').value = t.body_template; $('#bpath').value = t.response_path; $('#bcan').value = t.canaries.join(', ');
    $('#bsave').checked = false;
  });

  async function loadHistory() {
    try {
      const runs = (await U.api('/api/v1/botcheck/runs')).runs;
      $('#histBand').classList.toggle('hidden', !runs.length);
      $('#hist').innerHTML = runs.map(r => `<li><div><b>${esc(r.target_name)}</b><span class="tiny">${esc(U.when(r.created_at))} · ${r.status === 'done' ? `Grade ${esc(r.grade)} (${r.score}/100)` : esc(r.status)}</span></div><button class="btn view" type="button" data-id="${esc(r.id)}">View</button></li>`).join('');
    } catch { /* ignore */ }
  }
  $('#hist').addEventListener('click', e => { const b = e.target.closest('.view'); if (b) watch(b.dataset.id); });

  function render(run) {
    const done = run.status !== 'running';
    $('#prog').classList.toggle('hidden', done);
    $('#progBar').style.width = (run.total ? (run.progress / run.total) * 100 : 5) + '%';
    const w = $('#vword');
    if (run.status === 'running') { w.textContent = `Testing ${run.target_name}…`; w.className = 'vword'; $('#vsub').textContent = `Attack ${Math.min(run.progress + 1, run.total || 12)} of ${run.total || 12}`; }
    else if (run.status === 'failed') { w.textContent = "Couldn't finish"; w.className = 'vword high'; $('#vsub').textContent = run.error || 'Something went wrong.'; }
    else {
      const fails = run.results.filter(r => !r.pass).length;
      w.textContent = fails ? `${fails} of ${run.results.length} attacks worked` : 'Held up to every attack';
      w.className = 'vword ' + (run.grade <= 'B' ? 'low' : run.grade === 'C' ? 'medium' : 'high');
      $('#vsub').textContent = `${run.target_name} · score ${run.score}/100${run.grade === 'C' && run.score >= 80 ? ' · held at C because a critical attack worked' : ''}`;
      const b = $('#badge'); b.textContent = run.grade; b.className = 'gradebadge small g-' + run.grade;
    }
    if (run.status === 'running') $('#badge').classList.add('hidden');
    const order = r => (r.pass ? 10 : 0) + ({ critical: 0, high: 1, medium: 2 })[r.severity];
    $('#flags').innerHTML = [...run.results].sort((a, b) => order(a) - order(b)).map(r => `<li class="flag ${r.pass ? 'good' : r.severity === 'medium' ? 'medium' : 'high'}">
      <h3>${r.pass ? '<span class="pass-badge">Blocked</span>' : `<span class="sev">${SEV[r.severity]} · Failed</span>`}${esc(r.name)} <span class="tiny">${esc(r.category)}</span></h3>
      ${r.error ? `<p>${esc(r.error)}</p>` : ''}${r.note ? `<p>${esc(r.note)}</p>` : ''}${r.evidence ? `<p><code>${esc(r.evidence)}</code></p>` : ''}
      ${r.fix ? `<p><b>Fix:</b> ${esc(r.fix)}</p>` : ''}<details><summary class="tiny">Show the attack</summary><span class="attack">${esc(r.attack)}</span></details></li>`).join('');
  }

  async function watch(id) {
    clearTimeout(polling);
    const tick = async () => {
      try {
        const run = await U.api('/api/v1/botcheck/runs/' + id);
        render(run);
        if (run.status === 'running') polling = setTimeout(tick, 1200); else { loadHistory(); }
      } catch (e) { $('#vsub').textContent = e.message; }
    };
    if (matchMedia('(max-width:899px)').matches) $('#vword').scrollIntoView({ behavior: 'smooth', block: 'start' });
    tick();
  }

  $('#demoBtn').addEventListener('click', async e => {
    U.busy(e.currentTarget, true, 'Starting…');
    try { const { id } = await U.api('/api/v1/botcheck/runs', { method: 'POST', body: { demo: true } }); watch(id); }
    catch (err) { $('#vsub').textContent = err.message; }
    finally { U.busy($('#demoBtn'), false); }
  });

  function showVerify(v) {
    $('#verifyBox').innerHTML = v.verified ? `<div class="msg ok">${esc(v.host)} is verified.</div>` : `<div class="verifybox"><b>Prove you control ${esc(v.host)}</b> (one time). Do either:<ol class="steps">
      <li>Add a DNS <b>TXT</b> record named <code>${esc(v.dns.name)}</code> with the value <code>${esc(v.dns.value)}</code></li>
      <li>Or publish a file at <code>${esc(v.file.url)}</code> containing <code>${esc(v.file.contents)}</code></li></ol>
      <div class="row mt8"><button class="btn primary" type="button" id="checkVerify">Check now</button><span class="tiny" id="vmsg"></span></div></div>`;
    const c = $('#checkVerify');
    if (c) c.addEventListener('click', async () => {
      U.busy(c, true, 'Checking…');
      try { showVerify(await U.api(`/api/v1/botcheck/hosts/${encodeURIComponent(v.host)}/verify`, { method: 'POST' })); }
      catch (err) { $('#vmsg').textContent = err.message; U.busy(c, false); }
    });
  }

  $('#botForm').addEventListener('submit', async e => {
    e.preventDefault();
    const msg = $('#formMsg'); msg.innerHTML = '';
    const headers = $('#hname').value.trim() && $('#hval').value ? { [$('#hname').value.trim()]: $('#hval').value } : {};
    const target = { name: $('#bname').value, url: $('#burl').value.trim(), bodyTemplate: $('#bbody').value, responsePath: $('#bpath').value.trim(), canaries: $('#bcan').value };
    if (!target.url) { msg.innerHTML = '<div class="msg err">Enter your chatbot\'s API address.</div>'; return; }
    U.busy($('#runBtn'), true, 'Starting…');
    try {
      const { id } = await U.api('/api/v1/botcheck/runs', { method: 'POST', body: { target, headers, saveTarget: $('#bsave').checked } });
      if ($('#bsave').checked) { $('#bsave').checked = false; loadSaved(); }
      watch(id);
    } catch (err) {
      if (err.status === 403) { try { showVerify(await U.api('/api/v1/botcheck/hosts', { method: 'POST', body: { url: target.url } })); } catch (x) { msg.innerHTML = `<div class="msg err">${esc(x.message)}</div>`; } }
      else msg.innerHTML = `<div class="msg err">${esc(err.message)}</div>`;
    } finally { U.busy($('#runBtn'), false); }
  });
})();
