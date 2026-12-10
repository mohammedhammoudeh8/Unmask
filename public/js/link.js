(() => {
  const { $, esc } = U;
  const SEV = { high: 'High risk', medium: 'Caution', low: 'Minor' };
  const fmtAge = d => d == null ? 'Unknown' : d < 60 ? `${d} day${d === 1 ? '' : 's'}` : d < 730 ? `${Math.round(d / 30)} months` : `${Math.floor(d / 365)} years`;
  async function run(url) {
    $('#err').innerHTML = ''; const go = $('#go');
    if (!url.trim()) { $('#url').focus(); return; }
    U.busy(go, true, 'Following link…');
    try {
      const r = await U.api('/api/v1/link', { method: 'POST', body: { url } });
      const w = $('#vword'); w.textContent = r.verdict.label; w.className = 'vword ' + r.verdict.level;
      $('#vsub').textContent = r.final ? `Ends up at ${new URL(r.final).hostname}` : (r.error || "Couldn't reach the link.");
      $('#flags').innerHTML = r.findings.map(f => `<li class="flag ${f.severity}"><h3><span class="sev">${SEV[f.severity]}</span>${esc(f.title)}</h3><p>${esc(f.explanation)}</p></li>`).join('') || '<li class="flag good"><h3><span class="sev">Good sign</span>Nothing suspicious found</h3><p>That lowers the risk but doesn\'t guarantee safety. Brand-new scam pages aren\'t always flagged yet.</p></li>';
      $('#chain').innerHTML = r.hops.map((h, i) => `<li class="${h.risk || h.error ? 'bad' : ''}"><code>${esc(h.url)}</code><span class="tiny">${h.error ? esc(h.error) : `${i === r.hops.length - 1 ? 'Final stop' : 'Sends you on' + (h.via ? ' via ' + esc(h.via) : '')} · HTTP ${h.status}`}${h.risk ? ' · ' + esc(h.risk.title) : ''}</span></li>`).join('');
      const facts = [];
      if (r.domain) facts.push(['Website', esc(r.finalDomain)], ['Registered', r.domain.unregistered ? 'Not registered' : r.domain.registered ? `${esc(r.domain.registered.slice(0, 10))} (${fmtAge(r.domain.ageDays)} ago)` : 'Unknown'], ...(r.domain.registrar ? [['Registrar', esc(r.domain.registrar)]] : []));
      if (r.cert) facts.push(['Certificate', r.cert.error && !r.cert.issuer ? esc(r.cert.error) : `${esc(r.cert.issuer)}, issued ${esc((r.cert.validFrom || '').slice(0, 10))}${r.cert.trusted === false ? ' (not trusted)' : ''}`]);
      if (r.page?.title) facts.push(['Page title', esc(r.page.title)]);
      if (r.page) facts.push(['Asks for password', r.page.passwordField ? '<b>Yes</b>' : 'No']);
      facts.push(['Threat lists', r.reputationEnabled ? (r.reputation ? `<b>${esc(r.reputation.status)}</b>` : 'Not listed') : 'Not configured']);
      $('#facts').innerHTML = facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('');
    } catch (e) { $('#err').innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
    finally { U.busy(go, false); }
  }
  $('#linkForm').addEventListener('submit', e => { e.preventDefault(); run($('#url').value); });
  const m = location.hash.match(/^#url=(.+)$/);
  if (m) { history.replaceState(null, '', location.pathname); try { $('#url').value = decodeURIComponent(m[1]); run($('#url').value); } catch { /* bad hash */ } }
})();
