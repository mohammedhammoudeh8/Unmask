(() => {
  const { $, esc } = U;
  const fmt = n => Number(n).toLocaleString();
  U.api('/api/v1/trends').then(d => {
    const t = d.totals;
    $('#totals').innerHTML = [[t.total, 'scans so far'], [t.phishing_caught, 'phishing attempts flagged'], [t.injections_caught, 'AI prompt injections caught'], [t.last30, 'scans in the last 30 days']]
      .map(([v, l]) => `<div><b>${fmt(v)}</b><span>${l}</span></div>`).join('');
    const s = d.scamOfTheWeek;
    $('#sotw').innerHTML = `<p class="eyebrow">Scam of the week</p><h2 class="sec">${esc(s.name)}</h2>
      <p class="mt8 lead">${esc(s.summary)}</p>
      <div class="sotwcols mt14"><div><h3>How to spot it</h3><ul>${s.signs.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>
      <div><h3>What to do</h3><p>${esc(s.action)}</p></div></div>
      <p class="tiny mt14">${s.basedOnData ? `Picked because it was the most common serious red flag in the last 7 days (${fmt(s.count)} high-risk scans).` : 'Not enough scans this week yet, so this is a featured pick.'}</p>`;
    const max = Math.max(1, ...d.daily.map(x => x.high + x.medium + x.low));
    $('#days').innerHTML = d.daily.map(x => {
      const tot = x.high + x.medium + x.low, day = new Date(x.day + 'T12:00:00');
      const seg = (n, c) => n ? `<i class="${c}" data-h="${(n / max) * 100}"></i>` : '';
      return `<div class="day" title="${esc(x.day)}: ${tot} scans (${x.high} high risk)"><div class="stack">${seg(x.low, 'low')}${seg(x.medium, 'medium')}${seg(x.high, 'high')}</div><span>${day.toLocaleDateString(undefined, { month: 'numeric', day: 'numeric' })}</span></div>`;
    }).join('');
    const topMax = Math.max(1, ...d.topFindings.map(x => x.count));
    $('#tops').innerHTML = d.topFindings.length ? d.topFindings.map(x => `<div class="barrow"><span class="bl">${esc(x.name)}</span><span class="bt"><i data-w="${(x.count / topMax) * 100}"></i></span><span class="bn">${fmt(x.count)}</span></div>`).join('') : '<p class="muted">No data yet. Numbers appear as people use Unmask.</p>';
    // Sizes are set through the DOM because the site's security policy blocks inline style attributes.
    document.querySelectorAll('[data-h]').forEach(el => { el.style.height = el.dataset.h + '%'; });
    document.querySelectorAll('[data-w]').forEach(el => { el.style.width = el.dataset.w + '%'; });
  }).catch(e => { $('#sotw').innerHTML = `<p class="msg err">${esc(e.message)}</p>`; });
})();
