(() => {
  const { $, esc } = U;
  const id = location.pathname.split('/').pop();
  U.api('/api/v1/share/' + encodeURIComponent(id)).then(d => {
    const r = d.result, tool = d.tool === 'phish' ? 'Phish Check' : 'Prompt X-Ray';
    document.title = `${r.verdict.label} · Shared ${tool} result · Unmask`;
    $('#stitle').textContent = `Shared ${tool} result`;
    $('#smeta').textContent = `Checked ${new Date(d.created_at).toLocaleDateString(undefined, { month: 'long', day: 'numeric', year: 'numeric' })}${r.format ? ' · ' + r.format.toUpperCase() + ' file' : ''}. The original content isn't stored.`;
    const cols = d.tool === 'phish' ? '20fr 30fr 50fr' : '15fr 35fr 50fr';
    if (d.tool === 'xray') $('#scale').innerHTML = '<span>Clean</span><span>Review</span><span>Injection</span>';
    U.renderVerdict(r, cols);
    U.renderFindings(r.findings, r.goodSigns || []);
  }).catch(e => {
    $('#stitle').textContent = 'Result not found'; $('#smeta').textContent = e.message;
    document.querySelector('.work .verdict').innerHTML = '<p class="muted">This shared result has expired or the link is wrong.</p>';
  });
})();
