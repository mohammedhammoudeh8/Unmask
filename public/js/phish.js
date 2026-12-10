(() => {
  const { $, esc } = U;
  const SAMPLES = [
    ['Fake PayPal email', `From: "PayPal Service" <service@paypal-account-security.com>
Reply-To: support.team.help@gmail.com
Return-Path: <bounce@mailer-xz.top>
Subject: Your account has been limited
Authentication-Results: mx.google.com; spf=softfail smtp.mailfrom=mailer-xz.top; dkim=none; dmarc=fail header.from=paypal-account-security.com

Dear Customer,

We noticed unusual sign-in activity on your PayPal account. For your protection, your account has been limited.

To restore access, you must verify your identity within 24 hours or your account will be closed.

Verify now: https://paypal.com.secure-login.verify-id.top/signin
Questions? Visit http://bit.ly/3PpHelp

Thank you,
PayPal Security Team`],
    ['Package text', 'USPS: Your package is on hold due to an incomplete address. Update within 12 hours to avoid return to sender: https://usps-redelivery.xyz/track?id=US9514901'],
    ['Fake renewal', `Thank you for your order!

Your Geek Squad Total Protection subscription has been renewed and $399.99 was charged to your account.

If you did not authorize this charge, call our billing desk at (888) 555-0147 within 24 hours to cancel and receive a full refund.`],
    ['Normal order email', `Hi Sam,

Your Amazon order of "USB-C cable, 2 pack" has shipped and should arrive Thursday.

Track it anytime at https://www.amazon.com/gp/your-account/order-history

Thanks for shopping with us.`]
  ];
  const ta = $('#msg'), go = $('#go');
  let last = null, sentText = '', image = null;
  $('#samples').innerHTML = SAMPLES.map((s, i) => `<button class="btn" type="button" data-i="${i}">${esc(s[0])}</button>`).join('');

  U.me.then(({ user, reputation, ai, inboundAddress }) => {
    if (reputation) $('#repOpt').classList.remove('hidden');
    if (ai) $('#aiOpt').classList.remove('hidden');
    if (user) $('#saveOpt').classList.remove('hidden');
    if (inboundAddress) $('#fwdHint').innerHTML = `Or just forward a suspicious email to <b>${esc(inboundAddress)}</b> and get the verdict by reply.`;
  });
  U.shareBox(() => last?.shareToken);

  function render(r) {
    U.renderVerdict(r, '20fr 30fr 50fr');
    const c = { high: 0, medium: 0, low: 0 }; r.findings.forEach(f => c[f.severity]++);
    const sender = { failed: 'Failed', checked: 'Checked', partial: 'Partial', not_provided: 'No headers' }[r.sender.state];
    const linkStat = r.reputation?.checked ? `${r.reputation.checked} checked` : r.links.length;
    U.renderStats([[c.high, 'high-risk flags'], [c.medium + c.low, 'other warnings'], [linkStat, r.links.length === 1 ? 'link' : 'links'], [sender, 'sender check']]);
    const goods = [...(r.goodSigns || [])];
    if (r.ai?.skipped) goods.push({ title: 'AI review skipped', explanation: `The AI second opinion didn't run (${r.ai.skipped}). The other checks are unaffected.` });
    U.renderFindings(r.findings, goods);
    let out = '', pos = 0;
    for (const [s, e, sev] of r.highlights) { if (s < pos) continue; out += esc(sentText.slice(pos, s)) + `<mark class="${sev}">${esc(sentText.slice(s, e))}</mark>`; pos = e; }
    $('#marked').innerHTML = out + esc(sentText.slice(pos));
    const fmtAge = d => d == null ? '' : d < 60 ? `registered ${d} day${d === 1 ? '' : 's'} ago` : d < 730 ? `registered ${Math.round(d / 30)} months ago` : `registered ${Math.floor(d / 365)} years ago`;
    $('#linksBox').classList.toggle('hidden', !r.links.length);
    $('#links').innerHTML = r.links.slice(0, 12).map(l => `<li><div><code>${esc(l.text)}</code><span class="tiny">${l.official ? 'Official domain' : esc(l.intel ? [fmtAge(l.intel.ageDays), l.reputation?.status === 'malicious' ? 'on a threat blocklist' : ''].filter(Boolean).join(' · ') || 'Unknown site' : 'Unknown site')}</span></div><a class="btn" href="/link#url=${encodeURIComponent(l.url)}">Inspect</a></li>`).join('');
  }

  async function run() {
    $('#err').innerHTML = '';
    const isSample = !image && SAMPLES.some(x => x[1] === ta.value);
    const save = $('#save').checked && !isSample, ai = $('#ai').checked;
    let req;
    if (image) {
      const f = new FormData(); f.append('image', image); f.append('save', String(save)); f.append('ai', String(ai)); f.append('checkLinks', String($('#checkLinks').checked));
      req = { method: 'POST', form: f };
    } else if (ta.value.trim()) {
      sentText = ta.value;
      req = { method: 'POST', body: { text: ta.value, checkLinks: $('#checkLinks').checked, save, ai } };
    } else { $('#status').textContent = 'Paste a message or upload a screenshot first.'; ta.focus(); return; }
    U.busy(go, true, image ? 'Reading screenshot…' : ai ? 'Checking with AI…' : 'Checking…');
    try {
      last = await U.api('/api/v1/phish', req);
      if (image) { sentText = last.text || ''; ta.value = sentText; image = null; $('#imgpill').textContent = last.extracted?.qr?.length ? `Read the screenshot and ${last.extracted.qr.length} QR code${last.extracted.qr.length > 1 ? 's' : ''}.` : 'Read the text from your screenshot. Check it below.'; }
      render(last);
      $('#status').textContent = last.scanId ? 'Saved to your history.' : '';
      if (matchMedia('(max-width:899px)').matches) $('#vword').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (e) { $('#err').innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
    finally { U.busy(go, false); }
  }

  function setImage(f) {
    if (!f) return;
    if (!/^image\//.test(f.type)) { $('#imgpill').textContent = 'That is not an image. Use a PNG, JPG or WebP screenshot.'; return; }
    if (f.size > 10 * 1024 * 1024) { $('#imgpill').textContent = 'That image is over 10 MB.'; return; }
    image = f; $('#imgpill').textContent = `${f.name}: reading text and QR codes…`;
    document.querySelectorAll('#samples .btn').forEach(x => x.classList.remove('on'));
    run();
  }

  go.addEventListener('click', run);
  ta.addEventListener('input', () => { image = null; });
  ta.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) run(); });
  $('#img').addEventListener('change', e => { setImage(e.target.files[0]); e.target.value = ''; });
  ta.addEventListener('dragover', e => { e.preventDefault(); ta.classList.add('drag'); });
  ta.addEventListener('dragleave', () => ta.classList.remove('drag'));
  ta.addEventListener('drop', e => { const f = e.dataTransfer.files[0]; if (f) { e.preventDefault(); ta.classList.remove('drag'); setImage(f); } });
  // Pasting a screenshot straight from the clipboard works too.
  ta.addEventListener('paste', e => { const f = [...(e.clipboardData?.files || [])].find(x => x.type.startsWith('image/')); if (f) { e.preventDefault(); setImage(f); } });
  $('#samples').addEventListener('click', e => {
    const b = e.target.closest('button'); if (!b) return;
    image = null; document.querySelectorAll('#samples .btn').forEach(x => x.classList.toggle('on', x === b));
    ta.value = SAMPLES[+b.dataset.i][1]; run();
  });
  $('#clear').addEventListener('click', () => { ta.value = ''; image = null; $('#imgpill').textContent = ''; ta.focus(); document.querySelectorAll('#samples .btn').forEach(x => x.classList.remove('on')); });
  $('#copy').addEventListener('click', () => {
    if (!last) { $('#status').textContent = 'Nothing to copy yet.'; return; }
    const t = `Unmask Phish Check: ${last.verdict.label} (${last.score}/100)\n\n` + last.findings.map(f => `- [${f.severity.toUpperCase()}] ${f.title}${f.evidence ? ' (' + f.evidence + ')' : ''}`).join('\n');
    U.copy(t, $('#status'));
  });

  (async () => {
    const shared = await U.takeShared().catch(() => null);
    if (shared?.image) return setImage(shared.image);
    if (shared?.text) { ta.value = shared.text; return run(); }
    const handed = U.takeHashText();
    if (handed) { ta.value = handed; run(); }
    else { ta.value = SAMPLES[0][1]; document.querySelector('#samples .btn').classList.add('on'); run(); }
  })();
})();
