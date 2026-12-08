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
  let last = null, sentText = '';
  $('#samples').innerHTML = SAMPLES.map((s, i) => `<button class="btn" type="button" data-i="${i}">${esc(s[0])}</button>`).join('');

  U.me.then(({ user, reputation }) => {
    if (reputation) $('#repOpt').classList.remove('hidden');
    if (user) $('#saveOpt').classList.remove('hidden');
  });

  function render(r) {
    U.renderVerdict(r, '20fr 30fr 50fr');
    const c = { high: 0, medium: 0, low: 0 }; r.findings.forEach(f => c[f.severity]++);
    const sender = { failed: 'Failed', checked: 'Checked', partial: 'Partial', not_provided: 'No headers' }[r.sender.state];
    const linkStat = r.reputation?.checked ? `${r.reputation.checked} checked` : r.links.length;
    U.renderStats([[c.high, 'high-risk flags'], [c.medium + c.low, 'other warnings'], [linkStat, r.links.length === 1 ? 'link' : 'links'], [sender, 'sender check']]);
    const goods = [...r.goodSigns];
    if (r.sender.state === 'not_provided' && sentText.length > 200 && /@/.test(sentText) === false) goods.push({ title: 'Tip: add the email headers', explanation: 'Paste the full original message (Gmail: ⋮ → Show original) so the sender can be verified.' });
    U.renderFindings(r.findings, goods);
    let out = '', pos = 0;
    for (const [s, e, sev] of r.highlights) { if (s < pos) continue; out += esc(sentText.slice(pos, s)) + `<mark class="${sev}">${esc(sentText.slice(s, e))}</mark>`; pos = e; }
    $('#marked').innerHTML = out + esc(sentText.slice(pos));
  }

  async function run() {
    const text = ta.value;
    $('#err').innerHTML = '';
    if (!text.trim()) { $('#status').textContent = 'Paste a message first.'; ta.focus(); return; }
    U.busy(go, true, 'Checking…');
    try {
      sentText = text;
      last = await U.api('/api/v1/phish', { method: 'POST', body: { text, checkLinks: $('#checkLinks').checked, save: $('#save').checked && !SAMPLES.some(x => x[1] === text) } });
      render(last);
      $('#status').textContent = last.scanId ? 'Saved to your history.' : '';
      if (matchMedia('(max-width:899px)').matches) $('#vword').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (e) { $('#err').innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
    finally { U.busy(go, false); }
  }

  go.addEventListener('click', run);
  ta.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) run(); });
  $('#samples').addEventListener('click', e => {
    const b = e.target.closest('button'); if (!b) return;
    document.querySelectorAll('#samples .btn').forEach(x => x.classList.toggle('on', x === b));
    ta.value = SAMPLES[+b.dataset.i][1]; run();
  });
  $('#clear').addEventListener('click', () => { ta.value = ''; ta.focus(); document.querySelectorAll('#samples .btn').forEach(x => x.classList.remove('on')); });
  $('#copy').addEventListener('click', () => {
    if (!last) { $('#status').textContent = 'Nothing to copy yet.'; return; }
    const t = `Unmask Phish Check: ${last.verdict.label} (${last.score}/100)\n\n` + last.findings.map(f => `- [${f.severity.toUpperCase()}] ${f.title}${f.evidence ? ' (' + f.evidence + ')' : ''}`).join('\n');
    U.copy(t, $('#status'));
  });
  // Open with an example already checked, so first-time visitors see how it works.
  if (!location.hash) { ta.value = SAMPLES[0][1]; document.querySelector('#samples .btn').classList.add('on'); run(); }
})();
