(() => {
  const { $, esc } = U;
  const form = $('#resetForm'), mode = form.dataset.mode, msg = $('#formMsg');
  const token = new URLSearchParams(location.search).get('token');
  if (mode === 'reset' && !token) msg.innerHTML = '<div class="msg err">This page needs the link from your reset email. <a href="/forgot">Request a new one</a>.</div>';
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = $('#submit'); msg.innerHTML = '';
    U.busy(btn, true, mode === 'forgot' ? 'Sending…' : 'Saving…');
    try {
      if (mode === 'forgot') {
        const d = await U.api('/api/auth/forgot', { method: 'POST', body: { email: $('#email').value.trim() } });
        msg.innerHTML = `<div class="msg ok">${esc(d.message)}</div>`; form.querySelector('.field').remove(); btn.remove();
      } else {
        await U.api('/api/auth/reset', { method: 'POST', body: { token, password: $('#password').value } });
        location.href = '/dashboard';
      }
    } catch (err) { msg.innerHTML = `<div class="msg err">${esc(err.message)}</div>`; }
    finally { if (btn.isConnected) U.busy(btn, false); }
  });
})();
