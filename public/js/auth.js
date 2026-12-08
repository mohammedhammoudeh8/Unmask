(() => {
  const { $, esc } = U;
  const form = $('#authForm'), mode = form.dataset.mode;
  const next = new URLSearchParams(location.search).get('next');
  const dest = next && next.startsWith('/') && !next.startsWith('//') ? next : '/dashboard';
  U.me.then(({ user }) => { if (user) location.replace(dest); });
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = $('#submit'), msg = $('#formMsg');
    const body = { email: $('#email').value.trim(), password: $('#password').value };
    if (mode === 'signup') body.name = $('#name').value.trim();
    if (!body.email || !body.password) { msg.innerHTML = '<div class="msg err">Enter your email and password.</div>'; return; }
    msg.innerHTML = ''; U.busy(btn, true, mode === 'signup' ? 'Creating account…' : 'Logging in…');
    try { await U.api('/api/auth/' + mode, { method: 'POST', body }); location.href = dest; }
    catch (err) { msg.innerHTML = `<div class="msg err">${esc(err.message)}</div>`; U.busy(btn, false); }
  });
})();
