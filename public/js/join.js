(() => {
  const { $, esc } = U;
  const token = new URLSearchParams(location.search).get('token'), box = $('#joinMsg');
  if (!token) { box.innerHTML = '<div class="msg err">This page needs an invite link. Ask your team admin to send one.</div>'; return; }
  U.me.then(async ({ user }) => {
    const back = encodeURIComponent(location.pathname + location.search);
    if (!user) { box.innerHTML = `<p>You've been invited to a team on Unmask. Log in or create a free account to accept.</p><div class="row mt14"><a class="btn primary" href="/signup?next=${back}">Create account</a><a class="btn" href="/login?next=${back}">Log in</a></div>`; return; }
    box.innerHTML = `<p>Accept this invite as <b>${esc(user.email)}</b>?</p><div class="row mt14"><button class="btn primary" id="accept" type="button">Join team</button><a class="btn" href="/dashboard">Not now</a></div>`;
    $('#accept').addEventListener('click', async e => {
      U.busy(e.currentTarget, true, 'Joining…');
      try { const d = await U.api('/api/teams/join', { method: 'POST', body: { token } }); box.innerHTML = `<div class="msg ok">You joined ${esc(d.team.name)}.</div><a class="btn primary mt8" href="/dashboard">Go to the team dashboard</a>`; }
      catch (err) { box.innerHTML = `<div class="msg err">${esc(err.message)}</div>`; }
    });
  });
})();
