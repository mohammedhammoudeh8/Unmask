(() => {
  const base = location.origin + '/api/v1';
  document.getElementById('base').textContent = base;
  document.querySelectorAll('code.ex').forEach(c => { c.textContent = c.textContent.replaceAll('BASE', base); });
  document.querySelectorAll('.copyc').forEach(b => b.addEventListener('click', async () => {
    const code = b.closest('.codehead').nextElementSibling.textContent;
    try { await navigator.clipboard.writeText(code); b.textContent = 'Copied'; } catch { b.textContent = 'Select to copy'; }
    setTimeout(() => { b.textContent = 'Copy'; }, 2000);
  }));
})();
