import { DEFAULT_SITE } from './config.js';
const site = document.getElementById('site'), guard = document.getElementById('guard'), status = document.getElementById('status');
chrome.storage.sync.get(['site', 'guard']).then(v => {
  site.value = v.site || (DEFAULT_SITE.startsWith('http') ? DEFAULT_SITE : '');
  guard.checked = v.guard !== false;
});
document.getElementById('save').addEventListener('click', async () => {
  let s = site.value.trim().replace(/\/$/, '');
  if (s && !/^https?:\/\//.test(s)) s = 'https://' + s;
  await chrome.storage.sync.set({ site: s, guard: guard.checked });
  status.textContent = 'Saved.';
});
