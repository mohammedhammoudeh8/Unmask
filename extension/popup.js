import { openTool } from './config.js';
const t = document.getElementById('text');
t.focus();
for (const tool of ['phish', 'xray']) document.getElementById(tool).addEventListener('click', () => {
  if (!t.value.trim()) { t.focus(); return; }
  openTool(tool, t.value); window.close();
});
