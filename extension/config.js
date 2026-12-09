// The site this extension talks to. Filled in automatically when you download the
// extension from your Unmask site; you can also change it on the extension's options page.
export const DEFAULT_SITE = '__UNMASK_URL__';
export async function site() {
  const { site } = await chrome.storage.sync.get('site');
  const s = site || DEFAULT_SITE;
  return s.startsWith('http') ? s.replace(/\/$/, '') : 'http://localhost:3000';
}
// Content is passed in the URL fragment (#text=...), which browsers never send to the server.
export const openTool = async (tool, text) => chrome.tabs.create({ url: `${await site()}/${tool}#text=${encodeURIComponent(text.slice(0, 100000))}` });
