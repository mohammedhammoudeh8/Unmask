import { openTool } from './config.js';

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: 'link', title: 'Check this link with Unmask', contexts: ['link'] });
  chrome.contextMenus.create({ id: 'phish', title: 'Check selected text for phishing', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'xray', title: 'Scan selected text for hidden AI instructions', contexts: ['selection'] });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === 'link') openTool('phish', info.linkUrl);
  if (info.menuItemId === 'phish') openTool('phish', info.selectionText || '');
  if (info.menuItemId === 'xray') openTool('xray', info.selectionText || '');
});

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type === 'open' && ['phish', 'xray'].includes(msg.tool)) openTool(msg.tool, String(msg.text || ''));
});
