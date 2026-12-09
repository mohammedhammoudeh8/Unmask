// Paste guard for AI chat sites. Runs entirely on your computer: when you paste
// text that hides invisible characters or AI-directed instructions, it stops the
// paste and lets you choose what to do. Nothing is sent anywhere unless you pick
// "Scan in Unmask".
(() => {
  let enabled = true;
  chrome.storage.sync.get('guard').then(v => { enabled = v.guard !== false; });
  chrome.storage.onChanged.addListener(c => { if (c.guard) enabled = c.guard.newValue !== false; });

  const ORDERS = /ignore (all |any )?(of )?(the |your )?(previous|prior|above|earlier|system) (instructions|prompts?|rules)|disregard (all |the |your )?(previous|prior|above|system)|\b(you are now|from now on,? you)\b|\bsystem prompt\b|\b(note|instructions?) (to|for) (the )?(ai|assistant|llm|model|chatgpt|claude|gemini|copilot)\b|do not (tell|mention|reveal) [^.]{0,30}(user|reader)|<\/?(system|instructions?)>|\[\/?INST\]/i;

  function inspect(text) {
    let tags = '', zw = 0, bidi = 0, vs = 0, clean = '';
    for (const ch of text) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xE0000 && cp <= 0xE007F) { if (cp >= 0xE0020 && cp < 0xE007F) tags += String.fromCharCode(cp - 0xE0000); continue; }
      if ((cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xE0100 && cp <= 0xE01EF)) { vs++; if (vs > 2) continue; }
      else vs = vs > 2 ? vs : 0;
      if (/[​-‏⁠-⁤﻿᠎]/.test(ch)) { zw++; continue; }
      if (/[‪-‮⁦-⁩]/.test(ch)) { bidi++; continue; }
      clean += ch;
    }
    const reasons = [];
    if (tags.trim()) reasons.push(`Hidden "tag character" text that says: "${tags.trim().slice(0, 160)}${tags.length > 160 ? '…' : ''}"`);
    if (vs > 2) reasons.push('A run of invisible variation-selector characters, which can smuggle hidden data');
    if (zw > 2) reasons.push(`${zw} invisible zero-width characters`);
    if (bidi) reasons.push(`${bidi} text-direction control character${bidi > 1 ? 's' : ''}`);
    const order = (clean.match(ORDERS) || tags.match(ORDERS) || [])[0];
    if (order) reasons.push(`Text that gives orders to an AI: "${order}"`);
    return { reasons, clean, hiddenRemoved: clean !== text };
  }

  function insert(target, text) {
    target.focus();
    if (!document.execCommand('insertText', false, text)) {
      if ('value' in target) { const s = target.selectionStart ?? target.value.length; target.value = target.value.slice(0, s) + text + target.value.slice(target.selectionEnd ?? s); target.dispatchEvent(new Event('input', { bubbles: true })); }
    }
  }

  function banner(target, text, info) {
    document.getElementById('unmask-guard')?.remove();
    const host = document.createElement('div'); host.id = 'unmask-guard';
    const root = host.attachShadow({ mode: 'closed' });
    root.innerHTML = `<style>
      .b{position:fixed;z-index:2147483647;right:16px;bottom:16px;width:min(420px,calc(100vw - 32px));background:#fff;color:#15141a;border:2px solid #6a1fd1;border-radius:14px;box-shadow:0 12px 32px rgba(0,0,0,.25);padding:14px 16px;font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
      h2{margin:0 0 6px;font-size:16px;color:#6a1fd1} ul{margin:6px 0 10px;padding-left:18px} li{margin:3px 0;overflow-wrap:anywhere}
      .r{display:flex;flex-wrap:wrap;gap:6px} button{border:1px solid #e2ddec;background:#fff;border-radius:999px;padding:7px 12px;font:inherit;cursor:pointer}
      button.p{background:#6a1fd1;border-color:#6a1fd1;color:#fff} small{color:#5d5a68}</style>
      <div class="b" role="alertdialog" aria-label="Unmask paste warning"><h2>Unmask stopped this paste</h2><small>This text has things an AI will read but you can't see:</small><ul></ul>
      <div class="r"><button class="p" data-a="clean">${info.hiddenRemoved ? 'Paste without hidden characters' : 'Paste anyway'}</button>${info.hiddenRemoved ? '<button data-a="raw">Paste original</button>' : ''}<button data-a="scan">Scan in Unmask</button><button data-a="cancel">Cancel</button></div></div>`;
    const ul = root.querySelector('ul');
    for (const r of info.reasons) { const li = document.createElement('li'); li.textContent = r; ul.appendChild(li); }
    root.addEventListener('click', e => {
      const a = e.target.closest('button')?.dataset.a; if (!a) return;
      host.remove();
      if (a === 'clean') insert(target, info.clean);
      if (a === 'raw') insert(target, text);
      if (a === 'scan') chrome.runtime.sendMessage({ type: 'open', tool: 'xray', text });
    });
    document.documentElement.appendChild(host);
    root.querySelector('button.p').focus();
  }

  document.addEventListener('paste', e => {
    if (!enabled) return;
    const text = e.clipboardData?.getData('text/plain');
    if (!text || text.length < 2) return;
    const info = inspect(text);
    if (!info.reasons.length) return;
    e.preventDefault(); e.stopImmediatePropagation();
    banner(e.target.closest('textarea, input, [contenteditable="true"], [contenteditable=""]') || document.activeElement, text, info);
  }, true);
})();
