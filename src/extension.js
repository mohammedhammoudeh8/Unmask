// Serves the browser extension as a zip with this site's address already filled in.
import JSZip from 'jszip';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { baseUrl } from './mailer.js';

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'extension');
const cache = new Map();

export async function extensionZip(req, res, next) {
  try {
    const site = baseUrl(req);
    if (!cache.has(site)) {
      const zip = new JSZip();
      const add = (rel) => {
        const full = path.join(dir, rel);
        if (fs.statSync(full).isDirectory()) { for (const f of fs.readdirSync(full)) add(path.join(rel, f)); return; }
        let data = fs.readFileSync(full);
        if (rel === 'config.js') data = Buffer.from(data.toString().replace('__UNMASK_URL__', site));
        zip.file(path.join('unmask-extension', rel).split(path.sep).join('/'), data);
      };
      for (const f of fs.readdirSync(dir)) add(f);
      cache.set(site, await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' }));
    }
    res.set('content-type', 'application/zip').set('content-disposition', 'attachment; filename="unmask-extension.zip"').send(cache.get(site));
  } catch (e) { next(e); }
}
