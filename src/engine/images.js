// Screenshots and photos: read QR codes and pull text out with OCR, all on this server.
import sharp from 'sharp';
import jsQR from 'jsqr';
import { createWorker } from 'tesseract.js';
import { createRequire } from 'module';
import { UserError } from './files.js';

const eng = createRequire(import.meta.url)('@tesseract.js-data/eng');
let worker = null, idle = null;

async function getWorker() {
  clearTimeout(idle);
  // Free the OCR engine's memory after two quiet minutes (matters on small servers).
  idle = setTimeout(() => { const w = worker; worker = null; w?.then(x => x.terminate()).catch(() => {}); }, 120e3);
  idle.unref?.();
  if (!worker) worker = createWorker('eng', 1, { langPath: eng.langPath, gzip: true, cacheMethod: 'none' });
  return worker;
}

export const isImage = (buf, name = '') => /\.(png|jpe?g|webp|gif|bmp|tiff?|heic)$/i.test(name) || buf[0] === 0x89 && buf[1] === 0x50 || buf[0] === 0xff && buf[1] === 0xd8 || buf.subarray(8, 12).toString() === 'WEBP';

async function findQr(img) {
  const found = new Set();
  // Try the image at a couple of sizes, since QR detection is sensitive to scale.
  for (const width of [null, 1000, 600]) {
    let p = img.clone().ensureAlpha();
    if (width) p = p.resize({ width, withoutEnlargement: true });
    const { data, info } = await p.raw().toBuffer({ resolveWithObject: true });
    const code = jsQR(new Uint8ClampedArray(data.buffer, data.byteOffset, data.length), info.width, info.height, { inversionAttempts: 'attemptBoth' });
    if (code?.data) found.add(code.data.trim());
    if (found.size) break;
  }
  return [...found];
}

export async function readImage(buf) {
  let img;
  try {
    img = sharp(buf, { limitInputPixels: 40e6 }).rotate();
    const meta = await img.metadata();
    if (!meta.width) throw new Error('no size');
  } catch { throw new UserError("Couldn't read that image. Use a PNG, JPG or WebP screenshot."); }
  const qr = await findQr(img);
  const meta = await img.metadata();
  // Upscale small screenshots and convert to grayscale: Tesseract reads larger, high-contrast text far better.
  const prepared = await img.clone().resize({ width: Math.min(2400, Math.max(meta.width, 1400)), withoutEnlargement: false }).grayscale().normalize().png().toBuffer();
  const w = await getWorker();
  const { data } = await w.recognize(prepared);
  const text = (data.text || '').replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  return { text, qr, confidence: Math.round(data.confidence || 0) };
}

// Stops the OCR engine (used by tests and on shutdown).
export async function stopOcr() { clearTimeout(idle); const w = worker; worker = null; if (w) await (await w).terminate(); }
