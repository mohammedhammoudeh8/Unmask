import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import path from 'path';
import { fileURLToPath } from 'url';
import { config } from './config.js';
import { identify, csrf } from './auth.js';
import authRoutes from './routes/auth.js';
import scanRoutes from './routes/scan.js';
import accountRoutes from './routes/account.js';
import { teams as teamRoutes, alerts as alertRoutes } from './routes/teams.js';
import inboundRoutes from './routes/inbound.js';
import { extensionZip } from './extension.js';
import botRoutes, { demoBot } from './routes/botcheck.js';

const pub = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) app.set('trust proxy', config.trustProxy);

  app.use(helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'"],
        fontSrc: ["'self'"], imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"],
        objectSrc: ["'none'"], frameAncestors: ["'none'"], formAction: ["'self'"], baseUri: ["'self'"],
        upgradeInsecureRequests: config.isProd ? [] : null
      }
    },
    crossOriginEmbedderPolicy: false
  }));

  // The public API can be called from other sites with an API key. Cookies are never allowed cross-site.
  app.use('/api/v1', (req, res, next) => {
    res.set('Access-Control-Allow-Origin', '*');
    res.set('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-API-Key');
    res.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
  });

  // Email provider webhooks: own body parser (bigger limit), no cookies, authenticated by a secret token.
  app.use('/api/inbound', inboundRoutes);

  app.use(cookieParser());
  app.use(express.json({ limit: '2mb' }));
  app.use(express.urlencoded({ extended: false, limit: '2mb' }));
  app.use('/api', identify, csrf, (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });

  app.use('/api/auth', authRoutes);
  app.use('/api/v1', scanRoutes);
  app.use('/api/v1', accountRoutes); // GET /api/v1/scans works with an API key too
  app.use('/api', accountRoutes);
  app.use('/api/teams', teamRoutes);
  app.use('/api/alerts', alertRoutes);
  app.use('/api/v1/botcheck', botRoutes);
  app.use('/api/demo', demoBot);
  app.get('/healthz', (req, res) => res.json({ ok: true }));

  app.get('/downloads/unmask-extension.zip', extensionZip);
  // If the app's service worker isn't running yet, a share lands here; send people to Phish Check.
  app.post('/share-target', (req, res) => res.redirect(303, '/phish'));
  // security.txt (RFC 9116): where to report vulnerabilities.
  app.get('/.well-known/security.txt', (req, res) => {
    const expires = new Date(Date.now() + 300 * 864e5).toISOString();
    res.type('text/plain').send(`Contact: ${config.securityContact}\nExpires: ${expires}\nPreferred-Languages: en\nPolicy: https://github.com/mohammedhammoudeh8/Unmask/blob/main/SECURITY.md\n`);
  });
  app.get('/r/:id', (req, res) => res.sendFile(path.join(pub, 'share.html')));
  // Pages, CSS and JS are revalidated on every visit (cheap 304s via ETag), so a new deploy shows up
  // immediately and pages never mix with old cached scripts. Fonts and images rarely change and are cached for a week.
  app.use(express.static(pub, { extensions: ['html'], setHeaders: (res, file) => {
    res.set('Cache-Control', /\.(woff2|png|svg)$/.test(file) ? 'public, max-age=604800' : 'no-cache');
    if (file.endsWith('.webmanifest')) res.set('Content-Type', 'application/manifest+json');
  } }));
  app.use('/api', (req, res) => res.status(404).json({ error: 'No such endpoint. See /docs.' }));
  app.use((req, res) => res.status(404).sendFile(path.join(pub, '404.html')));

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: `File is too large. The limit is ${config.maxUploadMb} MB.` });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request is too large.' });
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Request body is not valid JSON.' });
    if (err.status === 400) return res.status(400).json({ error: err.message });
    console.error(err);
    res.status(500).json({ error: 'Something went wrong on our side. Please try again.' });
  });
  return app;
}
