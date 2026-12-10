# Unmask

Unmask is a web app for two security problems that hit regular people and companies right now:

- **Phish Check** scores a suspicious email or text for phishing. It catches spoofed senders (SPF/DKIM/DMARC failures, display-name tricks, Reply-To mismatches), lookalike and brand-stuffed links (`paypa1.com`, `paypal.com.secure-login.verify-id.top`), URL shorteners, risky domain endings, pressure language, callback scams and dangerous attachment types. Links can also be checked live against Google Safe Browsing and VirusTotal.
- **Prompt X-Ray** scans documents before they're given to an AI tool. It reveals indirect prompt injection hidden from humans: white, tiny or invisible text in HTML, Word and PDF files, `display:none` blocks, comments, invisible Unicode "tag" characters (decoded), zero-width characters, data-stealing image links and Base64-encoded instructions. It then returns a clean copy with the hidden content removed.

Both tools explain every finding in plain English. Anyone can use them without an account. A free account adds scan history, team workspaces, alerts and API keys.

Plus three more tools:

- **Link Inspector** follows a link from the server (never the user's device), showing every redirect, the final site, domain age (RDAP), the TLS certificate, and whether the page asks for a password or card number.
- **Email Security Grade** gives any domain an A–F grade for SPF, DKIM, DMARC, MTA-STS and TLS-RPT, with the exact DNS records to fix each gap.
- **Bot Check** red-teams your own AI chatbot with 12 attacks (prompt injection, invisible Unicode, fake-clinician authority, markdown-image data theft, unsafe medical advice jailbreaks) and grades it. You must prove you control the bot's domain first. A deliberately vulnerable demo bot, MediBot, is built in.

Other ways in: **upload a screenshot** (OCR + QR code reading), **forward an email** to a scan address and get the verdict by reply, or use the **browser extension** (right-click to check links, and a paste guard on ChatGPT, Claude, Gemini and Copilot). The public **Trends** page shows anonymous totals and a "scam of the week".

## Features

- Phishing and prompt-injection engines, with 38 automated tests that run on every push (GitHub Actions)
- Domain-age and certificate checks inside Phish Check. Links are never visited automatically, so tracking links can't tip off scammers
- SSRF-safe outbound requests everywhere: public hosts and standard ports only, checked after DNS lookup and pinned for the connection
- Installable app (PWA). On Android, share a text or screenshot straight to Unmask from any app
- Dependabot updates, `SECURITY.md`, and `/.well-known/security.txt`
- Screenshot scanning: OCR (Tesseract, fully offline) and QR code decoding
- AI second opinion (Anthropic) for borderline results, hardened against prompt injection: random delimiters, strict JSON validation, and the AI can only raise a score, never lower it
- Email-forwarding scanner: forward an email (inline or as attachment), a screenshot or a document and get a reply with the verdict and a details link
- Team workspaces with owner/admin/member roles, one-time invite links, shared history and CSV export (with spreadsheet-formula injection protection)
- Slack, Discord or generic webhook alerts, with SSRF protection (HTTPS only, private IPs blocked after DNS lookup, no redirects)
- Shareable result links that show verdict and findings only, never the content, and expire after 30 days
- Password reset by email (one-time, 1-hour tokens, stored hashed)
- Public trends page from anonymous counters (no user, IP or content)
- Chrome/Edge extension, downloadable from the site with your address pre-filled
- File support: PDF (white, tiny and render-mode-3 invisible text, annotations, metadata), Word .docx (hidden-text formatting, white or tiny runs, comments, document properties), HTML, email, Markdown, text, JSON, CSV
- Live link reputation through Google Safe Browsing and VirusTotal, with lookups cached for 24 hours
- Accounts with bcrypt password hashing, hashed session tokens, password change and account deletion
- Scan history that stores results only, never the scanned content
- Public REST API with hashed API keys, per-key daily quotas and CORS for server-to-server use
- Security headers (strict CSP, no inline scripts), CSRF protection, rate limiting on login, signup and anonymous scans
- Fonts are self-hosted, so the site makes no third-party requests

## Tech stack

Node.js 20+ with Express, PostgreSQL, and a vanilla HTML/CSS/JS frontend with no build step. Parsing uses `linkedom` (HTML), `jszip` (Word) and `pdfjs-dist` (PDF).

```
src/
  server.js          starts the app, runs migrations, hourly cleanup
  app.js             Express setup, security headers, routing, error handling
  auth.js            sessions, API keys, CSRF, quotas
  reputation.js      Safe Browsing + VirusTotal lookups with cache
  engine/phish.js    Phish Check rules and scoring
  engine/xray.js     Prompt X-Ray: HTML/text parsing, Unicode decoding, scoring
  engine/files.js    Word and PDF parsers
  routes/            auth, scan, account, teams/alerts and inbound-email endpoints
  engine/images.js   OCR and QR code reading for screenshots
  ai.js              AI second opinion
  services.js        workspaces, share links, trend events, webhook alerts (SSRF-safe)
  mailer.js          email sending (Resend) and email layout
  trends.js          public trends + scam-of-the-week explainers
  extension.js       serves the browser extension zip
  net.js             SSRF-safe outbound HTTP/TLS
  linkinfo.js        domain age (RDAP), certificates, link inspection
  domaingrade.js     email-security grader
  botcheck/          Bot Check attacks, runner and the MediBot demo
extension/           Chrome/Edge extension source
.github/             CI tests and Dependabot
migrations/          SQL schema
public/              website (pages, CSS, JS, fonts)
test/                engine + API tests, sample PDF/Word fixtures
```

## Run it locally

You need Node.js 20 or newer and PostgreSQL. The easiest way to get Postgres is Docker.

```bash
npm install
cp .env.example .env
docker compose up -d        # starts Postgres on localhost:5432 (or point DATABASE_URL at your own)
npm run dev                 # http://localhost:3000, creates the tables on first run
```

Run the tests (they use a separate `unmask_test` database and wipe it first):

```bash
createdb -h localhost -U unmask unmask_test   # once; password "unmask" with the Docker setup
npm test
```

## Optional services

Every optional feature turns itself on when its key is set and stays hidden otherwise.

| Feature | What to set | Where to get it |
|---|---|---|
| Emailed links (needed for the features below) | `APP_URL` = your site address, e.g. `https://unmask.onrender.com` | Your Render URL or custom domain |
| Sending email (password reset, invites, forwarding replies) | `RESEND_API_KEY`, `MAIL_FROM` | [resend.com](https://resend.com), free for 3,000 emails/month. To send from your own address, verify your domain there; until then use `Unmask <onboarding@resend.dev>` (it can only email your own Resend account address) |
| AI second opinion | `ANTHROPIC_API_KEY` (and optionally `AI_MODEL`, `AI_HOURLY_LIMIT`) | [console.anthropic.com](https://console.anthropic.com). Usage costs a fraction of a cent per review; set a monthly spend limit in the console |
| Email-forwarding scanner | `INBOUND_SECRET` (Render generates one), `INBOUND_ADDRESS` | See below |
| Link reputation | `GOOGLE_SAFE_BROWSING_KEY`, `VIRUSTOTAL_KEY` | See below |

### Email-forwarding scanner

You need a service that receives email for an address and posts it to a webhook:

- **Postmark** (simplest): create an Inbound stream, set its webhook to `https://YOUR-SITE/api/inbound/postmark?token=YOUR_INBOUND_SECRET`, and turn on "Include raw email content". Postmark gives you an inbound address right away, and you can also forward one of your own (e.g. `scan@yourdomain.com`) to it.
- **Cloudflare Email Routing** (free, needs your own domain on Cloudflare): add an Email Worker that posts the raw message to `https://YOUR-SITE/api/inbound/raw?token=YOUR_INBOUND_SECRET`.

Set `INBOUND_ADDRESS` to the address people should forward to; it's shown on the Phish Check page and dashboard. Forwarding "as attachment" keeps the original headers, so SPF/DKIM/DMARC get checked. Auto-replies and bounces are ignored, and each sender is limited to `INBOUND_DAILY_LIMIT` scans a day.

### Browser extension

The `extension/` folder is a Chrome/Edge (Manifest V3) extension. Your site serves it at `/downloads/unmask-extension.zip` with your address filled in, and the `/extension` page explains how to install it ("Load unpacked"). To publish it on the Chrome Web Store later, zip that download and submit it (one-time $5 developer fee).

## Turn on link reputation (optional, free)

1. **Google Safe Browsing**: in Google Cloud Console, create a project, enable the "Safe Browsing API", and create an API key. Put it in `GOOGLE_SAFE_BROWSING_KEY`. The free Lookup API is for non-commercial use. If you start charging for Unmask, switch to Google's paid Web Risk API.
2. **VirusTotal**: create a free account at virustotal.com and copy your API key into `VIRUSTOTAL_KEY`. The free tier allows 4 lookups a minute and 500 a day, so Unmask checks at most 4 new links per scan and caches results.

Unmask only looks links up. It never submits them to VirusTotal, because submitted URLs become visible to other VirusTotal users.

## Deploy for free (Render + Neon)

1. Push this folder to a GitHub repo.
2. Create a free Postgres database at [neon.tech](https://neon.tech) and copy its connection string.
3. On [render.com](https://render.com): **New → Blueprint**, pick the repo (it reads `render.yaml`), and paste the connection string into `DATABASE_URL`. Add the link-reputation keys if you have them.
4. Render builds and starts it. Tables are created automatically, and `/healthz` reports health.
5. Optional: add your own domain under the service's Settings → Custom Domains. Render issues HTTPS automatically.

The free Render plan sleeps after 15 minutes of no traffic, so the first visit after that takes a few seconds. Any host that runs Node or Docker works too (Railway, Fly.io, a VPS). Set `NODE_ENV=production`, `TRUST_PROXY=1` behind a proxy, and `DATABASE_SSL=true` for hosted Postgres.

## API quick start

Create a key in the dashboard, then:

```bash
curl -X POST https://your-domain/api/v1/phish \
  -H "Authorization: Bearer $UNMASK_KEY" -H "Content-Type: application/json" \
  -d '{"text":"Your account is locked. Verify at http://paypa1.com/login"}'

curl -X POST https://your-domain/api/v1/xray \
  -H "Authorization: Bearer $UNMASK_KEY" -F "file=@resume.pdf"
```

Full reference is at `/docs` on the running site.

## Security design notes

- Passwords: bcrypt (cost 12). Login timing is the same whether or not the email exists.
- Sessions: random 256-bit tokens in HttpOnly, SameSite=Lax cookies (Secure in production). Only SHA-256 hashes are stored. Changing your password signs out other devices.
- API keys: `um_live_` + 192 random bits, shown once, stored as SHA-256. Keys can't create other keys.
- CSRF: cookie-authenticated writes require an `X-Unmask` header, which other sites can't send without a CORS preflight that the server never approves.
- Content: scanned text and files are processed in memory and dropped. History keeps verdicts, scores, finding titles and a generic label.
- Untrusted input is always rendered as text (escaped) in the browser, so a malicious sample can't attack the scanner page. HTML is parsed with a DOM library that never executes scripts.

## Continuous integration

`.github/workflows/test.yml` runs `npm audit` and the full test suite against a real Postgres on every push and pull request. The green check next to a commit on GitHub means everything passed. To enable private vulnerability reports (linked from security.txt), go to the repo's **Settings → Code security → Private vulnerability reporting**.

## Updating your deployed site

If you deployed from GitHub, upload the changed files to the repo (or use GitHub Desktop). Render redeploys automatically and runs any new database migrations on start. New settings from `render.yaml` appear in Render's Environment tab for you to fill in.

## Limits and ideas for what's next

- Rule-based checks can be dodged by rewording; the AI second opinion narrows that gap but costs money per review.
- Scanned PDFs (images of text) aren't OCR'd yet; screenshots are.
- OCR needs roughly 150–250 MB of memory while running. Render's free plan (512 MB) handles it, but busy sites should move up a plan.
- Share-link tokens are kept in memory for 30 minutes, which is fine on one server. Running several servers would need a shared store like Redis.
- Ideas: Outlook/Gmail add-ins, SSO for teams, a Chrome Web Store listing, and an ML classifier trained on labeled scans.
