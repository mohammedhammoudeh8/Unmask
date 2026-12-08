# Unmask

Unmask is a web app for two security problems that hit regular people and companies right now:

- **Phish Check** scores a suspicious email or text for phishing. It catches spoofed senders (SPF/DKIM/DMARC failures, display-name tricks, Reply-To mismatches), lookalike and brand-stuffed links (`paypa1.com`, `paypal.com.secure-login.verify-id.top`), URL shorteners, risky domain endings, pressure language, callback scams and dangerous attachment types. Links can also be checked live against Google Safe Browsing and VirusTotal.
- **Prompt X-Ray** scans documents before they're given to an AI tool. It reveals indirect prompt injection hidden from humans: white, tiny or invisible text in HTML, Word and PDF files, `display:none` blocks, comments, invisible Unicode "tag" characters (decoded), zero-width characters, data-stealing image links and Base64-encoded instructions. It then returns a clean copy with the hidden content removed.

Both tools explain every finding in plain English. Anyone can use them without an account. A free account adds scan history and API keys.

## Features

- Phishing and prompt-injection engines, with 21 automated tests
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
  routes/            auth, scan and account endpoints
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

## Limits and ideas for what's next

- Detection is rule-based, so a reworded attack can get past it. A good next step is a small ML classifier, or an LLM "second opinion" for borderline scores.
- Scanned PDFs (images of text) need OCR to be checked.
- Other ideas: a browser extension, an Outlook/Gmail add-in, team workspaces, email forwarding (forward a suspicious email to scan@ and get a reply), and password reset by email.
