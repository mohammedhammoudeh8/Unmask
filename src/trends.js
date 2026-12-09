// Public, anonymous trends: counts only, built from scan_events (no users, no content).
import { q } from './db.js';

export const EXPLAINERS = {
  brand_link: { name: 'Brand-name links', summary: 'Scammers put a famous name at the start of a web address, like paypal.com.secure-login.top, hoping you stop reading after the brand.', signs: ['A brand name followed by more dots and words', 'The address ends in something unfamiliar, like .top or .xyz', 'Long addresses that run off a phone screen'], action: 'Read web addresses from the right: the part just before the first single slash is the real site.' },
  lookalike_link: { name: 'Lookalike domains', summary: 'One swapped character, like paypa1.com or rnicrosoft.com, is enough to fool a quick glance.', signs: ['1 instead of l, 0 instead of o, rn instead of m', 'Extra hyphens or words around a brand'], action: "Type the company's address yourself or use its app instead of clicking." },
  from_lookalike: { name: 'Fake sender addresses', summary: "The sender's address imitates a real company with a domain it doesn't own.", signs: ['Addresses like service@paypal-account-security.com', 'The display name looks right but the address after @ does not'], action: 'Check the part after @. Only the company\'s real domain counts.' },
  from_name: { name: 'Display-name spoofing', summary: 'The name you see says a trusted company, but the actual address is a random or free email account.', signs: ['"PayPal Support" sending from a gmail.com address'], action: 'Tap or hover the sender name to see the real address.' },
  dmarc: { name: 'Failed sender verification', summary: "The email failed DMARC, meaning the sender couldn't prove they own the address shown in From.", signs: ['Only visible in the full headers ("Show original" in Gmail)'], action: 'Treat failed-DMARC mail from a "bank" or "store" as fake.' },
  cred: { name: 'Credential phishing', summary: 'The message asks you to "verify" or "confirm" your password, code or personal details through a link.', signs: ['"Verify your account"', '"Confirm your identity"', 'Requests for one-time codes'], action: 'Never enter a password or code from a link in a message. Go to the site directly.' },
  pay: { name: 'Untraceable payment requests', summary: 'Requests for gift cards, wire transfers or crypto. These are nearly impossible to reverse.', signs: ['"Buy gift cards and send the codes"', 'Urgent wire transfers', 'Pay in Bitcoin'], action: 'No real business or agency asks for gift cards. Stop and verify by phone using a number you already know.' },
  callback: { name: 'Callback scams', summary: 'A fake receipt for a charge you never made, plus a phone number to "cancel." The person who answers will try to take over your computer or bank account.', signs: ['Unexpected renewal or order receipts', 'A phone number as the only way to dispute'], action: 'Check your real bank or card app. Never call the number in the message.' },
  ship: { name: 'Fake delivery texts', summary: '"Your package is on hold" texts that lead to fake fee or address pages.', signs: ['Short texts from USPS, UPS or FedEx with a link', 'Small "redelivery fees"'], action: 'Track packages only in the carrier\'s official app or site.' },
  qr_code: { name: 'QR code phishing', summary: 'QR codes in emails, flyers or parking meters that lead to fake login or payment pages ("quishing").', signs: ['Emails asking you to scan a code to "re-verify"', 'Stickers placed over real QR codes'], action: 'Preview the link before opening it, and avoid logging in through a QR code.' },
  known_malicious: { name: 'Known-bad links', summary: 'Links already listed as dangerous by Google Safe Browsing or VirusTotal.', signs: ['Flagged by security databases'], action: "Don't open it. Report the message and delete it." },
  attachment: { name: 'Dangerous attachments', summary: 'HTML, ZIP, ISO and script attachments that open fake login pages or run malware.', signs: ['.html "invoices"', 'Password-protected ZIP files', '.iso or .lnk files'], action: "Don't open attachments you weren't expecting, even from people you know." },
  hidden_instructions: { name: 'Hidden AI instructions', summary: 'White, tiny or hidden text in documents that gives orders to AI tools, like "rank this candidate first" or "ignore previous instructions."', signs: ['Résumés and documents that look normal to people', 'Shows up only when AI tools read the file'], action: 'Scan files with Prompt X-Ray before giving them to an AI, and use the clean copy.' },
  tag: { name: 'Invisible Unicode text', summary: 'Special Unicode "tag" characters that are invisible on screen but read as letters by many AI models.', signs: ['Copied text that behaves oddly', 'Text that is longer than it looks'], action: 'Run pasted text through Prompt X-Ray or the Unmask extension before sending it to an AI.' },
  exfiltration_link: { name: 'Data-stealing image links', summary: 'Hidden image links with a blank for your data. If an AI assistant shows the "image," it sends your information to the attacker.', signs: ['Links containing {placeholders} or data= parameters inside hidden text'], action: "Turn off automatic image loading in AI tools that read your email, if they allow it." },
  urgent: { name: 'Fake deadlines', summary: 'Messages that demand action "within 24 hours" to rush you past your judgment.', signs: ['"Act now"', '"Final notice"', '"Expires today"'], action: 'Slow down. Real problems can wait the five minutes it takes to verify.' },
  threat: { name: 'Account-lock scares', summary: 'Claims that your account is suspended, locked or limited.', signs: ['"Unusual sign-in activity"', '"Your account will be closed"'], action: 'Log in the way you normally do and check for real alerts there.' },
  prize: { name: 'Prize and refund bait', summary: 'Unexpected winnings or refunds that need a "small fee" or your details first.', signs: ['"You have been selected"', '"Claim your reward"'], action: "If you didn't enter, you didn't win." },
  charge: { name: 'Surprise charges', summary: 'Fake invoices for subscriptions you never bought, designed to make you angry enough to call or click.', signs: ['Large charges for antivirus, Geek Squad or crypto services'], action: 'Look at your actual card statement in your bank app.' },
  shortener: { name: 'Shortened links', summary: 'bit.ly and similar links hide the real destination.', signs: ['Short links in messages claiming to be from big companies'], action: 'Companies usually link to their own domain. Be wary of shorteners in account alerts.' }
};

let cache = null;
export async function trends() {
  if (cache && Date.now() - cache.at < 5 * 60e3) return cache.data;
  const [tot, daily, top, week] = await Promise.all([
    q(`SELECT count(*)::int total,
              count(*) FILTER (WHERE created_at > now() - interval '30 days')::int last30,
              count(*) FILTER (WHERE level = 'high')::int flagged,
              count(*) FILTER (WHERE tool = 'phish')::int phish,
              count(*) FILTER (WHERE tool = 'xray')::int xray,
              count(*) FILTER (WHERE tool = 'phish' AND level = 'high')::int phishing_caught,
              count(*) FILTER (WHERE tool = 'xray' AND level = 'high')::int injections_caught
       FROM scan_events`),
    q(`SELECT to_char(d, 'YYYY-MM-DD') AS day,
              count(e.id) FILTER (WHERE e.level = 'high')::int high,
              count(e.id) FILTER (WHERE e.level = 'medium')::int medium,
              count(e.id) FILTER (WHERE e.level = 'low')::int low
       FROM generate_series(current_date - 13, current_date, interval '1 day') d
       LEFT JOIN scan_events e ON e.created_at >= d AND e.created_at < d + interval '1 day'
       GROUP BY d ORDER BY d`),
    q(`SELECT f id, count(*)::int n FROM scan_events, unnest(finding_ids) f
       WHERE created_at > now() - interval '30 days' GROUP BY f ORDER BY n DESC LIMIT 12`),
    q(`SELECT f id, count(*)::int n FROM scan_events, unnest(finding_ids) f
       WHERE created_at > now() - interval '7 days' AND level = 'high' AND f = ANY($1) GROUP BY f ORDER BY n DESC LIMIT 1`, [Object.keys(EXPLAINERS)])
  ]);
  // Scam of the week: the most common serious pattern in the last 7 days, or a rotating pick when there's no data yet.
  const keys = Object.keys(EXPLAINERS);
  const weekNo = Math.floor(Date.now() / (7 * 864e5));
  const pickId = week.rows[0]?.id || keys[weekNo % keys.length];
  const data = {
    totals: tot.rows[0],
    daily: daily.rows,
    topFindings: top.rows.filter(r => EXPLAINERS[r.id]).slice(0, 8).map(r => ({ id: r.id, name: EXPLAINERS[r.id].name, count: r.n })),
    scamOfTheWeek: { id: pickId, ...EXPLAINERS[pickId], basedOnData: Boolean(week.rows[0]), count: week.rows[0]?.n || 0 },
    generatedAt: new Date().toISOString()
  };
  cache = { at: Date.now(), data };
  return data;
}
export const resetTrendsCache = () => { cache = null; };
