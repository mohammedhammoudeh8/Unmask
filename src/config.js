import 'dotenv/config';

const env = process.env;
export const config = {
  appName: env.APP_NAME || 'Unmask',
  port: Number(env.PORT || 3000),
  isProd: env.NODE_ENV === 'production',
  databaseUrl: env.DATABASE_URL || 'postgres://unmask:unmask@localhost:5432/unmask',
  databaseSsl: env.DATABASE_SSL === 'true',
  // Set to 1 when running behind one proxy (Render, Railway, Fly). Needed for correct client IPs in rate limits.
  trustProxy: Number(env.TRUST_PROXY || 0),
  sessionDays: Number(env.SESSION_DAYS || 30),
  safeBrowsingKey: env.GOOGLE_SAFE_BROWSING_KEY || '',
  virusTotalKey: env.VIRUSTOTAL_KEY || '',
  apiDailyQuota: Number(env.API_DAILY_QUOTA || 500),
  maxUploadMb: Number(env.MAX_UPLOAD_MB || 10),
  maxTextChars: 200_000,
  // Public address of the site, used in emailed links. Required in production so links can't be spoofed via the Host header.
  appUrl: (env.APP_URL || '').replace(/\/$/, ''),
  // Email (Resend). Without a key, emails are printed to the server log instead.
  resendKey: env.RESEND_API_KEY || '',
  mailFrom: env.MAIL_FROM || 'Unmask <onboarding@resend.dev>',
  // Email-forwarding scanner
  inboundSecret: env.INBOUND_SECRET || '',
  inboundAddress: env.INBOUND_ADDRESS || '',
  inboundDailyLimit: Number(env.INBOUND_DAILY_LIMIT || 20),
  // AI second opinion (Anthropic). Leave blank to turn it off.
  anthropicKey: env.ANTHROPIC_API_KEY || '',
  aiModel: env.AI_MODEL || 'claude-haiku-5-5',
  securityContact: env.SECURITY_CONTACT || 'https://github.com/mohammedhammoudeh8/Unmask/security/advisories/new',
  aiHourlyLimit: Number(env.AI_HOURLY_LIMIT || 20)
};
