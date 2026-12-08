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
  maxTextChars: 200_000
};
