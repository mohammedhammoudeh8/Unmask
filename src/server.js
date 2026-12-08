import { createApp } from './app.js';
import { migrate, q } from './db.js';
import { config } from './config.js';

await migrate();
// Clear out expired sessions and stale link-cache rows once an hour.
const tidy = () => Promise.all([
  q('DELETE FROM sessions WHERE expires_at < now()'),
  q("DELETE FROM url_cache WHERE checked_at < now() - interval '7 days'"),
  q("DELETE FROM api_usage WHERE day < current_date - 60")
]).catch(e => console.error('cleanup failed', e.message));
tidy(); setInterval(tidy, 3600e3).unref();

createApp().listen(config.port, () => console.log(`${config.appName} running on http://localhost:${config.port}`));
