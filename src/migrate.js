import { migrate, pool } from './db.js';

migrate().then(() => { console.log('Database is up to date.'); return pool.end(); })
  .catch(e => { console.error(e); process.exit(1); });
