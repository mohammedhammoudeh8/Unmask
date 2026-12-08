CREATE TABLE users (
  id            bigserial PRIMARY KEY,
  email         text NOT NULL,
  name          text NOT NULL DEFAULT '',
  password_hash text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_idx ON users (lower(email));

-- Only a SHA-256 of the session token is stored, so a database leak can't be used to log in.
CREATE TABLE sessions (
  id         text PRIMARY KEY,
  user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user_idx ON sessions (user_id);

-- API keys are shown once at creation; only the hash and a short prefix are kept.
CREATE TABLE api_keys (
  id           bigserial PRIMARY KEY,
  user_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name         text NOT NULL,
  prefix       text NOT NULL,
  key_hash     text NOT NULL UNIQUE,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at   timestamptz
);
CREATE INDEX api_keys_user_idx ON api_keys (user_id);

CREATE TABLE api_usage (
  key_id bigint NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  day    date NOT NULL,
  count  integer NOT NULL DEFAULT 0,
  PRIMARY KEY (key_id, day)
);

-- Scan history stores results only, never the scanned content itself.
CREATE TABLE scans (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tool       text NOT NULL CHECK (tool IN ('phish', 'xray')),
  source     text NOT NULL CHECK (source IN ('web', 'api')),
  label      text NOT NULL,
  score      integer NOT NULL,
  level      text NOT NULL,
  verdict    text NOT NULL,
  findings   jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX scans_user_time_idx ON scans (user_id, created_at DESC);

CREATE TABLE url_cache (
  url_hash   text PRIMARY KEY,
  result     jsonb NOT NULL,
  checked_at timestamptz NOT NULL DEFAULT now()
);
