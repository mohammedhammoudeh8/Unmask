-- Password resets: only a hash of the emailed token is kept.
CREATE TABLE password_resets (
  token_hash text PRIMARY KEY,
  user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz
);

-- Shared result pages hold the verdict and findings someone chose to share, never the full content.
CREATE TABLE shares (
  id         text PRIMARY KEY,
  tool       text NOT NULL,
  result     jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);

-- Teams
CREATE TABLE teams (
  id         bigserial PRIMARY KEY,
  name       text NOT NULL,
  created_by bigint REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE team_members (
  team_id   bigint NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  user_id   bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role      text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
  joined_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (team_id, user_id)
);
CREATE INDEX team_members_user_idx ON team_members (user_id);
CREATE TABLE team_invites (
  token_hash text PRIMARY KEY,
  team_id    bigint NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  role       text NOT NULL CHECK (role IN ('admin', 'member')),
  email      text,
  created_by bigint REFERENCES users(id) ON DELETE SET NULL,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz
);

ALTER TABLE users ADD COLUMN active_team_id bigint REFERENCES teams(id) ON DELETE SET NULL;
ALTER TABLE scans ADD COLUMN team_id bigint REFERENCES teams(id) ON DELETE CASCADE;
CREATE INDEX scans_team_time_idx ON scans (team_id, created_at DESC);
ALTER TABLE api_keys ADD COLUMN team_id bigint REFERENCES teams(id) ON DELETE CASCADE;
ALTER TABLE scans DROP CONSTRAINT scans_source_check;
ALTER TABLE scans ADD CONSTRAINT scans_source_check CHECK (source IN ('web', 'api', 'email', 'extension'));

-- Alert destinations (Slack, Discord or any HTTPS webhook) for a person or a team.
CREATE TABLE alert_hooks (
  id         bigserial PRIMARY KEY,
  user_id    bigint REFERENCES users(id) ON DELETE CASCADE,
  team_id    bigint REFERENCES teams(id) ON DELETE CASCADE,
  url        text NOT NULL,
  min_level  text NOT NULL DEFAULT 'high' CHECK (min_level IN ('high', 'medium')),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_status text,
  CHECK ((user_id IS NULL) <> (team_id IS NULL))
);

-- Anonymous counters for the public trends page: no user, no content, no IP.
CREATE TABLE scan_events (
  id          bigserial PRIMARY KEY,
  tool        text NOT NULL,
  source      text NOT NULL,
  level       text NOT NULL,
  score       integer NOT NULL,
  finding_ids text[] NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX scan_events_time_idx ON scan_events (created_at);

-- Per-sender daily counter for the email-forwarding scanner (sender stored as a hash).
CREATE TABLE inbound_senders (
  sender_hash text NOT NULL,
  day         date NOT NULL,
  count       integer NOT NULL DEFAULT 0,
  PRIMARY KEY (sender_hash, day)
);
