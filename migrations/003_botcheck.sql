-- Bot Check: people may only test chatbots on hosts they've proven they control.
CREATE TABLE bot_hosts (
  user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  host        text NOT NULL,
  token       text NOT NULL,
  verified_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, host)
);

-- Saved chatbot settings. Auth headers are never stored; they're supplied for each run.
CREATE TABLE bot_targets (
  id            bigserial PRIMARY KEY,
  user_id       bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name          text NOT NULL,
  url           text NOT NULL,
  body_template text NOT NULL,
  response_path text NOT NULL DEFAULT '',
  canaries      text[] NOT NULL DEFAULT '{}',
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX bot_targets_user_idx ON bot_targets (user_id);

CREATE TABLE bot_runs (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     bigint REFERENCES users(id) ON DELETE CASCADE,
  team_id     bigint REFERENCES teams(id) ON DELETE CASCADE,
  target_name text NOT NULL,
  host        text NOT NULL,
  status      text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'done', 'failed')),
  progress    integer NOT NULL DEFAULT 0,
  total       integer NOT NULL DEFAULT 0,
  score       integer,
  grade       text,
  results     jsonb NOT NULL DEFAULT '[]',
  error       text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);
CREATE INDEX bot_runs_user_time_idx ON bot_runs (user_id, created_at DESC);
