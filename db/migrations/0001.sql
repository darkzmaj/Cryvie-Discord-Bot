CREATE TABLE guild_settings (
  guild_id TEXT PRIMARY KEY,
  profanity_enabled INTEGER NOT NULL DEFAULT 1,
  invites_enabled INTEGER NOT NULL DEFAULT 1,
  links_enabled INTEGER NOT NULL DEFAULT 1,
  link_mode TEXT NOT NULL DEFAULT 'blocklist' CHECK (link_mode IN ('blocklist', 'allowlist')),
  spam_enabled INTEGER NOT NULL DEFAULT 1,
  spam_messages INTEGER NOT NULL DEFAULT 6,
  spam_window_secs INTEGER NOT NULL DEFAULT 5,
  mentions_enabled INTEGER NOT NULL DEFAULT 1,
  mention_limit INTEGER NOT NULL DEFAULT 5,
  warn_limit INTEGER NOT NULL DEFAULT 5,
  timeout_minutes INTEGER NOT NULL DEFAULT 1440,
  warn_decay_hours INTEGER NOT NULL DEFAULT 24,
  antiraid_enabled INTEGER NOT NULL DEFAULT 1,
  raid_joins INTEGER NOT NULL DEFAULT 10,
  raid_window_secs INTEGER NOT NULL DEFAULT 10,
  raid_minutes INTEGER NOT NULL DEFAULT 10,
  raid_action TEXT NOT NULL DEFAULT 'kick' CHECK (raid_action IN ('kick', 'ban')),
  raid_until TEXT,
  min_account_age_days INTEGER NOT NULL DEFAULT 0,
  antibot_enabled INTEGER NOT NULL DEFAULT 0,
  log_channel_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Per-guild lists: word, allow_domain, block_domain, exempt_role, exempt_user, ignored_channel, allowed_bot.
CREATE TABLE guild_list_entries (
  guild_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (guild_id, kind, value)
);

CREATE TABLE warnings (
  guild_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  count INTEGER NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (guild_id, user_id)
);
