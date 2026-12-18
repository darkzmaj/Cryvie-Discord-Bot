use super::now;
use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::sync::{Mutex, MutexGuard};

/// Per-guild protection settings (one row per guild, created with defaults on first read).
#[derive(Debug, Clone, PartialEq)]
pub struct GuildSettings {
    pub guild_id: String,
    pub profanity_enabled: bool,
    pub invites_enabled: bool,
    pub links_enabled: bool,
    /// "blocklist" | "allowlist"
    pub link_mode: String,
    pub spam_enabled: bool,
    pub spam_messages: i64,
    pub spam_window_secs: i64,
    pub mentions_enabled: bool,
    pub mention_limit: i64,
    pub warn_limit: i64,
    pub timeout_minutes: i64,
    pub warn_decay_hours: i64,
    pub antiraid_enabled: bool,
    pub raid_joins: i64,
    pub raid_window_secs: i64,
    pub raid_minutes: i64,
    /// "kick" | "ban"
    pub raid_action: String,
    pub raid_until: Option<String>,
    pub min_account_age_days: i64,
    pub antibot_enabled: bool,
    pub log_channel_id: Option<String>,
}

impl GuildSettings {
    fn from_row(row: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            guild_id: row.get("guild_id")?,
            profanity_enabled: row.get::<_, i64>("profanity_enabled")? != 0,
            invites_enabled: row.get::<_, i64>("invites_enabled")? != 0,
            links_enabled: row.get::<_, i64>("links_enabled")? != 0,
            link_mode: row.get("link_mode")?,
            spam_enabled: row.get::<_, i64>("spam_enabled")? != 0,
            spam_messages: row.get("spam_messages")?,
            spam_window_secs: row.get("spam_window_secs")?,
            mentions_enabled: row.get::<_, i64>("mentions_enabled")? != 0,
            mention_limit: row.get("mention_limit")?,
            warn_limit: row.get("warn_limit")?,
            timeout_minutes: row.get("timeout_minutes")?,
            warn_decay_hours: row.get("warn_decay_hours")?,
            antiraid_enabled: row.get::<_, i64>("antiraid_enabled")? != 0,
            raid_joins: row.get("raid_joins")?,
            raid_window_secs: row.get("raid_window_secs")?,
            raid_minutes: row.get("raid_minutes")?,
            raid_action: row.get("raid_action")?,
            raid_until: row.get("raid_until")?,
            min_account_age_days: row.get("min_account_age_days")?,
            antibot_enabled: row.get::<_, i64>("antibot_enabled")? != 0,
            log_channel_id: row.get("log_channel_id")?,
        })
    }
}

/// On/off switches the dashboard may flip.
pub const TOGGLES: &[&str] =
    &["profanity_enabled", "invites_enabled", "links_enabled", "spam_enabled", "mentions_enabled", "antiraid_enabled", "antibot_enabled"];

/// Numeric settings with their accepted range (inclusive); values outside are rejected.
pub const NUMBERS: &[(&str, i64, i64)] = &[
    ("spam_messages", 2, 30),
    ("spam_window_secs", 2, 60),
    ("mention_limit", 2, 50),
    ("warn_limit", 1, 20),
    ("timeout_minutes", 1, 40_320),
    ("warn_decay_hours", 1, 720),
    ("raid_joins", 3, 100),
    ("raid_window_secs", 5, 300),
    ("raid_minutes", 1, 1_440),
    ("min_account_age_days", 0, 365),
];

/// Kinds of per-guild list entries.
pub const LIST_KINDS: &[&str] = &["word", "allow_domain", "block_domain", "exempt_role", "exempt_user", "ignored_channel", "allowed_bot"];
pub const MAX_LIST_ENTRIES: usize = 200;

/// Synchronous SQLite access behind one connection (Gaia's repository style).
pub struct CryvieRepository {
    db: Mutex<Connection>,
}

impl CryvieRepository {
    pub fn new(db: Connection) -> Self {
        Self { db: Mutex::new(db) }
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock cannot leave SQLite inconsistent (statements are atomic).
        self.db.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn ensure(conn: &Connection, guild_id: &str) -> Result<()> {
        let now = now();
        conn.execute("INSERT OR IGNORE INTO guild_settings(guild_id, created_at, updated_at) VALUES (?, ?, ?)", params![guild_id, now, now])?;
        Ok(())
    }

    pub fn settings(&self, guild_id: &str) -> Result<GuildSettings> {
        let conn = self.conn();
        Self::ensure(&conn, guild_id)?;
        Ok(conn.query_row("SELECT * FROM guild_settings WHERE guild_id = ?", [guild_id], GuildSettings::from_row)?)
    }

    /// Flips a toggle and returns the new state.
    pub fn toggle(&self, guild_id: &str, column: &str) -> Result<bool> {
        if !TOGGLES.contains(&column) {
            bail!("unknown toggle {column}");
        }
        let conn = self.conn();
        Self::ensure(&conn, guild_id)?;
        let sql = format!("UPDATE guild_settings SET {column} = 1 - {column}, updated_at = ? WHERE guild_id = ? RETURNING {column}");
        Ok(conn.query_row(&sql, params![now(), guild_id], |r| r.get::<_, i64>(0))? != 0)
    }

    pub fn set_number(&self, guild_id: &str, column: &str, value: i64) -> Result<()> {
        let Some((_, min, max)) = NUMBERS.iter().find(|(name, _, _)| *name == column) else { bail!("unknown setting {column}") };
        if !(*min..=*max).contains(&value) {
            bail!("{column} must be between {min} and {max}");
        }
        let conn = self.conn();
        Self::ensure(&conn, guild_id)?;
        conn.execute(&format!("UPDATE guild_settings SET {column} = ?, updated_at = ? WHERE guild_id = ?"), params![value, now(), guild_id])?;
        Ok(())
    }

    /// Text settings: link_mode, raid_action, raid_until, log_channel_id.
    pub fn set_text(&self, guild_id: &str, column: &str, value: Option<&str>) -> Result<()> {
        let valid = match column {
            "link_mode" => matches!(value, Some("blocklist" | "allowlist")),
            "raid_action" => matches!(value, Some("kick" | "ban")),
            "raid_until" | "log_channel_id" => true,
            _ => false,
        };
        if !valid {
            bail!("invalid value for {column}");
        }
        let conn = self.conn();
        Self::ensure(&conn, guild_id)?;
        conn.execute(&format!("UPDATE guild_settings SET {column} = ?, updated_at = ? WHERE guild_id = ?"), params![value, now(), guild_id])?;
        Ok(())
    }

    pub fn list(&self, guild_id: &str, kind: &str) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut statement = conn.prepare("SELECT value FROM guild_list_entries WHERE guild_id = ? AND kind = ? ORDER BY value")?;
        let values = statement.query_map(params![guild_id, kind], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok(values)
    }

    /// Replaces a whole list atomically (callers validate and normalize the values).
    pub fn replace_list(&self, guild_id: &str, kind: &str, values: &[String]) -> Result<()> {
        if !LIST_KINDS.contains(&kind) {
            bail!("unknown list {kind}");
        }
        if values.len() > MAX_LIST_ENTRIES {
            bail!("a list holds at most {MAX_LIST_ENTRIES} entries");
        }
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM guild_list_entries WHERE guild_id = ? AND kind = ?", params![guild_id, kind])?;
        let now = now();
        for value in values {
            tx.execute("INSERT OR IGNORE INTO guild_list_entries(guild_id, kind, value, created_at) VALUES (?, ?, ?, ?)", params![guild_id, kind, value, now])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Adds one warning and returns the new count. A record idle for longer than `decay_hours`
    /// starts over at 1. Atomic, so concurrent violations never lose an increment.
    pub fn add_warning(&self, guild_id: &str, user_id: &str, decay_hours: i64) -> Result<i64> {
        let cutoff = super::iso(chrono::Utc::now() - chrono::Duration::hours(decay_hours));
        let count = self.conn().query_row(
            "INSERT INTO warnings(guild_id, user_id, count, updated_at) VALUES (?1, ?2, 1, ?3)
             ON CONFLICT(guild_id, user_id) DO UPDATE SET
               count = CASE WHEN warnings.updated_at < ?4 THEN 1 ELSE warnings.count + 1 END,
               updated_at = excluded.updated_at
             RETURNING count",
            params![guild_id, user_id, now(), cutoff],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    /// Current warnings, honouring decay.
    pub fn warnings(&self, guild_id: &str, user_id: &str, decay_hours: i64) -> Result<i64> {
        let cutoff = super::iso(chrono::Utc::now() - chrono::Duration::hours(decay_hours));
        let count = self
            .conn()
            .query_row(
                "SELECT count FROM warnings WHERE guild_id = ? AND user_id = ? AND updated_at >= ?",
                params![guild_id, user_id, cutoff],
                |r| r.get(0),
            )
            .optional()?;
        Ok(count.unwrap_or(0))
    }

    pub fn set_warnings(&self, guild_id: &str, user_id: &str, count: i64) -> Result<()> {
        self.conn().execute(
            "INSERT INTO warnings(guild_id, user_id, count, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(guild_id, user_id) DO UPDATE SET count = excluded.count, updated_at = excluded.updated_at",
            params![guild_id, user_id, count, now()],
        )?;
        Ok(())
    }

    pub fn clear_warnings(&self, guild_id: &str, user_id: &str) -> Result<bool> {
        Ok(self.conn().execute("DELETE FROM warnings WHERE guild_id = ? AND user_id = ?", params![guild_id, user_id])? > 0)
    }

    /// Drops warning records idle past the longest possible decay window, keeping the table small.
    pub fn prune_warnings(&self) -> Result<usize> {
        let cutoff = super::iso(chrono::Utc::now() - chrono::Duration::hours(720));
        Ok(self.conn().execute("DELETE FROM warnings WHERE updated_at < ?", [cutoff])?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn repo() -> CryvieRepository {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::db::migrate(&mut conn).unwrap();
        CryvieRepository::new(conn)
    }

    #[test]
    fn creates_default_settings_and_isolates_guilds() {
        let r = repo();
        let a = r.settings("a").unwrap();
        assert!(a.profanity_enabled && a.invites_enabled && a.antiraid_enabled && !a.antibot_enabled);
        assert_eq!((a.warn_limit, a.timeout_minutes, a.link_mode.as_str()), (5, 1440, "blocklist"));
        assert!(!r.toggle("a", "profanity_enabled").unwrap());
        assert!(r.settings("b").unwrap().profanity_enabled, "guild b is untouched");
        r.replace_list("a", "word", &["x".into()]).unwrap();
        assert!(r.list("b", "word").unwrap().is_empty());
    }

    #[test]
    fn rejects_unknown_columns_and_out_of_range_values() {
        let r = repo();
        assert!(r.toggle("a", "guild_id; DROP TABLE warnings").is_err());
        assert!(r.set_number("a", "warn_limit", 0).is_err());
        assert!(r.set_number("a", "warn_limit", 21).is_err());
        r.set_number("a", "warn_limit", 3).unwrap();
        assert_eq!(r.settings("a").unwrap().warn_limit, 3);
        assert!(r.set_text("a", "link_mode", Some("everything")).is_err());
        assert!(r.replace_list("a", "word", &vec!["x".to_string(); MAX_LIST_ENTRIES + 1]).is_err());
    }

    #[test]
    fn warnings_count_atomically_and_decay() {
        let r = repo();
        assert_eq!(r.add_warning("g", "u", 24).unwrap(), 1);
        assert_eq!(r.add_warning("g", "u", 24).unwrap(), 2);
        assert_eq!(r.warnings("g", "u", 24).unwrap(), 2);
        assert_eq!(r.warnings("other", "u", 24).unwrap(), 0);
        r.conn().execute("UPDATE warnings SET updated_at = '2000-01-01T00:00:00.000Z'", []).unwrap();
        assert_eq!(r.warnings("g", "u", 24).unwrap(), 0, "decayed");
        assert_eq!(r.add_warning("g", "u", 24).unwrap(), 1, "starts over");
        assert!(r.clear_warnings("g", "u").unwrap());
        r.conn().execute("INSERT INTO warnings VALUES ('g','old',3,'2000-01-01T00:00:00.000Z')", []).unwrap();
        assert_eq!(r.prune_warnings().unwrap(), 1);
    }
}
