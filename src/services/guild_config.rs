//! Parsed per-guild configuration, cached so the message hot path does not hit SQLite.
//! Bounded by the number of guilds Cryvie is in; the dashboard invalidates a guild on every change.
use super::filters::WordList;
use crate::db::repositories::{CryvieRepository, GuildSettings};
use serenity::all::{ChannelId, GuildId, RoleId, UserId};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

pub struct GuildConfig {
    pub settings: GuildSettings,
    pub words: WordList,
    pub word_entries: Vec<String>,
    pub allow_domains: Vec<String>,
    pub block_domains: Vec<String>,
    pub exempt_roles: HashSet<RoleId>,
    pub exempt_users: HashSet<UserId>,
    pub ignored_channels: HashSet<ChannelId>,
    pub allowed_bots: HashSet<UserId>,
}

impl GuildConfig {
    /// Raid mode set by detection or by an administrator, still running.
    pub fn raid_until(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        let until = self.settings.raid_until.as_deref()?.parse::<chrono::DateTime<chrono::Utc>>().ok()?;
        (until > chrono::Utc::now()).then_some(until)
    }
}

fn ids<T: From<u64> + Eq + std::hash::Hash>(values: Vec<String>) -> HashSet<T> {
    values.iter().filter_map(|v| v.parse::<u64>().ok()).filter(|v| *v != 0).map(T::from).collect()
}

pub struct ConfigCache {
    repo: Arc<CryvieRepository>,
    guilds: Mutex<HashMap<GuildId, Arc<GuildConfig>>>,
}

impl ConfigCache {
    pub fn new(repo: Arc<CryvieRepository>) -> Self {
        Self { repo, guilds: Mutex::default() }
    }

    pub fn get(&self, guild_id: GuildId) -> anyhow::Result<Arc<GuildConfig>> {
        if let Some(config) = self.guilds.lock().unwrap_or_else(|p| p.into_inner()).get(&guild_id) {
            return Ok(config.clone());
        }
        let g = guild_id.to_string();
        let list = |kind: &str| self.repo.list(&g, kind);
        let word_entries = list("word")?;
        let config = Arc::new(GuildConfig {
            settings: self.repo.settings(&g)?,
            words: WordList::new(&word_entries),
            word_entries,
            allow_domains: list("allow_domain")?,
            block_domains: list("block_domain")?,
            exempt_roles: ids(list("exempt_role")?),
            exempt_users: ids(list("exempt_user")?),
            ignored_channels: ids(list("ignored_channel")?),
            allowed_bots: ids(list("allowed_bot")?),
        });
        self.guilds.lock().unwrap_or_else(|p| p.into_inner()).insert(guild_id, config.clone());
        Ok(config)
    }

    pub fn invalidate(&self, guild_id: GuildId) {
        self.guilds.lock().unwrap_or_else(|p| p.into_inner()).remove(&guild_id);
    }
}
