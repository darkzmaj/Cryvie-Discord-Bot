//! Message protection: blocked words, profanity, invites, malicious links, mass mentions, message
//! spam and duplicate spam. A violation deletes the message, warns the author by DM and logs it;
//! reaching the server's warning limit times the author out.
use super::audit_log_service::AuditSubject;
use super::filters::{self, normalize, WordList};
use super::guild_config::GuildConfig;
use super::protection::{event, subject, Shared};
use super::trackers::{record_event, Events, TtlMap};

type MemberKey = (GuildId, UserId);
use crate::discord::{CRYVIE_ROSE, DANGER};
use crate::logger::{self, log_discord_error};
use serde_json::json;
use serenity::all::{ChannelId, CreateEmbed, GuildId, Message, MessageId, MessageUpdateEvent, RoleId, User, UserId};
use std::collections::hash_map::DefaultHasher;
use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

static PROFANITY: LazyLock<WordList> = LazyLock::new(|| WordList::new(filters::BUILTIN_PROFANITY));

/// Identical messages from one member within [`DUPLICATE_WINDOW`] that count as spam.
const DUPLICATE_LIMIT: usize = 4;
const DUPLICATE_WINDOW: Duration = Duration::from_secs(30);
/// At most one warning DM per member per this long, so a spam burst does not become a DM burst.
const DM_COOLDOWN: Duration = Duration::from_secs(10);
const TRACKED_MEMBERS: usize = 50_000;

#[derive(Debug, Clone, PartialEq)]
pub struct Violation {
    pub kind: &'static str,
    pub reason: String,
}

fn violation(kind: &'static str, reason: impl Into<String>) -> Option<Violation> {
    Some(Violation { kind, reason: reason.into() })
}

/// Content checks shared by new and edited messages.
pub fn check_content(config: &GuildConfig, content: &str) -> Option<Violation> {
    let s = &config.settings;
    let text = normalize(content);
    if let Some(word) = config.words.find(&text) {
        return violation("Blocked Word", format!("Blocked word: {word}"));
    }
    if s.profanity_enabled {
        if let Some(word) = PROFANITY.find(&text) {
            return violation("Profanity", format!("Profanity: {word}"));
        }
    }
    if s.invites_enabled {
        if let Some(code) = filters::find_invite(&text) {
            return violation("Invite Link", format!("Discord invite link ({code})"));
        }
    }
    if s.links_enabled {
        // Hosts from the unfolded text: folding would turn IDN look-alikes into the domains they imitate.
        let raw: String = content.chars().take(filters::MAX_SCAN_CHARS).collect::<String>().to_lowercase();
        if let Some(reason) = filters::link_violation(&filters::link_hosts(&raw), &s.link_mode, &config.allow_domains, &config.block_domains) {
            return violation("Malicious Link", reason);
        }
    }
    None
}

/// The author and where a checked message lives.
struct Source<'a> {
    guild_id: GuildId,
    channel_id: ChannelId,
    message_id: MessageId,
    author: &'a User,
    roles: &'a [RoleId],
    content: &'a str,
}

pub struct AutoMod {
    s: Arc<Shared>,
    rate: Mutex<TtlMap<MemberKey, Events<()>>>,
    duplicates: Mutex<TtlMap<MemberKey, Events<u64>>>,
    dm_cooldown: Mutex<TtlMap<MemberKey, ()>>,
}

impl AutoMod {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self {
            s: shared,
            rate: Mutex::new(TtlMap::new(Duration::from_secs(60), TRACKED_MEMBERS)),
            duplicates: Mutex::new(TtlMap::new(DUPLICATE_WINDOW, TRACKED_MEMBERS)),
            dm_cooldown: Mutex::new(TtlMap::new(DM_COOLDOWN, TRACKED_MEMBERS)),
        }
    }

    fn ignored(&self, config: &GuildConfig, guild_id: GuildId, channel_id: ChannelId, author: &User, roles: &[RoleId]) -> bool {
        if author.bot || author.system {
            return true;
        }
        let parent = self.s.discord.cache.guild(guild_id).and_then(|g| g.threads.iter().find(|t| t.id == channel_id).and_then(|t| t.parent_id));
        config.ignored_channels.contains(&channel_id)
            || parent.is_some_and(|p| config.ignored_channels.contains(&p))
            || self.s.is_exempt(config, guild_id, author.id, roles)
    }

    /// Rate and duplicate spam. Every checked message is counted, even one that breaks another rule.
    fn check_spam(&self, config: &GuildConfig, key: (GuildId, UserId), content: &str, now: Instant) -> Option<Violation> {
        let s = &config.settings;
        if !s.spam_enabled {
            return None;
        }
        let limit = s.spam_messages.clamp(2, 30) as usize;
        let window = Duration::from_secs(s.spam_window_secs.clamp(2, 60) as u64);
        let recent = {
            let mut rate = self.rate.lock().unwrap_or_else(|p| p.into_inner());
            let events = rate.touch(key, now, VecDeque::new);
            record_event(events, now, (), window, limit);
            events.len()
        };
        if recent >= limit {
            return violation("Spam", format!("Sending messages too fast ({limit} in {}s)", window.as_secs()));
        }
        let text = normalize(content);
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if text.is_empty() {
            return None;
        }
        let mut hasher = DefaultHasher::new();
        text.hash(&mut hasher);
        let hash = hasher.finish();
        let repeats = {
            let mut duplicates = self.duplicates.lock().unwrap_or_else(|p| p.into_inner());
            let events = duplicates.touch(key, now, VecDeque::new);
            record_event(events, now, hash, DUPLICATE_WINDOW, 20);
            events.iter().filter(|(_, h)| *h == hash).count()
        };
        (repeats >= DUPLICATE_LIMIT).then(|| Violation { kind: "Spam", reason: format!("Repeated the same message {repeats} times") })
    }

    pub async fn on_message(&self, message: &Message) -> anyhow::Result<()> {
        let Some(guild_id) = message.guild_id else { return Ok(()) };
        if message.webhook_id.is_some() {
            return Ok(());
        }
        let config = self.s.configs.get(guild_id)?;
        let roles = message.member.as_ref().map(|m| m.roles.clone()).unwrap_or_default();
        if self.ignored(&config, guild_id, message.channel_id, &message.author, &roles) {
            return Ok(());
        }
        let found = check_content(&config, &message.content)
            .or_else(|| {
                let limit = config.settings.mention_limit.clamp(2, 50) as usize;
                (config.settings.mentions_enabled && filters::mention_count(&message.content, message.mention_everyone, limit) >= limit)
                    .then(|| Violation { kind: "Mass Mentions", reason: format!("Mentioned {limit} or more members or roles") })
            });
        let spam = self.check_spam(&config, (guild_id, message.author.id), &message.content, Instant::now());
        let Some(found) = found.or(spam) else { return Ok(()) };
        let source = Source {
            guild_id,
            channel_id: message.channel_id,
            message_id: message.id,
            author: &message.author,
            roles: &roles,
            content: &message.content,
        };
        self.punish(&config, source, found).await
    }

    /// Edited messages get the content checks too, so a clean message cannot be edited into a scam.
    pub async fn on_message_edit(&self, edit: &MessageUpdateEvent) -> anyhow::Result<()> {
        let (Some(guild_id), Some(author), Some(content)) = (edit.guild_id, edit.author.as_ref(), edit.content.as_deref()) else {
            return Ok(());
        };
        if matches!(edit.webhook_id, Some(Some(_))) {
            return Ok(());
        }
        let config = self.s.configs.get(guild_id)?;
        let roles = edit.member.as_ref().and_then(|m| m.as_ref()).map(|m| m.roles.clone()).unwrap_or_default();
        if self.ignored(&config, guild_id, edit.channel_id, author, &roles) {
            return Ok(());
        }
        let Some(found) = check_content(&config, content) else { return Ok(()) };
        let source = Source { guild_id, channel_id: edit.channel_id, message_id: edit.id, author, roles: &roles, content };
        self.punish(&config, source, found).await
    }

    async fn punish(&self, config: &GuildConfig, m: Source<'_>, found: Violation) -> anyhow::Result<()> {
        let (g, user) = (m.guild_id, m.author.id);
        let deleted = match m.channel_id.delete_message(&self.s.discord.http, m.message_id).await {
            Ok(()) => true,
            // Unknown Message: already gone (another moderator or a parallel spam check), still a violation.
            Err(error) if logger::discord_code(&error) == Some(10008) => true,
            Err(error) => {
                log_discord_error("automod.delete", &error.into(), crate::ctx! {"guildId" => g.to_string(), "channelId" => m.channel_id.to_string()});
                false
            }
        };
        if !deleted {
            return Ok(());
        }
        let s = &config.settings;
        let limit = s.warn_limit.clamp(1, 20);
        let warnings = self.s.repo.add_warning(&g.to_string(), &user.to_string(), s.warn_decay_hours.clamp(1, 720))?;
        let guild_name = self.s.guild_name(g);
        let dm_allowed = {
            let mut cooldown = self.dm_cooldown.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            let fresh = cooldown.get(&(g, user), now).is_none();
            cooldown.touch((g, user), now, || ());
            fresh
        };
        if dm_allowed && warnings < limit {
            let description = format!(
                "**Server:** {guild_name}\n🚫 Your message was **removed** for breaking the server rules.\n\n**Reason:** {}\n**Warnings:** {warnings}/{limit}\n\n🛑 Further violations lead to an **automatic timeout**.",
                found.reason
            );
            self.s.dm(user, CreateEmbed::new().color(CRYVIE_ROSE).title("⚠️ Security Warning").description(description)).await;
        }
        let mut log = event("Message Removed", "AutoMod", "warning");
        log.target = subject(user, m.author.tag());
        log.channel = Some(AuditSubject::id(m.channel_id.to_string()));
        log.reason = Some(found.reason.clone());
        log.details = vec![
            ("Rule".into(), json!(found.kind)),
            ("Warnings".into(), json!(format!("{warnings}/{limit}"))),
            ("Message".into(), json!(if m.content.is_empty() { "[No Content]" } else { m.content })),
        ];
        self.s.security_event(g, log).await;
        if warnings >= limit {
            self.timeout(config, &m, &guild_name, warnings, limit).await?;
        }
        Ok(())
    }

    async fn timeout(&self, config: &GuildConfig, m: &Source<'_>, guild_name: &str, warnings: i64, limit: i64) -> anyhow::Result<()> {
        let (g, user) = (m.guild_id, m.author.id);
        let minutes = config.settings.timeout_minutes;
        let reason = "Reached the warning limit";
        match self.s.timeout(g, user, m.roles, minutes, &format!("Cryvie: {reason}")).await {
            Ok(until) => {
                self.s.repo.clear_warnings(&g.to_string(), &user.to_string())?;
                let (now, end) = (chrono::Utc::now().timestamp(), until.unix_timestamp());
                let description = format!(
                    "**Server:** {guild_name}\n**Reason:** {reason}\n**Applied:** <t:{now}:F>\n**Expires:** <t:{end}:F>\n**Remaining:** <t:{end}:R>"
                );
                self.s.dm(user, CreateEmbed::new().color(DANGER).title("⛔ Timeout Applied").description(description)).await;
                let mut log = event("Automatic Timeout Applied", "AutoMod", "danger");
                log.priority = "critical".into();
                log.target = subject(user, m.author.tag());
                log.reason = Some(reason.into());
                log.details = vec![("Warnings".into(), json!(format!("{warnings}/{limit}"))), ("Timeout Expires".into(), json!(format!("<t:{end}:F>")))];
                self.s.security_event(g, log).await;
            }
            Err(why) => {
                // Pinned at the limit, so the next violation retries instead of counting forever.
                self.s.repo.set_warnings(&g.to_string(), &user.to_string(), limit)?;
                let mut log = event("Automatic Timeout Failed", "AutoMod", "danger");
                log.target = subject(user, m.author.tag());
                log.reason = Some(why);
                self.s.security_event(g, log).await;
            }
        }
        Ok(())
    }
}
