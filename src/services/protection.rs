//! What every protection shares: exemption and role-hierarchy checks, moderation actions
//! (timeout, kick, ban, DM) and security event delivery.
use super::audit_log_service::{audit_embed, safe_event, AuditEvent, AuditLogService, AuditSubject};
use super::guild_config::{ConfigCache, GuildConfig};
use super::trackers::{record_event, TtlMap};
use crate::db::repositories::CryvieRepository;
use crate::discord::Discord;
use crate::logger::{self, log_discord_error};
use serde_json::json;
use serenity::all::{CreateEmbed, CreateEmbedFooter, CreateMessage, EditMember, Guild, GuildId, Permissions, RoleId, Timestamp, UserId};
use std::cmp::Reverse;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Permissions that make a member staff: Cryvie never moderates them.
pub const STAFF_PERMISSIONS: Permissions = Permissions::ADMINISTRATOR
    .union(Permissions::MANAGE_GUILD)
    .union(Permissions::MANAGE_MESSAGES)
    .union(Permissions::MODERATE_MEMBERS)
    .union(Permissions::KICK_MEMBERS)
    .union(Permissions::BAN_MEMBERS);

/// Security events posted to one server's own log channel per minute; the rest only reach the audit log.
const GUILD_LOG_PER_MINUTE: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Timeout,
    Kick,
    Ban,
}

impl Action {
    fn permission(self) -> Permissions {
        match self {
            Action::Timeout => Permissions::MODERATE_MEMBERS,
            Action::Kick => Permissions::KICK_MEMBERS,
            Action::Ban => Permissions::BAN_MEMBERS,
        }
    }
}

/// Server-wide permissions from roles (channel overwrites do not matter for staff status).
pub fn base_permissions(guild: &Guild, user: UserId, roles: &[RoleId]) -> Permissions {
    if user == guild.owner_id {
        return Permissions::all();
    }
    let everyone = guild.roles.get(&RoleId::new(guild.id.get())).map_or(Permissions::empty(), |r| r.permissions);
    let permissions = roles.iter().filter_map(|id| guild.roles.get(id)).fold(everyone, |acc, role| acc | role.permissions);
    if permissions.administrator() { Permissions::all() } else { permissions }
}

/// Discord's role order: position, then the older (lower) id wins a tie.
fn highest_role(guild: &Guild, roles: &[RoleId]) -> (u16, Reverse<u64>) {
    roles.iter().filter_map(|id| guild.roles.get(id)).map(|r| (r.position, Reverse(r.id.get()))).max().unwrap_or((0, Reverse(u64::MAX)))
}

/// Roles of a member: the cached member wins over a message's partial copy.
pub fn member_roles(guild: &Guild, user: UserId, fallback: &[RoleId]) -> Vec<RoleId> {
    guild.members.get(&user).map_or_else(|| fallback.to_vec(), |m| m.roles.clone())
}

pub struct Shared {
    pub discord: Discord,
    pub repo: Arc<CryvieRepository>,
    pub configs: ConfigCache,
    pub audit: Option<Arc<AuditLogService>>,
    /// (guild, user) pairs Cryvie itself just moderated, so the gateway echo is not logged twice.
    own_actions: Mutex<TtlMap<(GuildId, UserId, Action), ()>>,
    guild_log_rate: Mutex<TtlMap<GuildId, VecDeque<(Instant, ())>>>,
}

impl Shared {
    pub fn new(discord: Discord, repo: Arc<CryvieRepository>, audit: Option<Arc<AuditLogService>>) -> Self {
        Self {
            discord,
            configs: ConfigCache::new(repo.clone()),
            repo,
            audit,
            own_actions: Mutex::new(TtlMap::new(Duration::from_secs(30), 10_000)),
            guild_log_rate: Mutex::new(TtlMap::new(Duration::from_secs(60), 10_000)),
        }
    }

    pub fn bot_id(&self) -> UserId {
        self.discord.cache.current_user().id
    }

    pub fn guild_name(&self, guild_id: GuildId) -> String {
        self.discord.cache.guild(guild_id).map(|g| g.name.clone()).unwrap_or_else(|| guild_id.to_string())
    }

    /// Admins, staff (by permission), the owner, exempt users and exempt roles are never moderated.
    /// An uncached server is treated as exempt: without roles Cryvie cannot prove someone is not staff.
    pub fn is_exempt(&self, config: &GuildConfig, guild_id: GuildId, user: UserId, partial_roles: &[RoleId]) -> bool {
        if user == self.bot_id() || config.exempt_users.contains(&user) {
            return true;
        }
        let Some(guild) = self.discord.cache.guild(guild_id) else { return true };
        let roles = member_roles(&guild, user, partial_roles);
        roles.iter().any(|r| config.exempt_roles.contains(r)) || base_permissions(&guild, user, &roles).intersects(STAFF_PERMISSIONS)
    }

    /// Whether Cryvie may take `action` on `target`: it holds the permission, the target is not the
    /// owner or staff, and Cryvie's highest role is above the target's.
    pub fn can_moderate(&self, guild_id: GuildId, target: UserId, partial_roles: &[RoleId], action: Action) -> Result<(), &'static str> {
        let guild = self.discord.cache.guild(guild_id).ok_or("server is not cached")?;
        let bot = self.bot_id();
        let bot_roles = guild.members.get(&bot).map(|m| m.roles.clone()).ok_or("Cryvie's member is not cached")?;
        if !base_permissions(&guild, bot, &bot_roles).contains(action.permission()) {
            return Err("Cryvie lacks the permission for this action");
        }
        if target == guild.owner_id || target == bot {
            return Err("target is the server owner");
        }
        let target_roles = member_roles(&guild, target, partial_roles);
        if base_permissions(&guild, target, &target_roles).intersects(STAFF_PERMISSIONS) {
            return Err("target is staff or an administrator");
        }
        if highest_role(&guild, &bot_roles) <= highest_role(&guild, &target_roles) {
            return Err("target's highest role is not below Cryvie's");
        }
        Ok(())
    }

    /// Keyed by action so Cryvie's own timeout never hides a staff ban or kick of the same member.
    pub fn mark_own(&self, guild_id: GuildId, user: UserId, action: Action) {
        self.own_actions.lock().unwrap_or_else(|p| p.into_inner()).touch((guild_id, user, action), Instant::now(), || ());
    }

    pub fn is_own(&self, guild_id: GuildId, user: UserId, action: Action) -> bool {
        self.own_actions.lock().unwrap_or_else(|p| p.into_inner()).get(&(guild_id, user, action), Instant::now()).is_some()
    }

    fn unmark_own(&self, guild_id: GuildId, user: UserId, action: Action) {
        self.own_actions.lock().unwrap_or_else(|p| p.into_inner()).remove(&(guild_id, user, action));
    }

    /// Times a member out; returns when it ends.
    pub async fn timeout(&self, guild_id: GuildId, user: UserId, roles: &[RoleId], minutes: i64, reason: &str) -> Result<Timestamp, String> {
        self.can_moderate(guild_id, user, roles, Action::Timeout)?;
        let until = Timestamp::from_unix_timestamp(chrono::Utc::now().timestamp() + minutes.clamp(1, 40_320) * 60).map_err(|e| e.to_string())?;
        self.mark_own(guild_id, user, Action::Timeout);
        let builder = EditMember::new().disable_communication_until_datetime(until).audit_log_reason(reason);
        match guild_id.edit_member(&self.discord.http, user, builder).await {
            Ok(_) => Ok(until),
            Err(error) => {
                self.unmark_own(guild_id, user, Action::Timeout);
                log_discord_error("member.timeout", &error.into(), crate::ctx! {"guildId" => guild_id.to_string(), "userId" => user.to_string()});
                Err("Discord rejected the timeout".into())
            }
        }
    }

    /// Kicks or bans (removing a day of messages) a member.
    pub async fn remove(&self, guild_id: GuildId, user: UserId, roles: &[RoleId], action: Action, reason: &str) -> Result<(), String> {
        self.can_moderate(guild_id, user, roles, action)?;
        let action = if action == Action::Ban { Action::Ban } else { Action::Kick };
        self.mark_own(guild_id, user, action);
        let result = match action {
            Action::Ban => guild_id.ban_with_reason(&self.discord.http, user, 1, reason).await,
            _ => guild_id.kick_with_reason(&self.discord.http, user, reason).await,
        };
        result.map_err(|error| {
            self.unmark_own(guild_id, user, action);
            log_discord_error("member.remove", &error.into(), crate::ctx! {"guildId" => guild_id.to_string(), "userId" => user.to_string()});
            "Discord rejected the removal".to_string()
        })
    }

    /// Best-effort DM; many members block DMs from servers.
    pub async fn dm(&self, user: UserId, embed: CreateEmbed) -> bool {
        let embed = embed.footer(CreateEmbedFooter::new("Cryvie Security")).timestamp(Timestamp::now());
        user.direct_message(&self.discord.http, CreateMessage::new().embed(embed)).await.is_ok()
    }

    /// Sends a security event to the global audit log and to the server's own log channel.
    pub async fn security_event(&self, guild_id: GuildId, event: AuditEvent) {
        let event = AuditEvent {
            guild: Some(AuditSubject::named(guild_id.to_string(), self.guild_name(guild_id))),
            ..event
        };
        let channel = self.configs.get(guild_id).ok().and_then(|c| c.settings.log_channel_id.clone()).and_then(|id| id.parse::<u64>().ok());
        if let Some(audit) = &self.audit {
            audit.record(event.clone());
        }
        let Some(channel) = channel.filter(|c| *c != 0) else { return };
        let allowed = {
            let mut rate = self.guild_log_rate.lock().unwrap_or_else(|p| p.into_inner());
            let events = rate.touch(guild_id, Instant::now(), VecDeque::new);
            let fresh = events.iter().filter(|(t, _)| t.elapsed() < Duration::from_secs(60)).count();
            record_event(events, Instant::now(), (), Duration::from_secs(60), GUILD_LOG_PER_MINUTE + 1);
            fresh < GUILD_LOG_PER_MINUTE
        };
        if !allowed {
            return;
        }
        let payload = json!({"embeds": [audit_embed(&safe_event(event))], "allowed_mentions": {"parse": []}});
        if let Err(error) = self.discord.http.send_message(channel.into(), vec![], &payload).await {
            logger::warn(
                "[security-log] could not post to the server's log channel",
                crate::ctx! {"guildId" => guild_id.to_string(), "channelId" => channel.to_string(), "code" => logger::discord_code(&error)},
            );
        }
    }
}

pub fn subject(id: impl ToString, name: impl Into<String>) -> Option<AuditSubject> {
    Some(AuditSubject::named(id.to_string(), name.into()))
}

pub fn event(title: &str, category: &str, color: &str) -> AuditEvent {
    AuditEvent { title: title.into(), category: category.into(), color: color.into(), ..Default::default() }
}
