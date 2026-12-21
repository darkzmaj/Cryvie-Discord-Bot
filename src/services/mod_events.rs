//! Staff moderation logging (Milk Security's member-update, ban and kick events): timeouts,
//! timeout removals, bans, unbans and kicks are logged with the responsible staff member and reason
//! from the Discord audit log, and the member is told by DM. Cryvie's own actions are logged where
//! they happen and skipped here.
use super::protection::{event, subject, Action, Shared};
use crate::discord::DANGER;
use serde_json::json;
use serenity::all::{
    audit_log::{Action as AuditAction, Change, MemberAction},
    CreateEmbed, GuildId, GuildMemberUpdateEvent, Member, User, UserId,
};
use std::sync::Arc;

/// How old an audit log entry may be and still describe the event being handled.
const AUDIT_WINDOW_SECS: i64 = 30;

struct AuditInfo {
    executor: UserId,
    reason: Option<String>,
}

pub struct ModEvents {
    s: Arc<Shared>,
}

impl ModEvents {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { s: shared }
    }

    /// Latest matching audit log entry for `target`, if Cryvie may read the audit log.
    async fn audit_entry(&self, guild_id: GuildId, action: MemberAction, target: UserId, timeout_change: bool) -> Option<AuditInfo> {
        let logs = guild_id.audit_logs(&self.s.discord.http, Some(AuditAction::Member(action)), None, None, Some(6)).await.ok()?;
        let now = chrono::Utc::now().timestamp();
        logs.entries
            .into_iter()
            .find(|entry| {
                entry.target_id.map(|t| t.get()) == Some(target.get())
                    && now - entry.id.created_at().unix_timestamp() <= AUDIT_WINDOW_SECS
                    && (!timeout_change
                        || entry.changes.as_ref().is_some_and(|c| c.iter().any(|c| matches!(c, Change::CommunicationDisabledUntil { .. }))))
            })
            .map(|entry| AuditInfo { executor: entry.user_id, reason: entry.reason })
    }

    fn staff_text(&self, guild_id: GuildId, info: Option<&AuditInfo>) -> String {
        match info {
            Some(info) => {
                let name = self.s.discord.cache.guild(guild_id).and_then(|g| g.members.get(&info.executor).map(|m| m.user.tag()));
                format!("{} ({})", name.unwrap_or_else(|| "Unknown".into()), info.executor)
            }
            None => "Unknown".into(),
        }
    }

    async fn notify(&self, user: UserId, guild_id: GuildId, title: &str, reason: &str, extra: &str) {
        let description = format!("**Server:** {}\n**Reason:** {reason}{extra}", self.s.guild_name(guild_id));
        self.s.dm(user, CreateEmbed::new().color(DANGER).title(title).description(description)).await;
    }

    pub async fn on_member_update(&self, old: Option<&Member>, update: &GuildMemberUpdateEvent) {
        let (g, user) = (update.guild_id, &update.user);
        if user.id == self.s.bot_id() {
            return;
        }
        let now = chrono::Utc::now().timestamp();
        let old_until = old.and_then(|m| m.communication_disabled_until).map(|t| t.unix_timestamp());
        let new_until = update.communication_disabled_until.map(|t| t.unix_timestamp()).filter(|t| *t > now);
        if let Some(until) = new_until {
            if old_until == Some(until) || self.s.is_own(g, user.id, Action::Timeout) {
                return;
            }
            let info = self.audit_entry(g, MemberAction::Update, user.id, true).await;
            // Without the cached old state the update may be unrelated (a role change while timed out):
            // only log it when the audit log confirms a timeout change.
            if old.is_none() && info.is_none() {
                return;
            }
            if info.as_ref().is_some_and(|i| i.executor == self.s.bot_id()) {
                return;
            }
            let reason = info.as_ref().and_then(|i| i.reason.clone()).unwrap_or_else(|| "No reason provided".into());
            let staff = self.staff_text(g, info.as_ref());
            let extra = format!("\n**Applied:** <t:{now}:F>\n**Expires:** <t:{until}:F>\n**Remaining:** <t:{until}:R>");
            self.notify(user.id, g, "⛔ Timeout Applied", &reason, &extra).await;
            let mut log = event("Member Timeout Applied", "Moderation", "danger");
            log.target = subject(user.id, user.tag());
            log.reason = Some(reason);
            log.details = vec![("Staff".into(), json!(staff)), ("Timeout Expires".into(), json!(format!("<t:{until}:F>")))];
            self.s.security_event(g, log).await;
        } else if old_until.is_some() && update.communication_disabled_until.is_none() {
            let info = self.audit_entry(g, MemberAction::Update, user.id, true).await;
            let reason = info.as_ref().map_or_else(|| "Timeout expired".into(), |i| i.reason.clone().unwrap_or_else(|| "No reason provided".into()));
            let mut log = event("Member Timeout Released", "Moderation", "success");
            log.target = subject(user.id, user.tag());
            log.reason = Some(reason);
            log.details = vec![
                ("Staff".into(), json!(if info.is_some() { self.staff_text(g, info.as_ref()) } else { "N/A".into() })),
                ("Automatic".into(), json!(if info.is_none() { "Yes" } else { "No" })),
            ];
            self.s.security_event(g, log).await;
        }
    }

    pub async fn on_ban_add(&self, guild_id: GuildId, user: &User) {
        if self.s.is_own(guild_id, user.id, Action::Ban) {
            return;
        }
        let info = self.audit_entry(guild_id, MemberAction::BanAdd, user.id, false).await;
        let reason = info.as_ref().and_then(|i| i.reason.clone()).unwrap_or_else(|| "No reason provided".into());
        self.notify(user.id, guild_id, "⛔ You Have Been Banned", &reason, &format!("\n**Date:** <t:{}:F>", chrono::Utc::now().timestamp())).await;
        let mut log = event("Member Banned", "Moderation", "danger");
        log.target = subject(user.id, user.tag());
        log.reason = Some(reason);
        log.details = vec![("Staff".into(), json!(self.staff_text(guild_id, info.as_ref())))];
        self.s.security_event(guild_id, log).await;
    }

    pub async fn on_ban_remove(&self, guild_id: GuildId, user: &User) {
        let info = self.audit_entry(guild_id, MemberAction::BanRemove, user.id, false).await;
        let mut log = event("Member Unbanned", "Moderation", "success");
        log.target = subject(user.id, user.tag());
        log.reason = Some(info.as_ref().and_then(|i| i.reason.clone()).unwrap_or_else(|| "No reason provided".into()));
        log.details = vec![("Staff".into(), json!(self.staff_text(guild_id, info.as_ref())))];
        self.s.security_event(guild_id, log).await;
    }

    /// A leave is only a kick when the audit log says so.
    pub async fn on_member_remove(&self, guild_id: GuildId, user: &User) {
        if self.s.is_own(guild_id, user.id, Action::Kick) {
            return;
        }
        let Some(info) = self.audit_entry(guild_id, MemberAction::Kick, user.id, false).await else { return };
        if info.executor == self.s.bot_id() {
            return;
        }
        let reason = info.reason.clone().unwrap_or_else(|| "No reason provided".into());
        self.notify(user.id, guild_id, "⛔ You Have Been Kicked", &reason, &format!("\n**Date:** <t:{}:F>", chrono::Utc::now().timestamp())).await;
        let mut log = event("Member Kicked", "Moderation", "danger");
        log.target = subject(user.id, user.tag());
        log.reason = Some(reason);
        log.details = vec![("Staff".into(), json!(self.staff_text(guild_id, Some(&info))))];
        self.s.security_event(guild_id, log).await;
    }
}
