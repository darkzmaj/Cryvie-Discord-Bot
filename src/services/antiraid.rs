//! Join protection: join-flood (raid) detection with an automatic raid mode, a manual lockdown,
//! a minimum account age, and kicking bots no administrator approved.
use super::protection::{event, subject, Action, Shared};
use super::trackers::{record_event, TtlMap};
use crate::discord::DANGER;
use serde_json::json;
use serenity::all::{CreateEmbed, GuildId, Member, RoleId, User};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct RaidState {
    /// Recent joins per guild (bounded by the guild's raid threshold).
    joins: TtlMap<GuildId, VecDeque<(Instant, User)>>,
    /// Guilds whose raid mode this process started, so joins racing the database write are caught.
    active: TtlMap<GuildId, chrono::DateTime<chrono::Utc>>,
}

pub struct AntiRaid {
    s: Arc<Shared>,
    state: Mutex<RaidState>,
}

fn action_of(raid_action: &str) -> Action {
    if raid_action == "ban" { Action::Ban } else { Action::Kick }
}

impl AntiRaid {
    pub fn new(shared: Arc<Shared>) -> Self {
        let state = RaidState { joins: TtlMap::new(Duration::from_secs(300), 10_000), active: TtlMap::new(Duration::from_secs(86_400), 10_000) };
        Self { s: shared, state: Mutex::new(state) }
    }

    /// When raid mode ends, if it is on.
    pub fn raid_until(&self, guild_id: GuildId) -> anyhow::Result<Option<chrono::DateTime<chrono::Utc>>> {
        let stored = self.s.configs.get(guild_id)?.raid_until();
        let now = chrono::Utc::now();
        let memory = self.state.lock().unwrap_or_else(|p| p.into_inner()).active.get(&guild_id, Instant::now()).copied().filter(|u| *u > now);
        Ok(stored.max(memory))
    }

    /// Starts (for the server's raid duration) or ends raid mode. `actor` is the administrator, if any.
    pub async fn set_raid_mode(&self, guild_id: GuildId, on: bool, actor: Option<&User>) -> anyhow::Result<()> {
        let config = self.s.configs.get(guild_id)?;
        let until = on.then(|| chrono::Utc::now() + chrono::Duration::minutes(config.settings.raid_minutes.clamp(1, 1_440)));
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            match until {
                Some(until) => *state.active.touch(guild_id, Instant::now(), || until) = until,
                None => {
                    state.active.remove(&guild_id);
                }
            }
        }
        self.s.repo.set_text(&guild_id.to_string(), "raid_until", until.map(crate::db::iso).as_deref())?;
        self.s.configs.invalidate(guild_id);
        let mut log = match until {
            Some(until) => {
                let mut log = event(if actor.is_some() { "Raid Mode Started" } else { "Raid Detected" }, "Anti-Raid", "danger");
                log.priority = "critical".into();
                log.details = vec![("Raid Mode Until".into(), json!(format!("<t:{}:F>", until.timestamp())))];
                log
            }
            None => event("Raid Mode Ended", "Anti-Raid", "success"),
        };
        log.actor = actor.and_then(|u| subject(u.id, u.tag()));
        self.s.security_event(guild_id, log).await;
        Ok(())
    }

    pub async fn on_member_add(&self, member: &Member) -> anyhow::Result<()> {
        let (g, user) = (member.guild_id, &member.user);
        let config = self.s.configs.get(g)?;
        let s = &config.settings;
        if user.bot {
            if s.antibot_enabled && !config.allowed_bots.contains(&user.id) {
                self.remove(g, user, &member.roles, Action::Kick, "Bot Removed", "Bot not approved by an administrator", false).await;
            }
            return Ok(());
        }
        if self.s.is_exempt(&config, g, user.id, &member.roles) {
            return Ok(());
        }
        // A stored raid mode that ran out ends here (lazily, on the next join).
        if config.settings.raid_until.is_some() && config.raid_until().is_none() && self.raid_until(g)?.is_none() {
            self.set_raid_mode(g, false, None).await?;
        }
        let now = Instant::now();
        let action = action_of(&s.raid_action);
        if s.antiraid_enabled {
            let threshold = s.raid_joins.clamp(3, 100) as usize;
            let burst = {
                let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                let raiding = state.active.get(&g, now).is_some_and(|u| *u > chrono::Utc::now());
                let joins = state.joins.touch(g, now, VecDeque::new);
                record_event(joins, now, user.clone(), Duration::from_secs(s.raid_window_secs.clamp(5, 300) as u64), threshold);
                if !raiding && config.raid_until().is_none() && joins.len() >= threshold {
                    let burst: Vec<User> = joins.drain(..).map(|(_, u)| u).collect();
                    let until = chrono::Utc::now() + chrono::Duration::minutes(s.raid_minutes.clamp(1, 1_440));
                    *state.active.touch(g, now, || until) = until;
                    Some(burst)
                } else {
                    None
                }
            };
            if let Some(burst) = burst {
                self.set_raid_mode(g, true, None).await?;
                // The joins that tripped the detector are part of the raid too.
                for earlier in burst.iter().filter(|u| u.id != user.id) {
                    let roles = self.s.discord.cache.guild(g).and_then(|guild| guild.members.get(&earlier.id).map(|m| m.roles.clone()));
                    // Exempt members who joined in the burst (an approved alt, say) are spared like any other.
                    if !self.s.is_exempt(&config, g, earlier.id, roles.as_deref().unwrap_or_default()) {
                        self.remove(g, earlier, &roles.unwrap_or_default(), action, "Raid Member Removed", "Joined during a raid", true).await;
                    }
                }
            }
        }
        if self.raid_until(g)?.is_some() {
            self.remove(g, user, &member.roles, action, "Raid Member Removed", "Joined during a raid", true).await;
            return Ok(());
        }
        let min_days = s.min_account_age_days;
        let age_days = (chrono::Utc::now().timestamp() - user.id.created_at().unix_timestamp()) / 86_400;
        if min_days > 0 && age_days < min_days {
            let reason = format!("Account is younger than {min_days} days");
            self.remove(g, user, &member.roles, Action::Kick, "New Account Removed", &reason, false).await;
        }
        Ok(())
    }

    /// DMs the member why, then kicks or bans them, and logs the outcome either way.
    #[allow(clippy::too_many_arguments)]
    async fn remove(&self, g: GuildId, user: &User, roles: &[RoleId], action: Action, title: &str, reason: &str, raid: bool) {
        if self.s.can_moderate(g, user.id, roles, action).is_ok() && !user.bot {
            let guild_name = self.s.guild_name(g);
            let text = if raid {
                format!("**Server:** {guild_name}\n**Reason:** {reason}\n\n🛡️ The server is under raid protection and new joins are paused. Please try again later.")
            } else {
                format!("**Server:** {guild_name}\n**Reason:** {reason}")
            };
            let title = if action == Action::Ban { "⛔ You Have Been Banned" } else { "⛔ You Have Been Removed" };
            self.s.dm(user.id, CreateEmbed::new().color(DANGER).title(title).description(text)).await;
        }
        let result = self.s.remove(g, user.id, roles, action, &format!("Cryvie: {reason}")).await;
        let mut log = match &result {
            Ok(()) => event(title, "Anti-Raid", "danger"),
            Err(_) => event(&format!("{title} — Failed"), "Anti-Raid", "warning"),
        };
        log.target = subject(user.id, user.tag());
        log.reason = Some(match result {
            Ok(()) => reason.to_string(),
            Err(why) => format!("{reason}. Not removed: {why}"),
        });
        log.details = vec![
            ("Action".into(), json!(if action == Action::Ban { "Ban" } else { "Kick" })),
            ("Account Created".into(), json!(format!("<t:{}:R>", user.id.created_at().unix_timestamp()))),
        ];
        if raid {
            log.priority = "low".into();
        }
        self.s.security_event(g, log).await;
    }
}
