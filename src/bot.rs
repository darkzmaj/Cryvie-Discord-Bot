use crate::config::Config;
use crate::db::repositories::CryvieRepository;
use crate::discord::Discord;
use crate::logger::{self, log_discord_error};
use crate::services::admin_ui::{self, AdminUi};
use crate::services::antiraid::AntiRaid;
use crate::services::audit_log_service::AuditLogService;
use crate::services::automod::AutoMod;
use crate::services::member_log_service::MemberLogService;
use crate::services::mod_events::ModEvents;
use crate::services::protection::{event, Shared};
use crate::ctx;
use serde_json::json;
use serenity::all::{
    async_trait, Command, Context, CreateInteractionResponse, CreateInteractionResponseMessage, EventHandler, GatewayIntents,
    GuildId, GuildMemberUpdateEvent, Interaction, Member, Message, MessageUpdateEvent, Ready, User,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Message Content and Server Members are privileged intents: enable both in the Developer Portal.
pub fn intents() -> GatewayIntents {
    GatewayIntents::GUILDS
        | GatewayIntents::GUILD_MEMBERS
        | GatewayIntents::GUILD_MODERATION
        | GatewayIntents::GUILD_MESSAGES
        | GatewayIntents::MESSAGE_CONTENT
}

pub struct CryvieBot {
    pub shared: Arc<Shared>,
    pub automod: AutoMod,
    pub raid: Arc<AntiRaid>,
    pub mod_events: ModEvents,
    pub admin_ui: AdminUi,
    pub audit: Arc<AuditLogService>,
    pub member_log: Arc<MemberLogService>,
    application_id: Option<String>,
    ready_once: AtomicBool,
    /// Set when the token belongs to another application: every gateway event is then ignored.
    disabled: AtomicBool,
}

impl CryvieBot {
    pub fn new(repo: Arc<CryvieRepository>, config: &Config, discord: Discord) -> Self {
        let client = reqwest::Client::new();
        let audit = Arc::new(AuditLogService::new(config.audit_logging.clone(), client.clone()));
        let member_log = Arc::new(MemberLogService::new(config.member_logging.clone(), client));
        Self::with_services(repo, discord, audit, member_log, config.application_id.clone())
    }

    pub fn with_services(
        repo: Arc<CryvieRepository>,
        discord: Discord,
        audit: Arc<AuditLogService>,
        member_log: Arc<MemberLogService>,
        application_id: Option<String>,
    ) -> Self {
        let shared = Arc::new(Shared::new(discord, repo, Some(audit.clone())));
        let raid = Arc::new(AntiRaid::new(shared.clone()));
        Self {
            automod: AutoMod::new(shared.clone()),
            mod_events: ModEvents::new(shared.clone()),
            admin_ui: AdminUi::new(shared.clone(), raid.clone()),
            raid,
            shared,
            audit,
            member_log,
            application_id,
            ready_once: AtomicBool::new(false),
            disabled: AtomicBool::new(false),
        }
    }

    fn check_application(&self) -> anyhow::Result<()> {
        let authenticated = self.shared.discord.http.application_id().map(|a| a.to_string());
        if let (Some(configured), Some(actual)) = (&self.application_id, &authenticated) {
            if configured != actual {
                self.disabled.store(true, Ordering::SeqCst);
                anyhow::bail!("APPLICATION_ID {configured} does not match the token's application {actual}; ignoring all events.");
            }
        }
        Ok(())
    }

    async fn on_ready(&self) -> anyhow::Result<()> {
        let discord = &self.shared.discord;
        let guilds = discord.cache.guilds().len();
        let authenticated = discord.http.application_id().map(|a| a.to_string());
        logger::info("Cryvie started", ctx! {"guilds" => guilds, "userId" => self.shared.bot_id().to_string(), "applicationId" => authenticated});
        let audit = self.audit.clone();
        let member_log = self.member_log.clone();
        tokio::spawn(async move { tokio::join!(audit.initialize(), member_log.initialize()) });
        let mut started = event("Cryvie Started", "Bot", "success");
        started.details = vec![("Guilds".into(), json!(guilds)), ("Version".into(), json!(env!("CARGO_PKG_VERSION")))];
        self.audit.record(started);
        Command::set_global_commands(&discord.http, admin_ui::commands()).await?;
        let repo = self.shared.repo.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(Duration::from_secs(6 * 3600));
            loop {
                every.tick().await;
                if let Err(error) = repo.prune_warnings() {
                    logger::warn("[warnings] prune failed", ctx! {"error" => error.to_string()});
                }
            }
        });
        Ok(())
    }

    pub async fn on_interaction(&self, interaction: &Interaction) {
        let result = match interaction {
            Interaction::Command(i) if i.data.name == "security" => self.admin_ui.open(i).await,
            Interaction::Component(i) if i.data.custom_id.starts_with("cryvie:") => self.admin_ui.handle_component(i).await,
            Interaction::Modal(i) if i.data.custom_id.starts_with("cryvie:") => self.admin_ui.handle_modal(i).await,
            _ => return,
        };
        let Err(error) = result else { return };
        let (id, token) = match interaction {
            Interaction::Command(i) => (i.id, i.token.as_str()),
            Interaction::Component(i) => (i.id, i.token.as_str()),
            Interaction::Modal(i) => (i.id, i.token.as_str()),
            _ => return,
        };
        log_discord_error("interaction.handle", &error, ctx! {"interactionId" => id.to_string()});
        let reply = CreateInteractionResponse::Message(
            CreateInteractionResponseMessage::new().content("Cryvie encountered an unexpected error. Please try again.").ephemeral(true),
        );
        if let Err(error) = self.shared.discord.http.create_interaction_response(id, token, &reply, vec![]).await {
            // 40060: the interaction was already acknowledged.
            if logger::discord_code(&error) != Some(40060) {
                log_discord_error("interaction.reply", &error.into(), ctx! {"interactionId" => id.to_string()});
            }
        }
    }
}

fn report(operation: &str, guild_id: Option<GuildId>, result: anyhow::Result<()>) {
    if let Err(error) = result {
        logger::error("event handler failed", ctx! {"operation" => operation, "guildId" => guild_id.map(|g| g.to_string()), "error" => error.to_string()});
    }
}

pub struct Handler {
    pub bot: Arc<OnceLock<Arc<CryvieBot>>>,
}

impl Handler {
    fn bot(&self) -> Option<Arc<CryvieBot>> {
        self.bot.get().filter(|bot| !bot.disabled.load(Ordering::SeqCst)).cloned()
    }
}

#[async_trait]
impl EventHandler for Handler {
    async fn ready(&self, ctx: Context, _ready: Ready) {
        let Some(bot) = self.bot() else { return };
        if bot.ready_once.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Err(error) = bot.check_application() {
            logger::error("Cryvie startup failed", ctx! {"error" => error.to_string()});
            return;
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while ctx.cache.unavailable_guilds().len() > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        if let Err(error) = bot.on_ready().await {
            logger::error("Cryvie startup failed", ctx! {"error" => error.to_string()});
        }
    }

    async fn message(&self, _ctx: Context, message: Message) {
        let Some(bot) = self.bot() else { return };
        report("automod.message", message.guild_id, bot.automod.on_message(&message).await);
    }

    async fn message_update(&self, _ctx: Context, _old: Option<Message>, _new: Option<Message>, update: MessageUpdateEvent) {
        let Some(bot) = self.bot() else { return };
        report("automod.edit", update.guild_id, bot.automod.on_message_edit(&update).await);
    }

    async fn guild_member_addition(&self, _ctx: Context, member: Member) {
        let Some(bot) = self.bot() else { return };
        bot.member_log.record_join(&member, &bot.shared.guild_name(member.guild_id), None);
        report("antiraid.join", Some(member.guild_id), bot.raid.on_member_add(&member).await);
    }

    async fn guild_member_removal(&self, _ctx: Context, guild_id: GuildId, user: User, _member: Option<Member>) {
        let Some(bot) = self.bot() else { return };
        bot.member_log.record_leave(&user, guild_id, &bot.shared.guild_name(guild_id), None);
        bot.mod_events.on_member_remove(guild_id, &user).await;
    }

    async fn guild_member_update(&self, _ctx: Context, old: Option<Member>, _new: Option<Member>, update: GuildMemberUpdateEvent) {
        let Some(bot) = self.bot() else { return };
        bot.mod_events.on_member_update(old.as_ref(), &update).await;
    }

    async fn guild_ban_addition(&self, _ctx: Context, guild_id: GuildId, user: User) {
        let Some(bot) = self.bot() else { return };
        bot.mod_events.on_ban_add(guild_id, &user).await;
    }

    async fn guild_ban_removal(&self, _ctx: Context, guild_id: GuildId, user: User) {
        let Some(bot) = self.bot() else { return };
        bot.mod_events.on_ban_remove(guild_id, &user).await;
    }

    async fn interaction_create(&self, _ctx: Context, interaction: Interaction) {
        let Some(bot) = self.bot() else { return };
        bot.on_interaction(&interaction).await;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn subscribes_to_the_events_every_protection_needs() {
        let intents = super::intents();
        assert!(intents.message_content() && intents.guild_members() && intents.guild_moderation() && intents.contains(serenity::all::GatewayIntents::GUILD_MESSAGES));
        assert!(!intents.direct_messages() && !intents.guild_presences(), "no unneeded privileged or DM intents");
    }

    #[tokio::test]
    async fn a_token_for_another_application_disables_every_handler() {
        use crate::test_support::Harness;
        use std::sync::{Arc, OnceLock};
        let h = Harness::start().await;
        let member_log = Arc::new(crate::services::member_log_service::MemberLogService::new(Default::default(), reqwest::Client::new()));
        let bot = super::CryvieBot::with_services(h.repo.clone(), h.discord.clone(), h.audit.clone(), member_log, Some("111".into()));
        let handler = super::Handler { bot: Arc::new(OnceLock::from(Arc::new(bot))) };
        assert!(handler.bot().is_some());
        assert!(handler.bot().unwrap().check_application().is_err());
        assert!(handler.bot().is_none());
        let matching = h.bot();
        assert!(matching.check_application().is_ok());
    }
}

#[cfg(test)]
mod permission_tests {
    use serenity::all::Permissions;

    /// The integer the README tells server owners to invite Cryvie with.
    #[test]
    fn readme_permission_integer_matches_what_cryvie_uses() {
        let needed = Permissions::VIEW_CHANNEL
            | Permissions::SEND_MESSAGES
            | Permissions::EMBED_LINKS
            | Permissions::MANAGE_MESSAGES
            | Permissions::MODERATE_MEMBERS
            | Permissions::KICK_MEMBERS
            | Permissions::BAN_MEMBERS
            | Permissions::VIEW_AUDIT_LOG;
        assert_eq!(needed.bits(), 1_099_511_655_558);
        assert!(include_str!("../README.md").contains("`1099511655558`"));
    }
}
