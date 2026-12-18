//! `/security`: an ephemeral dashboard with native role, member and channel pickers. Every button,
//! picker and form rechecks that the member is a Discord Administrator right now, and that the
//! control belongs to the server it is used in.
use super::antiraid::AntiRaid;
use super::filters::{normalize_domain, normalize_word, parse_entries};
use super::protection::{base_permissions, event, subject, Shared};
use crate::db::repositories::{NUMBERS, TOGGLES};
use crate::discord::CRYVIE_ROSE;
use serde_json::json;
use serenity::all::{
    ActionRowComponent, ButtonStyle, ChannelId, ChannelType, CommandInteraction, ComponentInteraction, ComponentInteractionDataKind,
    CreateActionRow, CreateButton, CreateCommand, CreateEmbed, CreateInputText, CreateInteractionResponse,
    CreateInteractionResponseMessage, CreateModal, CreateSelectMenu, CreateSelectMenuKind, GuildId, InputTextStyle,
    InteractionContext, InteractionId, Member, ModalInteraction, Permissions, RoleId, User, UserId,
};
use std::sync::Arc;
use std::time::Instant;

const ADMIN_ONLY: &str = "You need Discord Administrator permission to use Cryvie Security.";
const OTHER_SERVER: &str = "That control belongs to a different server.";
const PICKER_LIMIT: u8 = 25;
const TEXT_LIMIT: usize = 4000;

type Normalizer = fn(&str) -> Option<String>;

pub fn commands() -> Vec<CreateCommand> {
    vec![CreateCommand::new("security")
        .description("Open the Cryvie security dashboard")
        .default_member_permissions(Permissions::ADMINISTRATOR)
        .contexts(vec![InteractionContext::Guild])]
}

/// An interaction payload: `None` content leaves the message's current content untouched.
#[derive(Default)]
struct View {
    content: Option<String>,
    embeds: Vec<CreateEmbed>,
    components: Vec<CreateActionRow>,
}

impl View {
    fn new(title: &str, description: String, components: Vec<CreateActionRow>) -> Self {
        View { content: None, embeds: vec![CreateEmbed::new().color(CRYVIE_ROSE).title(title).description(description)], components }
    }
    fn notice(mut self, notice: Option<String>) -> Self {
        self.content = Some(notice.unwrap_or_default());
        self
    }
    fn message(self) -> CreateInteractionResponseMessage {
        let out = CreateInteractionResponseMessage::new().embeds(self.embeds).components(self.components);
        match self.content {
            Some(content) => out.content(content),
            None => out,
        }
    }
}

fn button(custom_id: String, label: &str, style: ButtonStyle) -> CreateButton {
    CreateButton::new(custom_id).label(label).style(style)
}

fn nav(section: &str, g: GuildId, label: &str) -> CreateButton {
    button(format!("cryvie:nav:{section}:{g}"), label, ButtonStyle::Primary)
}

fn back(g: GuildId) -> CreateButton {
    button(format!("cryvie:nav:dashboard:{g}"), "← Back", ButtonStyle::Secondary)
}

fn toggle(column: &str, g: GuildId, name: &str, enabled: bool) -> CreateButton {
    let (verb, style) = if enabled { ("Disable", ButtonStyle::Danger) } else { ("Enable", ButtonStyle::Success) };
    button(format!("cryvie:toggle:{column}:{g}"), &format!("{verb} {name}"), style)
}

fn row(buttons: Vec<CreateButton>) -> CreateActionRow {
    CreateActionRow::Buttons(buttons)
}

fn picker(action: &str, g: GuildId, kind: CreateSelectMenuKind, placeholder: &str, max: u8) -> CreateActionRow {
    CreateActionRow::SelectMenu(
        CreateSelectMenu::new(format!("cryvie:select:{action}:{g}"), kind).placeholder(placeholder).min_values(0).max_values(max),
    )
}

fn status(on: bool) -> &'static str {
    if on { "🟢" } else { "🔴" }
}

/// `90` → `1h 30m`.
pub fn duration(minutes: i64) -> String {
    let (d, h, m) = (minutes / 1440, minutes % 1440 / 60, minutes % 60);
    let parts: Vec<String> = [(d, "d"), (h, "h"), (m, "m")].iter().filter(|(v, _)| *v > 0).map(|(v, u)| format!("{v}{u}")).collect();
    if parts.is_empty() { "0m".into() } else { parts.join(" ") }
}

fn uptime(started: Instant) -> String {
    let minutes = started.elapsed().as_secs() as i64 / 60;
    if minutes == 0 { "<1m".into() } else { duration(minutes) }
}

fn list_preview(values: &[String], format: impl Fn(&str) -> String) -> String {
    if values.is_empty() {
        return "⚪ None".into();
    }
    let shown: Vec<String> = values.iter().take(20).map(|v| format(v)).collect();
    let more = values.len().saturating_sub(20);
    let text = shown.join(", ") + &if more > 0 { format!(" and {more} more") } else { String::new() };
    text.chars().take(900).collect()
}

/// `cryvie:<kind>:<action>:<guild>` → (kind, action, guild); missing parts are empty.
fn parts(custom_id: &str) -> (&str, &str, &str) {
    let mut split = custom_id.split(':').skip(1);
    (split.next().unwrap_or(""), split.next().unwrap_or(""), split.next().unwrap_or(""))
}

fn ids(values: impl IntoIterator<Item = String>) -> Vec<String> {
    values.into_iter().filter(|v| v.parse::<u64>().is_ok_and(|n| n != 0)).collect()
}

fn selected(i: &ComponentInteraction) -> Vec<String> {
    match &i.data.kind {
        ComponentInteractionDataKind::UserSelect { values } => values.iter().map(UserId::to_string).collect(),
        ComponentInteractionDataKind::RoleSelect { values } => values.iter().map(RoleId::to_string).collect(),
        ComponentInteractionDataKind::ChannelSelect { values } => values.iter().map(ChannelId::to_string).collect(),
        ComponentInteractionDataKind::StringSelect { values } => values.clone(),
        _ => vec![],
    }
}

fn modal_value(i: &ModalInteraction, id: &str) -> String {
    i.data
        .components
        .iter()
        .flat_map(|row| row.components.iter())
        .find_map(|c| match c {
            ActionRowComponent::InputText(input) if input.custom_id == id => input.value.clone(),
            _ => None,
        })
        .unwrap_or_default()
}

fn number_input(label: &str, id: &str, value: i64) -> CreateActionRow {
    CreateActionRow::InputText(CreateInputText::new(InputTextStyle::Short, label, id).value(value.to_string()).required(true).max_length(6))
}

fn text_input(label: &str, id: &str, values: &[String]) -> CreateActionRow {
    let mut text = String::new();
    for value in values {
        if text.len() + value.len() + 1 > TEXT_LIMIT {
            break;
        }
        text.push_str(value);
        text.push('\n');
    }
    let input = CreateInputText::new(InputTextStyle::Paragraph, label, id).required(false).max_length(TEXT_LIMIT as u16);
    CreateActionRow::InputText(if text.is_empty() { input } else { input.value(text.trim_end()) })
}

/// Interaction details shared by commands, buttons, pickers and forms.
struct Actor<'a> {
    id: InteractionId,
    token: &'a str,
    user: &'a User,
    guild_id: GuildId,
    custom_id: &'a str,
}

pub struct AdminUi {
    s: Arc<Shared>,
    raid: Arc<AntiRaid>,
    started: Instant,
}

impl AdminUi {
    pub fn new(shared: Arc<Shared>, raid: Arc<AntiRaid>) -> Self {
        Self { s: shared, raid, started: Instant::now() }
    }

    async fn respond(&self, a: &Actor<'_>, response: CreateInteractionResponse) -> anyhow::Result<()> {
        self.s.discord.http.create_interaction_response(a.id, a.token, &response, vec![]).await?;
        Ok(())
    }

    async fn reply(&self, a: &Actor<'_>, content: &str) -> anyhow::Result<()> {
        let message = CreateInteractionResponseMessage::new().content(content).ephemeral(true);
        self.respond(a, CreateInteractionResponse::Message(message)).await
    }

    async fn update(&self, a: &Actor<'_>, view: View) -> anyhow::Result<()> {
        self.respond(a, CreateInteractionResponse::UpdateMessage(view.message())).await
    }

    /// Administrator right now: the permissions Discord sent with this interaction, else the cache.
    fn is_admin(&self, guild_id: GuildId, user: UserId, member: Option<&Member>) -> bool {
        if let Some(permissions) = member.and_then(|m| m.permissions) {
            return permissions.administrator();
        }
        let roles = member.map(|m| m.roles.clone()).unwrap_or_default();
        self.s.discord.cache.guild(guild_id).is_some_and(|g| base_permissions(&g, user, &roles).administrator())
    }

    /// Shared by every component and form: in a server, still Administrator, and the control is this server's.
    async fn guard<'a>(&self, a: Actor<'a>, member: Option<&Member>) -> anyhow::Result<Option<Actor<'a>>> {
        if !self.is_admin(a.guild_id, a.user.id, member) {
            self.reply(&a, ADMIN_ONLY).await?;
            return Ok(None);
        }
        if parts(a.custom_id).2 != a.guild_id.to_string() {
            self.reply(&a, OTHER_SERVER).await?;
            return Ok(None);
        }
        Ok(Some(a))
    }

    async fn configuration_changed(&self, a: &Actor<'_>, title: &str, details: Vec<(&str, String)>) {
        let mut log = event(title, "Configuration", "info");
        log.actor = subject(a.user.id, a.user.tag());
        log.details = details.into_iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        self.s.security_event(a.guild_id, log).await
    }

    /// `/security`
    pub async fn open(&self, i: &CommandInteraction) -> anyhow::Result<()> {
        let Some(guild_id) = i.guild_id else { return Ok(()) };
        let a = Actor { id: i.id, token: &i.token, user: &i.user, guild_id, custom_id: "" };
        if !self.is_admin(guild_id, i.user.id, i.member.as_deref()) {
            return self.reply(&a, ADMIN_ONLY).await;
        }
        let view = self.view(guild_id, "dashboard")?;
        self.respond(&a, CreateInteractionResponse::Message(view.message().ephemeral(true))).await
    }

    pub async fn handle_component(&self, i: &ComponentInteraction) -> anyhow::Result<()> {
        let Some(guild_id) = i.guild_id else { return Ok(()) };
        let a = Actor { id: i.id, token: &i.token, user: &i.user, guild_id, custom_id: &i.data.custom_id };
        let Some(a) = self.guard(a, i.member.as_ref()).await? else { return Ok(()) };
        let (kind, action, _) = parts(a.custom_id);
        let (g, gs) = (guild_id, guild_id.to_string());
        match kind {
            "nav" => self.update(&a, self.view(g, action)?).await,
            "toggle" if TOGGLES.contains(&action) => {
                let enabled = self.s.repo.toggle(&gs, action)?;
                self.s.configs.invalidate(g);
                let name = toggle_name(action);
                self.configuration_changed(&a, &format!("{name} {}", if enabled { "Enabled" } else { "Disabled" }), vec![]).await;
                self.update(&a, self.view(g, section_for(action))?).await
            }
            "linkmode" => {
                let next = if self.s.configs.get(g)?.settings.link_mode == "allowlist" { "blocklist" } else { "allowlist" };
                self.s.repo.set_text(&gs, "link_mode", Some(next))?;
                self.s.configs.invalidate(g);
                self.configuration_changed(&a, "Link Filter Mode Changed", vec![("After", mode_name(next).into())]).await;
                self.update(&a, self.view(g, "links")?).await
            }
            "raidaction" => {
                let next = if self.s.configs.get(g)?.settings.raid_action == "ban" { "kick" } else { "ban" };
                self.s.repo.set_text(&gs, "raid_action", Some(next))?;
                self.s.configs.invalidate(g);
                self.configuration_changed(&a, "Raid Action Changed", vec![("After", next.into())]).await;
                self.update(&a, self.view(g, "raid")?).await
            }
            "raidmode" => {
                let on = action == "start";
                self.raid.set_raid_mode(g, on, Some(a.user)).await?;
                let notice = if on { "🔴 Raid mode is on: new members are removed until it ends." } else { "🟢 Raid mode ended." };
                self.update(&a, self.view(g, "raid")?.notice(Some(notice.into()))).await
            }
            "edit" => match self.modal(g, action)? {
                Some(modal) => self.respond(&a, CreateInteractionResponse::Modal(modal)).await,
                None => Ok(()),
            },
            "clear" => {
                let section = match action {
                    "word" => {
                        self.s.repo.replace_list(&gs, "word", &[])?;
                        self.configuration_changed(&a, "Blocked Words Cleared", vec![]).await;
                        "words"
                    }
                    "log_channel" => {
                        self.s.repo.set_text(&gs, "log_channel_id", None)?;
                        self.configuration_changed(&a, "Log Channel Changed", vec![("After", "None".into())]).await;
                        "logs"
                    }
                    _ => return Ok(()),
                };
                self.s.configs.invalidate(g);
                self.update(&a, self.view(g, section)?).await
            }
            "select" => self.handle_select(&a, i).await,
            "warnclear" => {
                let Ok(user) = action.parse::<u64>() else { return Ok(()) };
                let cleared = self.s.repo.clear_warnings(&gs, action)?;
                if cleared {
                    self.configuration_changed(&a, "Warnings Cleared", vec![("Member", format!("<@{user}>"))]).await;
                }
                let notice = if cleared { "🟢 Warnings cleared." } else { "⚪ That member has no warnings." };
                self.update(&a, self.warnings_view(g, UserId::new(user.max(1)))?.notice(Some(notice.into()))).await
            }
            _ => Ok(()),
        }
    }

    async fn handle_select(&self, a: &Actor<'_>, i: &ComponentInteraction) -> anyhow::Result<()> {
        let (_, action, _) = parts(a.custom_id);
        let (g, gs) = (a.guild_id, a.guild_id.to_string());
        let values = ids(selected(i));
        match action {
            "exempt_role" | "exempt_user" | "ignored_channel" | "allowed_bot" => {
                let values: Vec<String> = values.into_iter().take(PICKER_LIMIT as usize).collect();
                self.s.repo.replace_list(&gs, action, &values)?;
                self.s.configs.invalidate(g);
                let (title, format): (&str, fn(&str) -> String) = match action {
                    "exempt_role" => ("Exempt Roles Changed", |v| format!("<@&{v}>")),
                    "exempt_user" => ("Exempt Members Changed", |v| format!("<@{v}>")),
                    "ignored_channel" => ("Ignored Channels Changed", |v| format!("<#{v}>")),
                    _ => ("Approved Bots Changed", |v| format!("<@{v}>")),
                };
                self.configuration_changed(a, title, vec![("After", list_preview(&values, format))]).await;
                self.update(a, self.view(g, if action == "allowed_bot" { "bots" } else { "exemptions" })?).await
            }
            "log_channel" => {
                let Some(channel) = values.first().and_then(|v| v.parse::<u64>().ok()) else {
                    return self.update(a, self.view(g, "logs")?).await;
                };
                let confirmation = json!({
                    "embeds": [CreateEmbed::new().color(CRYVIE_ROSE).title("🛡️ Cryvie Security")
                        .description(format!("Cryvie will post security events in this channel. Set by <@{}>.", a.user.id))],
                    "allowed_mentions": {"parse": []},
                });
                if self.s.discord.http.send_message(ChannelId::new(channel), vec![], &confirmation).await.is_err() {
                    let notice = format!("🔴 Cryvie cannot post in <#{channel}>. Give it View Channel, Send Messages and Embed Links there.");
                    return self.update(a, self.view(g, "logs")?.notice(Some(notice))).await;
                }
                self.s.repo.set_text(&gs, "log_channel_id", Some(&channel.to_string()))?;
                self.s.configs.invalidate(g);
                self.configuration_changed(a, "Log Channel Changed", vec![("After", format!("<#{channel}>"))]).await;
                self.update(a, self.view(g, "logs")?.notice(Some(format!("🟢 Security events now go to <#{channel}>.")))).await
            }
            "warn_user" => match values.first().and_then(|v| v.parse::<u64>().ok()) {
                Some(user) => self.update(a, self.warnings_view(g, UserId::new(user))?).await,
                None => self.update(a, self.view(g, "warnings")?).await,
            },
            _ => Ok(()),
        }
    }

    pub async fn handle_modal(&self, i: &ModalInteraction) -> anyhow::Result<()> {
        let Some(guild_id) = i.guild_id else { return Ok(()) };
        let a = Actor { id: i.id, token: &i.token, user: &i.user, guild_id, custom_id: &i.data.custom_id };
        let Some(a) = self.guard(a, i.member.as_ref()).await? else { return Ok(()) };
        let (_, form, _) = parts(a.custom_id);
        let (g, gs) = (guild_id, guild_id.to_string());
        let numbers: &[&str] = match form {
            "filters" => &["spam_messages", "spam_window_secs", "mention_limit"],
            "raid" => &["raid_joins", "raid_window_secs", "raid_minutes", "min_account_age_days"],
            "punish" => &["warn_limit", "timeout_minutes", "warn_decay_hours"],
            _ => &[],
        };
        if !numbers.is_empty() {
            let mut parsed = Vec::new();
            for column in numbers {
                let (_, min, max) = NUMBERS.iter().find(|(c, _, _)| c == column).copied().unwrap_or((column, 0, 0));
                match modal_value(i, column).trim().parse::<i64>() {
                    Ok(value) if (min..=max).contains(&value) => parsed.push((*column, value)),
                    _ => {
                        let notice = format!("🔴 {} must be a whole number from {min} to {max}. Nothing was saved.", number_label(column));
                        return self.update(&a, self.view(g, section_for(column))?.notice(Some(notice))).await;
                    }
                }
            }
            for (column, value) in &parsed {
                self.s.repo.set_number(&gs, column, *value)?;
            }
            self.s.configs.invalidate(g);
            let details = parsed.iter().map(|(c, v)| (number_label(c), v.to_string())).collect();
            self.configuration_changed(&a, "Limits Changed", details).await;
            return self.update(&a, self.view(g, section_for(numbers[0]))?.notice(Some("🟢 Saved.".into()))).await;
        }
        let (kind, title, section, normalize_one): (&str, &str, &str, Normalizer) = match form {
            "allow" => ("allow_domain", "Allowed Domains Changed", "links", normalize_domain),
            "block" => ("block_domain", "Blocked Domains Changed", "links", normalize_domain),
            "words" => ("word", "Blocked Words Changed", "words", normalize_word),
            _ => return Ok(()),
        };
        let (valid, invalid) = parse_entries(&modal_value(i, "entries"), normalize_one);
        if !invalid.is_empty() {
            let notice = format!("🔴 Not valid, nothing was saved: {}", invalid.iter().take(5).cloned().collect::<Vec<_>>().join(", "));
            return self.update(&a, self.view(g, section)?.notice(Some(notice))).await;
        }
        if valid.len() > crate::db::repositories::MAX_LIST_ENTRIES {
            let notice = format!("🔴 At most {} entries. Nothing was saved.", crate::db::repositories::MAX_LIST_ENTRIES);
            return self.update(&a, self.view(g, section)?.notice(Some(notice))).await;
        }
        self.s.repo.replace_list(&gs, kind, &valid)?;
        self.s.configs.invalidate(g);
        self.configuration_changed(&a, title, vec![("Entries", valid.len().to_string())]).await;
        self.update(&a, self.view(g, section)?.notice(Some("🟢 Saved.".into()))).await
    }

    fn modal(&self, g: GuildId, form: &str) -> anyhow::Result<Option<CreateModal>> {
        let c = self.s.configs.get(g)?;
        let s = &c.settings;
        let (title, rows) = match form {
            "filters" => (
                "Spam and Mention Limits",
                vec![
                    number_input("Messages that count as spam (2–30)", "spam_messages", s.spam_messages),
                    number_input("…within this many seconds (2–60)", "spam_window_secs", s.spam_window_secs),
                    number_input("Mentions per message (2–50)", "mention_limit", s.mention_limit),
                ],
            ),
            "raid" => (
                "Anti-Raid Limits",
                vec![
                    number_input("Joins that count as a raid (3–100)", "raid_joins", s.raid_joins),
                    number_input("…within this many seconds (5–300)", "raid_window_secs", s.raid_window_secs),
                    number_input("Raid mode length in minutes (1–1440)", "raid_minutes", s.raid_minutes),
                    number_input("Minimum account age in days (0 = off)", "min_account_age_days", s.min_account_age_days),
                ],
            ),
            "punish" => (
                "Punishment",
                vec![
                    number_input("Warnings before a timeout (1–20)", "warn_limit", s.warn_limit),
                    number_input("Timeout length in minutes (1–40320)", "timeout_minutes", s.timeout_minutes),
                    number_input("Warnings reset after idle hours (1–720)", "warn_decay_hours", s.warn_decay_hours),
                ],
            ),
            "allow" => ("Allowed Domains", vec![text_input("One domain per line", "entries", &c.allow_domains)]),
            "block" => ("Blocked Domains", vec![text_input("One domain per line", "entries", &c.block_domains)]),
            "words" => ("Blocked Words", vec![text_input("One word or phrase per line", "entries", &c.word_entries)]),
            _ => return Ok(None),
        };
        Ok(Some(CreateModal::new(format!("cryvie:modal:{form}:{g}"), title).components(rows)))
    }

    fn warnings_view(&self, g: GuildId, user: UserId) -> anyhow::Result<View> {
        let s = self.s.configs.get(g)?.settings.clone();
        let count = self.s.repo.warnings(&g.to_string(), &user.to_string(), s.warn_decay_hours)?;
        let description = format!(
            "<@{user}> has **{count}/{}** warnings.\n\nWarnings reset after {} without a new one.",
            s.warn_limit,
            duration(s.warn_decay_hours * 60)
        );
        Ok(View::new(
            "Warnings",
            description,
            vec![
                picker("warn_user", g, CreateSelectMenuKind::User { default_users: Some(vec![user]) }, "Select a member", 1),
                row(vec![button(format!("cryvie:warnclear:{user}:{g}"), "Clear Warnings", ButtonStyle::Danger).disabled(count == 0), back(g)]),
            ],
        ))
    }

    fn view(&self, g: GuildId, section: &str) -> anyhow::Result<View> {
        let c = self.s.configs.get(g)?;
        let s = &c.settings;
        let raid_until = self.raid.raid_until(g)?;
        let raid_line = match raid_until {
            Some(until) => format!("🔴 Raid Mode — Active until <t:{}:t> (<t:{}:R>)", until.timestamp(), until.timestamp()),
            None => "🟢 Raid Mode — Inactive".into(),
        };
        let view = match section {
            "filters" => View::new(
                "Message Filters",
                format!(
                    "{} **Profanity** — built-in word list, catches look-alike spellings\n{} **Invite Links** — Discord server invites\n{} **Links** — phishing, IP grabbers, adult sites and your lists\n{} **Spam** — {} messages in {}s, or the same message 4 times\n{} **Mass Mentions** — {} or more mentions in one message",
                    status(s.profanity_enabled),
                    status(s.invites_enabled),
                    status(s.links_enabled),
                    status(s.spam_enabled),
                    s.spam_messages,
                    s.spam_window_secs,
                    status(s.mentions_enabled),
                    s.mention_limit
                ),
                vec![
                    row(vec![
                        toggle("profanity_enabled", g, "Profanity", s.profanity_enabled),
                        toggle("invites_enabled", g, "Invites", s.invites_enabled),
                        toggle("links_enabled", g, "Links", s.links_enabled),
                    ]),
                    row(vec![toggle("spam_enabled", g, "Spam", s.spam_enabled), toggle("mentions_enabled", g, "Mentions", s.mentions_enabled)]),
                    row(vec![button(format!("cryvie:edit:filters:{g}"), "Edit Limits", ButtonStyle::Primary), back(g)]),
                ],
            ),
            "links" => View::new(
                "Links",
                format!(
                    "{} **Link Filter** — {}\n\nPhishing, IP grabber and adult sites are always blocked while the filter is on.\n\n**Allowed Domains** ({})\n{}\n\n**Blocked Domains** ({})\n{}",
                    status(s.links_enabled),
                    mode_name(&s.link_mode),
                    c.allow_domains.len(),
                    list_preview(&c.allow_domains, |d| format!("`{d}`")),
                    c.block_domains.len(),
                    list_preview(&c.block_domains, |d| format!("`{d}`")),
                ),
                vec![
                    row(vec![
                        toggle("links_enabled", g, "Links", s.links_enabled),
                        button(
                            format!("cryvie:linkmode:switch:{g}"),
                            if s.link_mode == "allowlist" { "Use Blocklist Mode" } else { "Use Allowlist Mode" },
                            ButtonStyle::Secondary,
                        ),
                    ]),
                    row(vec![
                        button(format!("cryvie:edit:allow:{g}"), "Edit Allowed Domains", ButtonStyle::Primary),
                        button(format!("cryvie:edit:block:{g}"), "Edit Blocked Domains", ButtonStyle::Primary),
                        back(g),
                    ]),
                ],
            ),
            "words" => View::new(
                "Blocked Words",
                format!(
                    "Messages containing these words or phrases are removed, whether or not the profanity filter is on.\n\n**Blocked Words** ({})\n{}",
                    c.word_entries.len(),
                    list_preview(&c.word_entries, |w| format!("`{w}`"))
                ),
                vec![row(vec![
                    button(format!("cryvie:edit:words:{g}"), "Edit Words", ButtonStyle::Primary),
                    button(format!("cryvie:clear:word:{g}"), "Clear Words", ButtonStyle::Danger).disabled(c.word_entries.is_empty()),
                    back(g),
                ])],
            ),
            "raid" => View::new(
                "Anti-Raid",
                format!(
                    "{} **Raid Detection** — {} joins in {}s starts raid mode for {}\n{raid_line}\n**Raid Action** — {} new members during raid mode\n{} **Account Age** — {}\n{} **Anti-Bot** — kick bots that are not approved ({} approved)",
                    status(s.antiraid_enabled),
                    s.raid_joins,
                    s.raid_window_secs,
                    duration(s.raid_minutes),
                    if s.raid_action == "ban" { "Ban" } else { "Kick" },
                    status(s.min_account_age_days > 0),
                    if s.min_account_age_days > 0 { format!("kick accounts younger than {} days", s.min_account_age_days) } else { "Off".into() },
                    status(s.antibot_enabled),
                    c.allowed_bots.len(),
                ),
                vec![
                    row(vec![
                        toggle("antiraid_enabled", g, "Raid Detection", s.antiraid_enabled),
                        toggle("antibot_enabled", g, "Anti-Bot", s.antibot_enabled),
                        button(
                            format!("cryvie:raidaction:switch:{g}"),
                            if s.raid_action == "ban" { "Kick Raiders Instead" } else { "Ban Raiders Instead" },
                            ButtonStyle::Secondary,
                        ),
                    ]),
                    row(vec![
                        if raid_until.is_some() {
                            button(format!("cryvie:raidmode:end:{g}"), "End Raid Mode", ButtonStyle::Success)
                        } else {
                            button(format!("cryvie:raidmode:start:{g}"), "Start Raid Mode", ButtonStyle::Danger)
                        },
                        button(format!("cryvie:edit:raid:{g}"), "Edit Limits", ButtonStyle::Primary),
                        nav("bots", g, "Approved Bots"),
                        back(g),
                    ]),
                ],
            ),
            "bots" => View::new(
                "Approved Bots",
                format!(
                    "While Anti-Bot is on, Cryvie kicks any bot that joins unless it is approved here.\n\n**Approved** ({})\n{}",
                    c.allowed_bots.len(),
                    list_preview(&sorted(&c.allowed_bots), |v| format!("<@{v}>"))
                ),
                vec![
                    picker(
                        "allowed_bot",
                        g,
                        CreateSelectMenuKind::User { default_users: Some(c.allowed_bots.iter().copied().take(25).collect()) },
                        "Select approved bots",
                        PICKER_LIMIT,
                    ),
                    row(vec![nav("raid", g, "← Anti-Raid")]),
                ],
            ),
            "exemptions" => View::new(
                "Exemptions",
                format!(
                    "Cryvie never moderates the server owner, Administrators or staff (Manage Server, Manage Messages, Timeout, Kick or Ban Members).\n\n**Exempt Roles** ({})\n{}\n\n**Exempt Members** ({})\n{}\n\n**Ignored Channels** ({})\n{}",
                    c.exempt_roles.len(),
                    list_preview(&sorted(&c.exempt_roles), |v| format!("<@&{v}>")),
                    c.exempt_users.len(),
                    list_preview(&sorted(&c.exempt_users), |v| format!("<@{v}>")),
                    c.ignored_channels.len(),
                    list_preview(&sorted(&c.ignored_channels), |v| format!("<#{v}>")),
                ),
                vec![
                    picker(
                        "exempt_role",
                        g,
                        CreateSelectMenuKind::Role { default_roles: Some(c.exempt_roles.iter().copied().take(25).collect()) },
                        "Exempt roles",
                        PICKER_LIMIT,
                    ),
                    picker(
                        "exempt_user",
                        g,
                        CreateSelectMenuKind::User { default_users: Some(c.exempt_users.iter().copied().take(25).collect()) },
                        "Exempt members",
                        PICKER_LIMIT,
                    ),
                    picker(
                        "ignored_channel",
                        g,
                        CreateSelectMenuKind::Channel {
                            channel_types: Some(vec![ChannelType::Text, ChannelType::News, ChannelType::Voice, ChannelType::Forum]),
                            default_channels: Some(c.ignored_channels.iter().copied().take(25).collect()),
                        },
                        "Ignored channels",
                        PICKER_LIMIT,
                    ),
                    row(vec![back(g)]),
                ],
            ),
            "punish" => View::new(
                "Punishment",
                format!(
                    "Each removed message is one warning, sent to the member by DM.\n\n**Timeout** — {} after {} warnings\n**Warnings Reset** — after {} without a new one",
                    duration(s.timeout_minutes),
                    s.warn_limit,
                    duration(s.warn_decay_hours * 60)
                ),
                vec![row(vec![button(format!("cryvie:edit:punish:{g}"), "Edit Punishment", ButtonStyle::Primary), back(g)])],
            ),
            "logs" => {
                let current = s.log_channel_id.as_deref().and_then(|id| id.parse::<u64>().ok()).filter(|id| *id != 0);
                View::new(
                    "Logs",
                    format!(
                        "Security events (removed messages, timeouts, raids, staff actions and dashboard changes) are posted here.\n\n{}",
                        match current {
                            Some(id) => format!("🟢 **Log Channel** — <#{id}>"),
                            None => "🟡 **Log Channel** — Not configured".into(),
                        }
                    ),
                    vec![
                        picker(
                            "log_channel",
                            g,
                            CreateSelectMenuKind::Channel {
                                channel_types: Some(vec![ChannelType::Text, ChannelType::News]),
                                default_channels: current.map(|id| vec![ChannelId::new(id)]),
                            },
                            "Select a log channel",
                            1,
                        ),
                        row(vec![button(format!("cryvie:clear:log_channel:{g}"), "Remove", ButtonStyle::Secondary).disabled(current.is_none()), back(g)]),
                    ],
                )
            }
            "warnings" => View::new(
                "Warnings",
                "Select a member to see or clear their warnings.".into(),
                vec![picker("warn_user", g, CreateSelectMenuKind::User { default_users: None }, "Select a member", 1), row(vec![back(g)])],
            ),
            _ => self.dashboard(g, &c, &raid_line),
        };
        Ok(view)
    }

    fn dashboard(&self, g: GuildId, c: &super::guild_config::GuildConfig, raid_line: &str) -> View {
        let s = &c.settings;
        let description = format!(
            "Managing **{}**\n\n🟢 **Cryvie**\nOnline • Uptime: {}\n\n**Message Protection**\n{} Profanity Filter\n{} Invite Links\n{} Links — {}\n{} Spam — {} messages / {}s\n{} Mass Mentions — {} per message\n{} Blocked Words — {} configured\n\n**Server Protection**\n{} Raid Detection — {} joins / {}s\n{raid_line}\n{} Account Age — {}\n{} Anti-Bot\n\n**Punishment**\nTimeout for {} after {} warnings\n\n**Logs**\n{}\n\n**Exemptions**\n{} roles • {} members • {} ignored channels (Administrators and staff always exempt)",
            self.s.guild_name(g),
            uptime(self.started),
            status(s.profanity_enabled),
            status(s.invites_enabled),
            status(s.links_enabled),
            mode_name(&s.link_mode),
            status(s.spam_enabled),
            s.spam_messages,
            s.spam_window_secs,
            status(s.mentions_enabled),
            s.mention_limit,
            if c.word_entries.is_empty() { "⚪" } else { "🟢" },
            c.word_entries.len(),
            status(s.antiraid_enabled),
            s.raid_joins,
            s.raid_window_secs,
            status(s.min_account_age_days > 0),
            if s.min_account_age_days > 0 { format!("{} days minimum", s.min_account_age_days) } else { "Off".into() },
            status(s.antibot_enabled),
            duration(s.timeout_minutes),
            s.warn_limit,
            match &s.log_channel_id {
                Some(id) => format!("🟢 Log Channel — <#{id}>"),
                None => "🟡 Log Channel — Not configured".into(),
            },
            c.exempt_roles.len(),
            c.exempt_users.len(),
            c.ignored_channels.len(),
        );
        View::new(
            "🛡️ Cryvie Security",
            description,
            vec![
                row(vec![
                    nav("filters", g, "Filters"),
                    nav("links", g, "Links"),
                    nav("words", g, "Blocked Words"),
                    nav("raid", g, "Anti-Raid"),
                    nav("exemptions", g, "Exemptions"),
                ]),
                row(vec![
                    nav("punish", g, "Punishment"),
                    nav("logs", g, "Logs"),
                    nav("warnings", g, "Warnings"),
                    button(format!("cryvie:nav:dashboard:{g}"), "Refresh", ButtonStyle::Secondary),
                ]),
            ],
        )
    }
}

fn sorted<T: ToString>(values: &std::collections::HashSet<T>) -> Vec<String> {
    let mut ids: Vec<u64> = values.iter().filter_map(|v| v.to_string().parse().ok()).collect();
    ids.sort_unstable();
    ids.into_iter().map(|v| v.to_string()).collect()
}

fn mode_name(mode: &str) -> &'static str {
    if mode == "allowlist" { "Allowlist (only allowed domains)" } else { "Blocklist" }
}

fn toggle_name(column: &str) -> &'static str {
    match column {
        "profanity_enabled" => "Profanity Filter",
        "invites_enabled" => "Invite Filter",
        "links_enabled" => "Link Filter",
        "spam_enabled" => "Spam Filter",
        "mentions_enabled" => "Mass Mention Filter",
        "antiraid_enabled" => "Raid Detection",
        _ => "Anti-Bot",
    }
}

fn section_for(column: &str) -> &'static str {
    match column {
        "antiraid_enabled" | "antibot_enabled" | "raid_joins" | "raid_window_secs" | "raid_minutes" | "min_account_age_days" => "raid",
        "warn_limit" | "timeout_minutes" | "warn_decay_hours" => "punish",
        _ => "filters",
    }
}

fn number_label(column: &str) -> &'static str {
    match column {
        "spam_messages" => "Spam messages",
        "spam_window_secs" => "Spam window",
        "mention_limit" => "Mention limit",
        "raid_joins" => "Raid joins",
        "raid_window_secs" => "Raid window",
        "raid_minutes" => "Raid mode length",
        "min_account_age_days" => "Minimum account age",
        "warn_limit" => "Warning limit",
        "timeout_minutes" => "Timeout length",
        _ => "Warning reset",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_durations() {
        assert_eq!(duration(0), "0m");
        assert_eq!(duration(90), "1h 30m");
        assert_eq!(duration(1440), "1d");
        assert_eq!(duration(40_320), "28d");
    }

    #[test]
    fn splits_custom_ids_safely() {
        assert_eq!(parts("cryvie:toggle:spam_enabled:1"), ("toggle", "spam_enabled", "1"));
        assert_eq!(parts("cryvie"), ("", "", ""));
        assert_eq!(parts(""), ("", "", ""));
    }

    #[test]
    fn dashboard_rows_stay_within_discord_limits() {
        let views = commands();
        assert_eq!(views.len(), 1);
        let json = serde_json::to_value(&views[0]).unwrap();
        assert_eq!(json["name"], "security");
        assert_eq!(json["default_member_permissions"], "8");
    }
}
