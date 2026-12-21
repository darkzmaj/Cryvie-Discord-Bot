//! Behavioural tests: every protection driven through the real bot against the fake Discord.
use crate::bot::CryvieBot;
use crate::test_support::{account_aged, user_json, GuildSeed, Harness, BOT_ID};
use serde_json::{json, Value};
use serenity::all::{ChannelType, GuildId, GuildMemberUpdateEvent, Interaction, MessageUpdateEvent, Permissions, User, UserId};

const G: u64 = 1;
const OTHER_GUILD: u64 = 3;
const CH: u64 = 100;
const LOG: u64 = 101;
const OWNER: u64 = 2;
const MEMBER: u64 = 5;
const STAFF: u64 = 6;
const ADMIN: u64 = 7;
const HIGH: u64 = 8;
const TRUSTED: u64 = 9;

async fn setup() -> (Harness, CryvieBot) {
    let h = Harness::start().await;
    let moderation = Permissions::MODERATE_MEMBERS | Permissions::KICK_MEMBERS | Permissions::BAN_MEMBERS | Permissions::MANAGE_MESSAGES;
    h.seed(
        GuildSeed::new(G, "Guild")
            .owner(OWNER)
            .role(20, "Cryvie", 10, moderation | Permissions::VIEW_AUDIT_LOG)
            .role(21, "Moderator", 5, Permissions::MANAGE_MESSAGES)
            .role(22, "Admin", 3, Permissions::ADMINISTRATOR)
            .role(23, "Above Cryvie", 15, Permissions::empty())
            .role(24, "Trusted", 2, Permissions::empty())
            .channel(CH, ChannelType::Text, None)
            .channel(LOG, ChannelType::Text, None)
            .bot(&[20])
            .member(OWNER, &[])
            .member(MEMBER, &[])
            .member(STAFF, &[21])
            .member(ADMIN, &[22])
            .member(HIGH, &[23])
            .member(TRUSTED, &[24]),
    );
    h.seed(GuildSeed::new(OTHER_GUILD, "Other").role(30, "Cryvie", 10, moderation).bot(&[30]).member(MEMBER, &[]));
    let bot = h.bot();
    (h, bot)
}

async fn say(h: &Harness, bot: &CryvieBot, user: u64, content: &str) {
    bot.automod.on_message(&h.message(G, CH, user, content)).await.unwrap();
}

fn deletes(h: &Harness) -> usize {
    h.calls_to("DELETE", "/channels/*/messages/*").len()
}

fn titles(audits: &[Value]) -> Vec<String> {
    audits.iter().map(|a| a["title"].as_str().unwrap_or_default().to_string()).collect()
}

fn field(audit: &Value, name: &str) -> Option<String> {
    audit["fields"].as_array()?.iter().find(|f| f["name"] == name).and_then(|f| f["value"].as_str()).map(String::from)
}

fn set(h: &Harness, bot: &CryvieBot, column: &str, value: i64) {
    h.repo.set_number(&G.to_string(), column, value).unwrap();
    bot.shared.configs.invalidate(GuildId::new(G));
}

fn list(h: &Harness, bot: &CryvieBot, kind: &str, values: &[&str]) {
    h.repo.replace_list(&G.to_string(), kind, &values.iter().map(|v| v.to_string()).collect::<Vec<_>>()).unwrap();
    bot.shared.configs.invalidate(GuildId::new(G));
}

fn toggle(h: &Harness, bot: &CryvieBot, column: &str) {
    h.repo.toggle(&G.to_string(), column).unwrap();
    bot.shared.configs.invalidate(GuildId::new(G));
}

// ---- message protection ----

#[tokio::test]
async fn profanity_is_deleted_warned_by_dm_and_logged() {
    let (h, bot) = setup().await;
    say(&h, &bot, MEMBER, "you are a b1tch").await;
    assert_eq!(deletes(&h), 1);
    let dm = &h.dms()[0]["embeds"][0];
    assert_eq!(dm["title"], "⚠️ Security Warning");
    assert_eq!(dm["color"], 0xe0457b, "Cryvie rose");
    let text = dm["description"].as_str().unwrap();
    assert!(text.contains("**Warnings:** 1/5") && text.contains("Profanity: bitch") && text.contains("**Server:** Guild"), "{text}");
    let audits = h.audits().await;
    assert_eq!(titles(&audits), ["Message Removed"]);
    assert_eq!(field(&audits[0], "Rule").as_deref(), Some("Profanity"));
    assert_eq!(field(&audits[0], "Message").as_deref(), Some("you are a b1tch"));
    assert_eq!(h.repo.warnings("1", "5", 24).unwrap(), 1);
}

#[tokio::test]
async fn clean_messages_are_left_alone() {
    let (h, bot) = setup().await;
    for text in ["hello everyone", "check https://youtube.com/watch?v=1", "a classic assessment", "see <#100>", ""] {
        say(&h, &bot, MEMBER, text).await;
    }
    assert_eq!(deletes(&h), 0);
    assert!(h.audits().await.is_empty());
}

#[tokio::test]
async fn reaching_the_warning_limit_times_the_member_out() {
    let (h, bot) = setup().await;
    set(&h, &bot, "warn_limit", 2);
    set(&h, &bot, "timeout_minutes", 60);
    say(&h, &bot, MEMBER, "shit").await;
    say(&h, &bot, MEMBER, "discord.gg/raid").await;
    let patch = &h.calls_to("PATCH", "/guilds/1/members/5")[0];
    let until: chrono::DateTime<chrono::Utc> = patch.body["communication_disabled_until"].as_str().unwrap().parse().unwrap();
    let minutes = (until - chrono::Utc::now()).num_minutes();
    assert!((58..=60).contains(&minutes), "{minutes}");
    assert_eq!(patch.reason.as_deref(), Some("Cryvie: Reached the warning limit"));
    assert!(h.rest_member(G, MEMBER)["communication_disabled_until"].is_string());
    let dms = h.dms();
    assert_eq!(dms.last().unwrap()["embeds"][0]["title"], "⛔ Timeout Applied");
    assert_eq!(titles(&h.audits().await), ["Message Removed", "Message Removed", "Automatic Timeout Applied"]);
    assert_eq!(h.repo.warnings("1", "5", 24).unwrap(), 0, "warnings reset after the timeout");
}

#[tokio::test]
async fn never_moderates_the_owner_admins_staff_or_exempt_members() {
    let (h, bot) = setup().await;
    list(&h, &bot, "exempt_role", &["24"]);
    for user in [OWNER, ADMIN, STAFF, TRUSTED, BOT_ID] {
        say(&h, &bot, user, "fuck discord.gg/raid").await;
    }
    list(&h, &bot, "exempt_user", &["5"]);
    say(&h, &bot, MEMBER, "fuck").await;
    assert_eq!(deletes(&h), 0);
    assert!(h.dms().is_empty());
}

#[tokio::test]
async fn respects_the_role_hierarchy_and_never_times_out_higher_members() {
    let (h, bot) = setup().await;
    set(&h, &bot, "warn_limit", 1);
    say(&h, &bot, HIGH, "shit").await;
    assert_eq!(deletes(&h), 1, "the message itself is still removed");
    assert!(h.calls_to("PATCH", "/guilds/1/members/*").is_empty());
    let audits = h.audits().await;
    assert_eq!(titles(&audits), ["Message Removed", "Automatic Timeout Failed"]);
    assert!(audits[1]["fields"].to_string().contains("not below Cryvie"));
    assert_eq!(h.repo.warnings("1", "8", 24).unwrap(), 1, "pinned at the limit so the next violation retries");
}

#[tokio::test]
async fn invite_links_are_blocked_including_evasions_and_can_be_turned_off() {
    let (h, bot) = setup().await;
    say(&h, &bot, MEMBER, "join discord . gg / raid").await;
    say(&h, &bot, MEMBER, "https://discord.com/invite/abc").await;
    assert_eq!(deletes(&h), 2);
    toggle(&h, &bot, "invites_enabled");
    say(&h, &bot, MEMBER, "discord.gg/abc").await;
    assert_eq!(deletes(&h), 2);
}

#[tokio::test]
async fn malicious_and_unwanted_links_follow_the_block_and_allow_lists() {
    let (h, bot) = setup().await;
    say(&h, &bot, MEMBER, "https://www.pornhub.com/x").await;
    say(&h, &bot, MEMBER, "free nitro https://discord-nitro.gift/claim").await;
    say(&h, &bot, MEMBER, "https://grabify.link/abc").await;
    assert_eq!(deletes(&h), 3);
    list(&h, &bot, "block_domain", &["bad.example"]);
    say(&h, &bot, MEMBER, "http://cdn.bad.example/file").await;
    assert_eq!(deletes(&h), 4);
    h.repo.set_text("1", "link_mode", Some("allowlist")).unwrap();
    list(&h, &bot, "allow_domain", &["youtube.com"]);
    say(&h, &bot, MEMBER, "https://m.youtube.com/watch").await;
    assert_eq!(deletes(&h), 4, "allowed domain");
    say(&h, &bot, MEMBER, "https://example.org").await;
    assert_eq!(deletes(&h), 5, "anything else is blocked in allowlist mode");
    let reasons: Vec<String> = h.audits().await.iter().map(|a| field(a, "Reason").unwrap_or_default()).collect();
    assert_eq!(reasons[1], "Suspected phishing link: discord-nitro.gift");
    assert_eq!(reasons[4], "Link not on the allow list: example.org");
}

#[tokio::test]
async fn custom_blocked_words_work_even_with_profanity_off() {
    let (h, bot) = setup().await;
    toggle(&h, &bot, "profanity_enabled");
    say(&h, &bot, MEMBER, "shit").await;
    assert_eq!(deletes(&h), 0);
    list(&h, &bot, "word", &["free robux"]);
    say(&h, &bot, MEMBER, "get FREE  r0bux now").await;
    assert_eq!(deletes(&h), 1);
}

#[tokio::test]
async fn mass_mentions_are_removed() {
    let (h, bot) = setup().await;
    say(&h, &bot, MEMBER, "<@11> <@12> <@13> <@&14>").await;
    assert_eq!(deletes(&h), 0, "four is below the default limit of five");
    say(&h, &bot, MEMBER, "<@11> <@12> <@13> <@&14> <@15>").await;
    assert_eq!(deletes(&h), 1);
}

#[tokio::test]
async fn message_floods_and_repeated_messages_are_spam() {
    let (h, bot) = setup().await;
    set(&h, &bot, "spam_messages", 3);
    say(&h, &bot, MEMBER, "one").await;
    say(&h, &bot, MEMBER, "two").await;
    assert_eq!(deletes(&h), 0);
    say(&h, &bot, MEMBER, "three").await;
    assert_eq!(deletes(&h), 1);
    let reason = field(&h.audits().await[0], "Reason").unwrap();
    assert_eq!(reason, "Sending messages too fast (3 in 5s)");

    set(&h, &bot, "spam_messages", 30);
    for _ in 0..4 {
        say(&h, &bot, STAFF + 100, "buy my stuff").await;
    }
    assert_eq!(deletes(&h), 2, "the fourth identical message is spam");
}

#[tokio::test]
async fn a_spam_burst_sends_one_warning_dm_not_one_per_message() {
    let (h, bot) = setup().await;
    set(&h, &bot, "spam_messages", 2);
    set(&h, &bot, "warn_limit", 20);
    for i in 0..8 {
        say(&h, &bot, MEMBER, &format!("message {i}")).await;
    }
    assert_eq!(deletes(&h), 7);
    assert_eq!(h.dms().len(), 1);
}

#[tokio::test]
async fn edited_messages_are_checked_too() {
    let (h, bot) = setup().await;
    let edit: MessageUpdateEvent = serde_json::from_value(json!({
        "id": "555", "channel_id": CH.to_string(), "guild_id": G.to_string(), "author": user_json(MEMBER), "content": "now discord.gg/raid",
    }))
    .unwrap();
    bot.automod.on_message_edit(&edit).await.unwrap();
    assert_eq!(h.calls_to("DELETE", "/channels/100/messages/555").len(), 1);
}

#[tokio::test]
async fn ignored_channels_bots_and_webhooks_are_skipped() {
    let (h, bot) = setup().await;
    let mut other_bot = h.message(G, CH, 77, "fuck");
    other_bot.author.bot = true;
    bot.automod.on_message(&other_bot).await.unwrap();
    let mut webhook = h.message(G, CH, 78, "fuck");
    webhook.webhook_id = Some(1.into());
    bot.automod.on_message(&webhook).await.unwrap();
    list(&h, &bot, "ignored_channel", &["100"]);
    say(&h, &bot, MEMBER, "fuck").await;
    assert_eq!(deletes(&h), 0);
}

#[tokio::test]
async fn hostile_messages_never_panic() {
    let (h, bot) = setup().await;
    set(&h, &bot, "spam_messages", 30);
    for content in ["\u{0}".repeat(4000), "𝔣".repeat(4000), "<@".repeat(2000), "https://".repeat(500), "a\u{0301}".repeat(2000), "\u{FEFF}".repeat(4000)] {
        say(&h, &bot, MEMBER + 1000, &content).await;
    }
}

#[tokio::test]
async fn a_failed_delete_does_not_warn() {
    let (h, bot) = setup().await;
    h.on("DELETE", "/channels/*/messages/*", 403, json!({"code": 50013, "message": "Missing Permissions"}));
    say(&h, &bot, MEMBER, "fuck").await;
    assert!(h.dms().is_empty());
    assert_eq!(h.repo.warnings("1", "5", 24).unwrap(), 0);
}

#[tokio::test]
async fn security_events_reach_the_server_log_channel_with_a_rate_cap() {
    let (h, bot) = setup().await;
    h.repo.set_text("1", "log_channel_id", Some(&LOG.to_string())).unwrap();
    bot.shared.configs.invalidate(GuildId::new(G));
    set(&h, &bot, "spam_messages", 30);
    set(&h, &bot, "warn_limit", 20);
    for i in 0..25 {
        say(&h, &bot, 1000 + i, "fuck").await;
    }
    let posts = h.calls_to("POST", "/channels/101/messages");
    assert_eq!(posts.len(), 20, "at most 20 per minute per server");
    assert_eq!(posts[0].body["embeds"][0]["title"], "Message Removed");
    assert_eq!(posts[0].body["allowed_mentions"], json!({"parse": []}));
    assert_eq!(h.audits().await.len(), 25, "the global audit log still gets everything");
}

#[tokio::test]
async fn servers_are_isolated() {
    let (h, bot) = setup().await;
    toggle(&h, &bot, "profanity_enabled");
    say(&h, &bot, MEMBER, "fuck").await;
    assert_eq!(deletes(&h), 0);
    bot.automod.on_message(&h.message(OTHER_GUILD, 300, MEMBER, "fuck")).await.unwrap();
    assert_eq!(deletes(&h), 1, "guild 3 keeps its own default (on)");
    assert_eq!(h.repo.warnings("3", "5", 24).unwrap(), 1);
    assert_eq!(h.repo.warnings("1", "5", 24).unwrap(), 0);
}

// ---- join protection ----

#[tokio::test]
async fn a_join_flood_starts_raid_mode_and_removes_the_raiders() {
    let (h, bot) = setup().await;
    set(&h, &bot, "raid_joins", 3);
    let raiders: Vec<u64> = (0..3).map(|n| account_aged(400, n)).collect();
    for id in &raiders {
        bot.raid.on_member_add(&h.join(G, *id, false)).await.unwrap();
    }
    for id in &raiders {
        assert!(!h.is_member(G, *id), "raider {id} removed");
    }
    assert!(h.repo.settings("1").unwrap().raid_until.is_some(), "raid mode persisted");
    let late = account_aged(400, 9);
    bot.raid.on_member_add(&h.join(G, late, false)).await.unwrap();
    assert!(!h.is_member(G, late), "joins during raid mode are removed");
    let audits = h.audits().await;
    assert_eq!(audits.iter().filter(|a| a["title"] == "Raid Detected").count(), 1);
    assert_eq!(audits.iter().filter(|a| a["title"] == "Raid Member Removed").count(), 4);
    assert!(h.dms().iter().all(|d| d["embeds"][0]["description"].as_str().unwrap().contains("raid protection")));
}

#[tokio::test]
async fn raid_mode_can_ban_and_spares_exempt_members() {
    let (h, bot) = setup().await;
    h.repo.set_text("1", "raid_action", Some("ban")).unwrap();
    list(&h, &bot, "exempt_user", &["4242"]);
    bot.raid.set_raid_mode(GuildId::new(G), true, None).await.unwrap();
    bot.raid.on_member_add(&h.join(G, 4242, false)).await.unwrap();
    assert!(h.is_member(G, 4242));
    bot.raid.on_member_add(&h.join(G, 4343, false)).await.unwrap();
    assert_eq!(h.calls_to("PUT", "/guilds/1/bans/4343").len(), 1);
}

#[tokio::test]
async fn expired_raid_mode_ends_on_the_next_join() {
    let (h, bot) = setup().await;
    h.repo.set_text("1", "raid_until", Some("2000-01-01T00:00:00.000Z")).unwrap();
    bot.raid.on_member_add(&h.join(G, 4444, false)).await.unwrap();
    assert!(h.is_member(G, 4444));
    assert_eq!(h.repo.settings("1").unwrap().raid_until, None);
    assert_eq!(titles(&h.audits().await), ["Raid Mode Ended"]);
}

#[tokio::test]
async fn joins_below_the_threshold_are_not_a_raid() {
    let (h, bot) = setup().await;
    for n in 0..9 {
        bot.raid.on_member_add(&h.join(G, account_aged(400, n), false)).await.unwrap();
    }
    assert!(h.calls_to("DELETE", "/guilds/1/members/*").is_empty());
    assert_eq!(bot.raid.raid_until(GuildId::new(G)).unwrap(), None);
}

#[tokio::test]
async fn accounts_younger_than_the_minimum_age_are_kicked() {
    let (h, bot) = setup().await;
    set(&h, &bot, "min_account_age_days", 7);
    let (young, old) = (account_aged(1, 1), account_aged(30, 2));
    bot.raid.on_member_add(&h.join(G, young, false)).await.unwrap();
    bot.raid.on_member_add(&h.join(G, old, false)).await.unwrap();
    assert!(!h.is_member(G, young));
    assert!(h.is_member(G, old));
    assert_eq!(h.calls_to("DELETE", &format!("/guilds/1/members/{young}"))[0].reason.as_deref(), Some("Cryvie: Account is younger than 7 days"));
}

#[tokio::test]
async fn unapproved_bots_are_kicked_while_anti_bot_is_on() {
    let (h, bot) = setup().await;
    bot.raid.on_member_add(&h.join(G, 600, true)).await.unwrap();
    assert!(h.is_member(G, 600), "anti-bot is off by default");
    toggle(&h, &bot, "antibot_enabled");
    list(&h, &bot, "allowed_bot", &["601"]);
    bot.raid.on_member_add(&h.join(G, 601, true)).await.unwrap();
    bot.raid.on_member_add(&h.join(G, 602, true)).await.unwrap();
    assert!(h.is_member(G, 601));
    assert!(!h.is_member(G, 602));
    assert_eq!(titles(&h.audits().await), ["Bot Removed"]);
}

// ---- staff moderation logging ----

fn audit_entries(action: u8, target: u64, executor: u64, reason: &str, timeout: bool) -> Value {
    let changes = if timeout { json!([{"key": "communication_disabled_until", "new_value": "2099-01-01T00:00:00.000Z"}]) } else { Value::Null };
    json!({
        "audit_log_entries": [{"id": account_aged(0, 1).to_string(), "target_id": target.to_string(), "user_id": executor.to_string(),
            "action_type": action, "reason": reason, "changes": changes}],
        "auto_moderation_rules": [], "application_commands": [], "guild_scheduled_events": [], "integrations": [], "threads": [],
        "users": [], "webhooks": [],
    })
}

fn member_update(user: u64, until: Option<&str>) -> GuildMemberUpdateEvent {
    serde_json::from_value(json!({
        "guild_id": G.to_string(), "roles": [], "user": user_json(user), "joined_at": "2026-01-01T00:00:00.000Z", "nick": null,
        "premium_since": null, "deaf": false, "mute": false, "pending": false, "avatar": null, "banner": null,
        "communication_disabled_until": until, "flags": 0,
    }))
    .unwrap()
}

#[tokio::test]
async fn staff_timeouts_are_logged_with_staff_and_reason_and_the_member_is_told() {
    let (h, bot) = setup().await;
    h.on("GET", "/guilds/1/audit-logs", 200, audit_entries(24, MEMBER, STAFF, "calm down", true));
    let old = h.member(G, MEMBER);
    bot.mod_events.on_member_update(Some(&old), &member_update(MEMBER, Some("2099-01-01T00:00:00.000Z"))).await;
    let audits = h.audits().await;
    assert_eq!(titles(&audits), ["Member Timeout Applied"]);
    assert_eq!(field(&audits[0], "Reason").as_deref(), Some("calm down"));
    assert_eq!(field(&audits[0], "Staff").as_deref(), Some("user6 (6)"));
    assert_eq!(h.dms()[0]["embeds"][0]["title"], "⛔ Timeout Applied");

    let mut timed_out = old.clone();
    timed_out.communication_disabled_until = Some("2099-01-01T00:00:00.000Z".parse().unwrap());
    h.on("GET", "/guilds/1/audit-logs", 200, json!({"audit_log_entries": [], "users": [], "webhooks": [], "integrations": [], "threads": [], "application_commands": [], "auto_moderation_rules": [], "guild_scheduled_events": []}));
    bot.mod_events.on_member_update(Some(&timed_out), &member_update(MEMBER, None)).await;
    let audits = h.audits().await;
    assert_eq!(audits[1]["title"], "Member Timeout Released");
    assert_eq!(field(&audits[1], "Automatic").as_deref(), Some("Yes"));
}

#[tokio::test]
async fn cryvies_own_timeouts_are_not_logged_twice() {
    let (h, bot) = setup().await;
    set(&h, &bot, "warn_limit", 1);
    say(&h, &bot, MEMBER, "fuck").await;
    let old = h.member(G, MEMBER);
    bot.mod_events.on_member_update(Some(&old), &member_update(MEMBER, Some("2099-01-01T00:00:00.000Z"))).await;
    assert_eq!(titles(&h.audits().await), ["Message Removed", "Automatic Timeout Applied"]);
}

#[tokio::test]
async fn a_staff_ban_right_after_cryvies_timeout_is_still_logged() {
    let (h, bot) = setup().await;
    set(&h, &bot, "warn_limit", 1);
    say(&h, &bot, MEMBER, "fuck").await;
    let user: User = serde_json::from_value(user_json(MEMBER)).unwrap();
    h.on("GET", "/guilds/1/audit-logs", 200, audit_entries(22, MEMBER, STAFF, "raiding", false));
    bot.mod_events.on_ban_add(GuildId::new(G), &user).await;
    assert_eq!(titles(&h.audits().await), ["Message Removed", "Automatic Timeout Applied", "Member Banned"]);
}

#[tokio::test]
async fn unrelated_member_updates_are_ignored() {
    let (h, bot) = setup().await;
    bot.mod_events.on_member_update(None, &member_update(MEMBER, Some("2099-01-01T00:00:00.000Z"))).await;
    bot.mod_events.on_member_update(Some(&h.member(G, MEMBER)), &member_update(MEMBER, None)).await;
    assert!(h.audits().await.is_empty());
}

#[tokio::test]
async fn bans_unbans_and_kicks_are_logged_from_the_audit_log() {
    let (h, bot) = setup().await;
    let user: User = serde_json::from_value(user_json(MEMBER)).unwrap();
    h.on("GET", "/guilds/1/audit-logs", 200, audit_entries(22, MEMBER, STAFF, "raiding", false));
    bot.mod_events.on_ban_add(GuildId::new(G), &user).await;
    h.on("GET", "/guilds/1/audit-logs", 200, audit_entries(23, MEMBER, STAFF, "appeal", false));
    bot.mod_events.on_ban_remove(GuildId::new(G), &user).await;
    h.on("GET", "/guilds/1/audit-logs", 200, audit_entries(20, MEMBER, STAFF, "rules", false));
    bot.mod_events.on_member_remove(GuildId::new(G), &user).await;
    let audits = h.audits().await;
    assert_eq!(titles(&audits), ["Member Banned", "Member Unbanned", "Member Kicked"]);
    assert_eq!(field(&audits[0], "Reason").as_deref(), Some("raiding"));
    assert_eq!(field(&audits[2], "Staff").as_deref(), Some("user6 (6)"));
    let dm_titles: Vec<Value> = h.dms().iter().map(|d| d["embeds"][0]["title"].clone()).collect();
    assert_eq!(dm_titles, [json!("⛔ You Have Been Banned"), json!("⛔ You Have Been Kicked")]);
}

#[tokio::test]
async fn a_voluntary_leave_is_not_a_kick() {
    let (h, bot) = setup().await;
    let user: User = serde_json::from_value(user_json(MEMBER)).unwrap();
    bot.mod_events.on_member_remove(GuildId::new(G), &user).await;
    assert!(h.audits().await.is_empty());
    assert!(h.dms().is_empty());
}

// ---- dashboard ----

async fn click(h: &Harness, bot: &CryvieBot, user: u64, custom_id: &str) -> Value {
    bot.on_interaction(&Interaction::Component(h.button(G, user, custom_id))).await;
    h.replies().last().cloned().unwrap()
}

#[tokio::test]
async fn the_dashboard_opens_only_for_administrators() {
    let (h, bot) = setup().await;
    bot.on_interaction(&Interaction::Command(h.command(G, STAFF, "security", json!([])))).await;
    assert_eq!(h.replies()[0]["data"]["content"], "You need Discord Administrator permission to use Cryvie Security.");
    bot.on_interaction(&Interaction::Command(h.command(G, ADMIN, "security", json!([])))).await;
    let reply = &h.replies()[1];
    assert_eq!(reply["data"]["flags"], 64, "ephemeral");
    assert_eq!(reply["data"]["embeds"][0]["title"], "🛡️ Cryvie Security");
    assert_eq!(reply["data"]["embeds"][0]["color"], 0xe0457b);
    assert!(reply["data"]["embeds"][0]["description"].as_str().unwrap().contains("Managing **Guild**"));
}

#[tokio::test]
async fn every_control_rechecks_administrator_and_its_server() {
    let (h, bot) = setup().await;
    let reply = click(&h, &bot, MEMBER, "cryvie:toggle:profanity_enabled:1").await;
    assert_eq!(reply["data"]["content"], "You need Discord Administrator permission to use Cryvie Security.");
    let reply = click(&h, &bot, ADMIN, "cryvie:toggle:profanity_enabled:3").await;
    assert_eq!(reply["data"]["content"], "That control belongs to a different server.");
    let modal = h.modal(G, MEMBER, "cryvie:modal:punish:1", &[("warn_limit", "1"), ("timeout_minutes", "1"), ("warn_decay_hours", "1")]);
    bot.on_interaction(&Interaction::Modal(modal)).await;
    assert_eq!(h.replies().last().unwrap()["data"]["content"], "You need Discord Administrator permission to use Cryvie Security.");
    assert!(h.repo.settings("1").unwrap().profanity_enabled);
    assert!(h.repo.settings("3").unwrap().profanity_enabled);
    assert_eq!(h.repo.settings("1").unwrap().warn_limit, 5);
}

#[tokio::test]
async fn toggles_update_settings_and_are_audited() {
    let (h, bot) = setup().await;
    let reply = click(&h, &bot, ADMIN, "cryvie:toggle:profanity_enabled:1").await;
    assert_eq!(reply["type"], 7, "updates the dashboard in place");
    assert!(!h.repo.settings("1").unwrap().profanity_enabled);
    say(&h, &bot, MEMBER, "fuck").await;
    assert_eq!(deletes(&h), 0, "the cached config was refreshed");
    let audits = h.audits().await;
    assert_eq!(audits[0]["title"], "Profanity Filter Disabled");
    assert_eq!(field(&audits[0], "Executor").as_deref(), Some("user7\nID: 7"));
    click(&h, &bot, ADMIN, "cryvie:toggle:guild_id:1").await;
    click(&h, &bot, ADMIN, "cryvie:linkmode:switch:1").await;
    assert_eq!(h.repo.settings("1").unwrap().link_mode, "allowlist");
}

#[tokio::test]
async fn forms_validate_every_number_and_save_all_or_nothing() {
    let (h, bot) = setup().await;
    let bad = h.modal(G, ADMIN, "cryvie:modal:punish:1", &[("warn_limit", "3"), ("timeout_minutes", "99999999"), ("warn_decay_hours", "2")]);
    bot.on_interaction(&Interaction::Modal(bad)).await;
    assert!(h.replies()[0]["data"]["content"].as_str().unwrap().starts_with("🔴 Timeout length must be a whole number from 1 to 40320"));
    assert_eq!(h.repo.settings("1").unwrap().warn_limit, 5, "nothing saved");
    let good = h.modal(G, ADMIN, "cryvie:modal:punish:1", &[("warn_limit", "3"), ("timeout_minutes", "30"), ("warn_decay_hours", "2")]);
    bot.on_interaction(&Interaction::Modal(good)).await;
    let s = h.repo.settings("1").unwrap();
    assert_eq!((s.warn_limit, s.timeout_minutes, s.warn_decay_hours), (3, 30, 2));
    assert_eq!(h.replies()[1]["data"]["content"], "🟢 Saved.");
}

#[tokio::test]
async fn domain_and_word_lists_are_validated_before_saving() {
    let (h, bot) = setup().await;
    let bad = h.modal(G, ADMIN, "cryvie:modal:block:1", &[("entries", "evil.com\nnot a domain")]);
    bot.on_interaction(&Interaction::Modal(bad)).await;
    assert!(h.repo.list("1", "block_domain").unwrap().is_empty());
    let good = h.modal(G, ADMIN, "cryvie:modal:block:1", &[("entries", "https://Evil.com/x, *.scam.net")]);
    bot.on_interaction(&Interaction::Modal(good)).await;
    assert_eq!(h.repo.list("1", "block_domain").unwrap(), ["evil.com", "scam.net"]);
    let words = h.modal(G, ADMIN, "cryvie:modal:words:1", &[("entries", "Free Robux\nscam")]);
    bot.on_interaction(&Interaction::Modal(words)).await;
    say(&h, &bot, MEMBER, "free robux!!").await;
    assert_eq!(deletes(&h), 1);
}

#[tokio::test]
async fn pickers_set_exemptions_and_the_log_channel() {
    let (h, bot) = setup().await;
    bot.on_interaction(&Interaction::Component(h.select(G, ADMIN, "cryvie:select:exempt_role:1", 6, &["24"]))).await;
    assert_eq!(h.repo.list("1", "exempt_role").unwrap(), ["24"]);
    bot.on_interaction(&Interaction::Component(h.select(G, ADMIN, "cryvie:select:log_channel:1", 8, &["101"]))).await;
    assert_eq!(h.repo.settings("1").unwrap().log_channel_id.as_deref(), Some("101"));
    let confirmation = &h.calls_to("POST", "/channels/101/messages")[0];
    assert!(confirmation.body["embeds"][0]["description"].as_str().unwrap().contains("Set by <@7>"));

    h.on("POST", "/channels/102/messages", 403, json!({"code": 50001, "message": "Missing Access"}));
    bot.on_interaction(&Interaction::Component(h.select(G, ADMIN, "cryvie:select:log_channel:1", 8, &["102"]))).await;
    assert_eq!(h.repo.settings("1").unwrap().log_channel_id.as_deref(), Some("101"), "an unusable channel is not saved");
    assert!(h.replies().last().unwrap()["data"]["content"].as_str().unwrap().starts_with("🔴 Cryvie cannot post in <#102>"));
}

#[tokio::test]
async fn raid_mode_can_be_started_and_ended_from_the_dashboard() {
    let (h, bot) = setup().await;
    click(&h, &bot, ADMIN, "cryvie:raidmode:start:1").await;
    assert!(bot.raid.raid_until(GuildId::new(G)).unwrap().is_some());
    bot.raid.on_member_add(&h.join(G, 4545, false)).await.unwrap();
    assert!(!h.is_member(G, 4545));
    click(&h, &bot, ADMIN, "cryvie:raidmode:end:1").await;
    assert!(bot.raid.raid_until(GuildId::new(G)).unwrap().is_none());
    bot.raid.on_member_add(&h.join(G, 4646, false)).await.unwrap();
    assert!(h.is_member(G, 4646));
    let titles = titles(&h.audits().await);
    assert_eq!(titles.first().map(String::as_str), Some("Raid Mode Started"));
    assert!(titles.contains(&"Raid Mode Ended".to_string()));
}

#[tokio::test]
async fn warnings_can_be_looked_up_and_cleared() {
    let (h, bot) = setup().await;
    say(&h, &bot, MEMBER, "fuck").await;
    bot.on_interaction(&Interaction::Component(h.select(G, ADMIN, "cryvie:select:warn_user:1", 5, &["5"]))).await;
    assert!(h.replies()[0]["data"]["embeds"][0]["description"].as_str().unwrap().contains("**1/5**"));
    click(&h, &bot, ADMIN, "cryvie:warnclear:5:1").await;
    assert_eq!(h.repo.warnings("1", "5", 24).unwrap(), 0);
    assert_eq!(UserId::new(MEMBER).get(), 5);
}

// ---- gateway wiring ----

#[tokio::test]
async fn gateway_events_reach_the_protections() {
    use serenity::all::EventHandler;
    let (h, bot) = setup().await;
    let slot = std::sync::Arc::new(std::sync::OnceLock::new());
    let _ = slot.set(std::sync::Arc::new(bot));
    let handler = crate::bot::Handler { bot: slot };
    handler.message(h.ctx(), h.message(G, CH, MEMBER, "discord.gg/raid")).await;
    assert_eq!(deletes(&h), 1);
    let young = account_aged(0, 7);
    h.repo.set_number("1", "min_account_age_days", 3).unwrap();
    slot_invalidate(&handler);
    handler.guild_member_addition(h.ctx(), h.join(G, young, false)).await;
    assert!(!h.is_member(G, young));
    handler.interaction_create(h.ctx(), Interaction::Component(h.button(G, ADMIN, "cryvie:nav:raid:1"))).await;
    assert_eq!(h.replies()[0]["data"]["embeds"][0]["title"], "Anti-Raid");
}

fn slot_invalidate(handler: &crate::bot::Handler) {
    handler.bot.get().unwrap().shared.configs.invalidate(GuildId::new(G));
}
