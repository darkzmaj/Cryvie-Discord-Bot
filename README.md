# Cryvie

[![CI](https://github.com/darkzmaj/Cryvie-Discord-Bot/actions/workflows/ci.yml/badge.svg)](https://github.com/darkzmaj/Cryvie-Discord-Bot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Cryvie is a multi-server Discord security bot from the Girl Power family, alongside Gaia and Kori. It protects servers from raids, spam, scam and phishing links, unwanted invites, bad words and mass mentions. Every server has its own settings, and everything is configured from one ephemeral `/security` dashboard.

Cryvie is written in Rust (serenity, rusqlite, tokio) and follows Gaia's layout: `src/services/` for the protections, `db/migrations/*.sql` for the schema and `vendor/serenity` for the patched serenity 0.12.5.

## What it protects against

| Threat | What Cryvie does |
| --- | --- |
| Profanity | Built-in word list. Catches leetspeak (`sh1t`, `$hit`), stretched letters (`fuuuck`), spaced letters (`f u c k`), look-alike Unicode, zalgo and invisible characters. It matches whole words only, so `class` and `Scunthorpe` pass. |
| Blocked words | Your own words and phrases (for example `free robux`), checked the same way. They apply even with the profanity filter off. |
| Invite links | `discord.gg`, `discord.com/invite`, `discordapp.com/invite`, `dsc.gg` and similar, including `discord . gg / x` and `discord[.]gg` evasions. |
| Malicious links | Discord, Nitro and Steam phishing look-alikes (`dlscord.com`, `discord-nitro.gift`, `steamcommunlty.com`), IP grabbers (`grabify.link`, `iplogger.org`, …), adult sites, and your own block list. In **allowlist mode** every link is blocked except the domains you allow. |
| Spam | Too many messages in a short window, and the same message sent repeatedly, including across channels. |
| Mass mentions | Messages that mention too many members or roles, or that actually ping @everyone/@here. |
| Edited messages | Edits get the content checks too, so a clean message cannot be edited into a scam. |
| Raids | A join flood (default: 10 joins in 10 seconds) starts **raid mode**. Everyone who joined in the flood, and anyone joining while it lasts, is kicked or banned (your choice) after a DM explaining why. Raid mode ends on its own after the configured time. Administrators can also start or end it by hand. |
| New accounts | Optionally kicks accounts younger than a minimum age. |
| Bots | Optionally kicks any bot that joins unless an administrator has approved it. |

Each removed message counts as one **warning**, and Cryvie sends the member a DM saying why. At the warning limit (default 5), Cryvie times the member out (default 24 hours). Warnings reset after a quiet period (default 24 hours) and survive restarts. A burst of spam sends one DM, not one per message.

Cryvie also logs moderation done by staff: timeouts applied and removed, bans, unbans and kicks. Each log names the staff member and reason from Discord's audit log, and the member gets a DM. Cryvie's own actions are not logged twice.

## Who Cryvie never touches

The server owner, Discord Administrators, and staff are never moderated. Staff means anyone with Manage Server, Manage Messages, Timeout Members, Kick Members or Ban Members. Exempt roles, exempt members and ignored channels can be added on the dashboard. Cryvie also respects the role hierarchy: it never acts on a member whose highest role is not below its own. A failed timeout is logged with the reason, and the member stays at the warning limit so the next violation tries again.

## Dashboard

`/security` (Administrators only) opens an ephemeral dashboard with these sections:

- **Filters** – turn each filter on or off, and set the spam and mention limits.
- **Links** – blocklist or allowlist mode, plus the allowed and blocked domain lists.
- **Blocked Words** – your own words and phrases.
- **Anti-Raid** – raid detection, raid action (kick or ban), start or end raid mode, minimum account age, Anti-Bot and approved bots.
- **Exemptions** – exempt roles, members and ignored channels, chosen with native Discord pickers.
- **Punishment** – warning limit, timeout length and how long until warnings reset.
- **Logs** – the server's own security log channel. Cryvie posts a confirmation there first and refuses a channel it cannot write in.
- **Warnings** – look up a member's warnings and clear them.

Every button, picker and form checks again that you are an Administrator, and that the control belongs to the server it is used in. Every change is logged.

## Discord setup

1. In the [Developer Portal](https://discord.com/developers/applications), under **Bot**, turn on the **Server Members Intent** and the **Message Content Intent**. Cryvie also uses the non-privileged Guilds, Guild Messages and Guild Moderation intents.
2. Invite Cryvie with the `bot` and `applications.commands` scopes and these permissions:

| Permission | Why |
| --- | --- |
| View Channels, Send Messages, Embed Links | Read messages, post to the log channel |
| Manage Messages | Delete rule-breaking messages |
| Timeout Members | Automatic timeouts at the warning limit |
| Kick Members | Raid mode, new-account and Anti-Bot removals |
| Ban Members | Raid mode when set to ban |
| View Audit Log | Name the staff member and reason in moderation logs |

   The permissions integer is `1099511655558`. Cryvie does not need Administrator.
3. Drag Cryvie's role **above** the roles of the members it should moderate. Discord does not let a bot time out or kick anyone whose highest role is at or above its own.

## Run

```bash
cp .env.example .env   # set DISCORD_TOKEN
cargo run --release
```

With Docker or Coolify, use `docker compose up -d`. It pulls the prebuilt multi-arch image `ghcr.io/darkzmaj/cryvie-discord-bot`, which is published for every `v*` tag; `docker compose build` builds from source instead. The container runs as a non-root user on a read-only filesystem, with all capabilities dropped, and process and memory limits. The database lives in the `cryvie-data` volume.

| Variable | Purpose |
| --- | --- |
| `DISCORD_TOKEN` | Bot token (required) |
| `APPLICATION_ID` | Optional check that the token belongs to this application |
| `DATABASE_PATH` | SQLite file, default `./data/cryvie.sqlite` |
| `LOG_WEBHOOK_URL`, `LOG_GUILD`, `LOG_GUILD_CHANNEL` | Global staff/audit log webhook for every server. Cryvie verifies that the webhook really points at that server and channel before using it. |
| `MEMBER_LOG_WEBHOOK_URL`, `MEMBER_LOG_CHANNEL` | Global join/leave log, with account age on joins |

## Operations

- Logs are structured JSON on stdout. Tokens and webhook URLs are redacted, and `Config` never prints secrets.
- All rate and spam trackers in memory expire their entries and are capped. A flood of distinct users cannot grow memory without bound.
- Each server's log channel gets at most 20 events per minute. The global audit log queue holds at most 100 events, and low-priority events are dropped first.
- Message checks only read the first 8,000 characters and never panic on hostile input. Tests cover zalgo, control characters, huge mention floods and broken URLs.
- Run `cargo clippy --all-targets -- -D warnings` and `cargo test` before deploying. CI runs both and builds the Docker image. `cargo test live_log_delivery -- --ignored --nocapture` posts one test event to the webhooks configured in `.env`.

## Contributing

The hosted Cryvie bot runs only in KORI Network servers; anyone can self-host their own instance from this code. Pull requests are welcome. Every pull request needs the CI checks and a maintainer's approval before merge. See [CONTRIBUTING.md](CONTRIBUTING.md) and, for security problems, [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
