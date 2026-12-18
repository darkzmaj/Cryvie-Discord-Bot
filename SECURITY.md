# Security Policy

## Supported versions

Only the latest release of Cryvie receives security fixes.

## Reporting a vulnerability

Please **do not open a public issue** for security problems, including ways to get past a filter or the raid protection. Report them privately through
[GitHub Security Advisories](https://github.com/darkzmaj/Cryvie-Discord-Bot/security/advisories/new).
Include the affected version, steps to reproduce and the impact you expect. You should get a reply
within a few days; once a fix is released the advisory is published with credit, unless you prefer
otherwise.

## Operator checklist

- Keep `DISCORD_TOKEN` out of git. `.env` is ignored. If a token leaks, reset it in the Discord Developer Portal immediately.
- Turn off **Public Bot** in the Developer Portal unless you want anyone to be able to add your instance.
- Grant Cryvie only the permissions listed in the README. It never needs Administrator.
- Keep Cryvie's role above the members it should moderate and below your staff roles.
- The global `LOG_WEBHOOK_URL` receives removed message content from every server your instance is in. Point it only at a private staff channel.
- Update regularly (`docker compose pull && docker compose up -d`).
