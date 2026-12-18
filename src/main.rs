// serenity::Error is large by design; every Discord call returns it.
#![allow(clippy::result_large_err)]

mod bot;
mod config;
mod db;
mod discord;
mod logger;
mod services;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod behaviour_tests;

use bot::{CryvieBot, Handler};
use db::repositories::CryvieRepository;
use services::protection::event;
use std::sync::{Arc, OnceLock};

#[tokio::main]
async fn main() {
    let config = config::Config::from_env();
    if let Err(error) = run(config).await {
        logger::error("Cryvie failed to start", ctx! {"error" => error.to_string()});
        std::process::exit(1);
    }
}

async fn sigterm() {
    #[cfg(unix)]
    {
        if let Ok(mut signal) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            signal.recv().await;
            return;
        }
    }
    std::future::pending::<()>().await
}

async fn run(config: config::Config) -> anyhow::Result<()> {
    config.require()?;
    let repo = Arc::new(CryvieRepository::new(db::create_database(&config.database_path)?));
    let slot = Arc::new(OnceLock::new());
    let mut client = serenity::Client::builder(&config.token, bot::intents()).event_handler(Handler { bot: slot.clone() }).await?;
    let discord = discord::Discord { http: client.http.clone(), cache: client.cache.clone() };
    let bot = Arc::new(CryvieBot::new(repo, &config, discord));
    let _ = slot.set(bot.clone());
    let shards = client.shard_manager.clone();
    let mut gateway = tokio::spawn(async move { client.start().await });

    let signal = tokio::select! {
        result = &mut gateway => {
            result??;
            anyhow::bail!("Discord gateway stopped unexpectedly.");
        }
        _ = tokio::signal::ctrl_c() => "SIGINT",
        _ = sigterm() => "SIGTERM",
    };
    logger::info("Cryvie shutting down", ctx! {"signal" => signal});
    let mut stopping = event("Cryvie Shutting Down", "Bot", "warning");
    stopping.priority = "critical".into();
    stopping.details = vec![("Signal".into(), signal.into())];
    bot.audit.record(stopping);
    let flush = std::time::Duration::from_millis(2_000);
    tokio::join!(bot.audit.shutdown(flush), bot.member_log.shutdown(flush));
    shards.shutdown_all().await;
    // The SQLite connection closes with the process; WAL keeps it crash-safe.
    Ok(())
}
