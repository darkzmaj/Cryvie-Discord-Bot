use serenity::cache::Cache;
use serenity::http::Http;
use std::sync::Arc;

/// Shared Discord handle for services and background tasks.
#[derive(Clone)]
pub struct Discord {
    pub http: Arc<Http>,
    pub cache: Arc<Cache>,
}

/// Cryvie's default embed colour (rose, next to Gaia purple and Kori ice blue). Status colours
/// (success/warning/danger) stay semantic.
pub const CRYVIE_ROSE: u32 = 0xe0457b;
pub const DANGER: u32 = 0xed4245;
