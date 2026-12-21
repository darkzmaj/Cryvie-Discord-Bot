//! Pure message checks: no I/O, no panics on any input, and bounded work per message.
use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;
use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;

/// Longest prefix of a message that is scanned (Discord allows 4000 characters; edits and embeds stay below this).
pub const MAX_SCAN_CHARS: usize = 8_000;

/// Milk Security's profanity list, kept as Cryvie's built-in filter.
pub const BUILTIN_PROFANITY: &[&str] =
    &["fuck", "shit", "bitch", "cunt", "asshole", "porn", "sex", "whore", "slut", "dick", "piss", "masturbate", "bastard", "damn"];

/// Always blocked while the link filter is on: Milk Security's adult domains plus well-known IP grabbers.
pub const BUILTIN_BLOCKED_DOMAINS: &[&str] = &[
    "pornhub.com", "xvideos.com", "redtube.com", "youporn.com", "xnxx.com", "onlyfans.com", "fansly.com",
    "grabify.link", "iplogger.org", "iplogger.com", "iplogger.ru", "2no.co", "yip.su", "blasze.com",
];

const OFFICIAL_DOMAINS: &[&str] = &[
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discord.gift", "discord.new",
    "discord.dev", "discord.co", "discordstatus.com", "discord.design", "discord.store", "discordmerch.com",
    "steamcommunity.com", "steampowered.com", "steamstatic.com", "steamgames.com", "steamchina.com",
    "steamusercontent.com", "steamserver.net", "steam.tv", "s.team", "steamdeck.com",
];
const BRANDS: &[&str] = &["discord", "steam", "nitro"];
const TYPOSQUAT_TARGETS: &[&str] = &["discord", "steamcommunity", "steampowered"];
const BAIT: &[&str] = &["nitro", "gift", "free", "promo", "airdrop", "claim", "drop", "give", "reward", "boost", "event", "verify", "login"];
const SUFFIXES: &[&str] = &["s", "es", "ed", "er", "ers", "ing", "in", "y", "ty", "ies"];

static INVITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:discord(?:app)?\.com/invite|discord\.(?:gg|io|me|li|link)|dsc\.gg|invite\.gg)/([a-z0-9-]{2,32})").unwrap()
});
static URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:https?://|www\.)[^\s<>\x22'`|\])]+").unwrap());
static MENTION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<@[!&]?(\d{1,20})>").unwrap());
static DOMAIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$").unwrap());

fn is_invisible(c: char) -> bool {
    matches!(c, '\u{00AD}' | '\u{034F}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}')
}

fn homoglyph(c: char) -> char {
    match c {
        'а' | 'α' => 'a',
        'е' | 'ε' => 'e',
        'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'с' | 'ϲ' => 'c',
        'х' | 'χ' => 'x',
        'у' => 'y',
        'і' | 'ι' => 'i',
        'ј' => 'j',
        'ѕ' => 's',
        'ԁ' => 'd',
        'ɡ' => 'g',
        'ν' => 'v',
        'κ' => 'k',
        'т' | 'τ' => 't',
        'н' => 'h',
        'м' => 'm',
        'в' => 'b',
        _ => c,
    }
}

fn leet(c: char) -> char {
    match c {
        '0' => 'o',
        '1' | '!' | '|' => 'i',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' => 't',
        '8' => 'b',
        _ => c,
    }
}

/// Lowercase, compatibility-normalized text without invisible characters, combining marks (zalgo) or
/// common Cyrillic/Greek lookalikes, truncated to [`MAX_SCAN_CHARS`].
pub fn normalize(text: &str) -> String {
    text.chars()
        .take(MAX_SCAN_CHARS)
        .collect::<String>()
        .nfkd()
        .filter(|c| !is_combining_mark(*c) && !is_invisible(*c))
        .flat_map(char::to_lowercase)
        .map(homoglyph)
        .collect()
}

fn collapse(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut last = None;
    for c in token.chars() {
        if last != Some(c) {
            out.push(c);
        }
        last = Some(c);
    }
    out
}

/// A word and its stretched-letters-collapsed form ("fuuuck" → "fuck").
#[derive(Clone)]
struct Token {
    raw: String,
    collapsed: String,
}

impl Token {
    fn new(raw: String) -> Self {
        Token { collapsed: collapse(&raw), raw }
    }
}

fn is_leet_symbol(c: char) -> bool {
    matches!(c, '!' | '|' | '@' | '$')
}

/// Words of normalized text after leetspeak mapping. `!` and `|` at a word's edge are punctuation
/// ("free robux!!"), inside a word they are letters ("b!tch").
fn tokens(normalized: &str) -> Vec<Token> {
    normalized
        .split(|c: char| !c.is_alphanumeric() && !is_leet_symbol(c))
        .map(|word| word.trim_matches(['!', '|']))
        .flat_map(|word| {
            let mapped: String = word.chars().map(leet).collect();
            mapped.split(|c: char| !c.is_alphanumeric()).filter(|t| !t.is_empty()).map(|t| Token::new(t.to_string())).collect::<Vec<_>>()
        })
        .collect()
}

/// `f u c k` style spelling joined back into one token.
fn joined(tokens: &[Token]) -> Vec<Token> {
    let mut out = Vec::new();
    let mut run = String::new();
    for token in tokens {
        if token.raw.chars().count() == 1 {
            run.push_str(&token.raw);
            continue;
        }
        if !run.is_empty() {
            out.push(Token::new(std::mem::take(&mut run)));
        }
        out.push(token.clone());
    }
    if !run.is_empty() {
        out.push(Token::new(run));
    }
    out
}

/// `token` spells `word`, allowing stretched letters ("fuuuck") but never a shorter word ("as" ≠ "ass").
fn same_word(raw: &str, collapsed: &str, word: &Token) -> bool {
    raw == word.raw || (raw.len() >= word.raw.len() && collapsed == word.collapsed)
}

fn token_matches(token: &Token, word: &Token) -> bool {
    if same_word(&token.raw, &token.collapsed, word) {
        return true;
    }
    // Only a token that starts like the word can be the word plus a suffix ("bitches").
    token.raw.len() > word.raw.len()
        && token.collapsed.starts_with(&word.collapsed)
        && SUFFIXES.iter().any(|suffix| {
            token.raw.ends_with(suffix) && {
                let stem = &token.raw[..token.raw.len() - suffix.len()];
                same_word(stem, &collapse(stem), word)
            }
        })
}

/// A pre-tokenized word list (built-in profanity or a server's blocked words and phrases).
pub struct WordList {
    entries: Vec<(String, Vec<Token>)>,
}

impl WordList {
    pub fn new<S: AsRef<str>>(words: impl IntoIterator<Item = S>) -> Self {
        let entries = words
            .into_iter()
            .filter_map(|w| {
                let parts = tokens(&normalize(w.as_ref()));
                (!parts.is_empty()).then(|| (w.as_ref().to_string(), parts))
            })
            .collect();
        Self { entries }
    }

    /// The first listed word or phrase the text contains, as whole words.
    pub fn find(&self, normalized: &str) -> Option<&str> {
        if self.entries.is_empty() {
            return None;
        }
        let base = tokens(normalized);
        let merged = joined(&base);
        for (word, parts) in &self.entries {
            for stream in [&base, &merged] {
                if stream.len() >= parts.len()
                    && stream.windows(parts.len()).any(|window| window.iter().zip(parts).all(|(t, w)| token_matches(t, w)))
                {
                    return Some(word);
                }
            }
        }
        None
    }
}

/// The invite code of the first Discord invite link, including spaced-out evasions like `discord . gg / abc`.
pub fn find_invite(normalized: &str) -> Option<String> {
    let compact: String = normalized.replace("[.]", ".").replace("(.)", ".").chars().filter(|c| !c.is_whitespace()).collect();
    INVITE.captures(&compact).map(|c| c[1].to_string())
}

/// Hosts of every http(s) or `www.` link in lowercased text.
pub fn link_hosts(normalized: &str) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for found in URL.find_iter(normalized).take(50) {
        let rest = found.as_str();
        let rest = rest.strip_prefix("https://").or_else(|| rest.strip_prefix("http://")).unwrap_or(rest);
        let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
        let host = authority.rsplit('@').next().unwrap_or("");
        let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
        if !host.is_empty() && !hosts.iter().any(|h| h == host) {
            hosts.push(host.to_string());
        }
    }
    hosts
}

pub fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain || (host.len() > domain.len() && host.ends_with(domain) && host[..host.len() - domain.len()].ends_with('.'))
}

/// Lookalike or bait domains impersonating Discord or Steam (free Nitro, gift and login scams).
pub fn is_phishing(host: &str) -> bool {
    if OFFICIAL_DOMAINS.iter().any(|d| domain_matches(host, d)) {
        return false;
    }
    let squashed: String = host.chars().filter(|c| c.is_alphanumeric()).map(leet).map(|c| if c == 'l' { 'i' } else { c }).collect();
    let squashed = squashed.replace("rn", "m");
    let plain: String = host.chars().filter(|c| c.is_alphanumeric()).collect();
    let typosquat = TYPOSQUAT_TARGETS.iter().any(|t| squashed.contains(t) && !plain.contains(t));
    let brands: Vec<&str> = BRANDS.iter().copied().filter(|b| plain.contains(b)).collect();
    let baited = !brands.is_empty() && (brands.len() > 1 || BAIT.iter().any(|w| !brands.contains(w) && plain.contains(w)));
    typosquat || baited
}

/// The host a browser opens (IDNA ASCII, percent-decoded, lowercase), or the input when it does not parse.
fn exact_host(raw: &str) -> String {
    url::Url::parse(&format!("http://{raw}/")).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| raw.to_string())
}

/// Why a link is not allowed, if it is not. `hosts` come from [`link_hosts`] on unfolded text: trust
/// (official and allowed domains) is decided on the exact host, folding only detects look-alikes.
pub fn link_violation(hosts: &[String], mode: &str, allowed: &[String], blocked: &[String]) -> Option<String> {
    let trusted = |h: &str| OFFICIAL_DOMAINS.iter().any(|d| domain_matches(h, d)) || allowed.iter().any(|d| domain_matches(h, d));
    for raw in hosts {
        let exact = exact_host(raw);
        if allowed.iter().any(|d| domain_matches(&exact, d)) {
            continue;
        }
        let folded = normalize(raw);
        if folded != exact && trusted(&folded) {
            return Some(format!("Suspected look-alike link: {exact}"));
        }
        for host in [&exact, &folded] {
            if is_phishing(host) {
                return Some(format!("Suspected phishing link: {host}"));
            }
            if let Some(domain) = BUILTIN_BLOCKED_DOMAINS.iter().copied().chain(blocked.iter().map(String::as_str)).find(|d| domain_matches(host, d)) {
                return Some(format!("Blocked domain: {domain}"));
            }
        }
        if mode == "allowlist" {
            return Some(format!("Link not on the allow list: {exact}"));
        }
    }
    None
}

/// Distinct user and role mentions; `@everyone`/`@here` that actually pinged count as `limit`.
pub fn mention_count(content: &str, mention_everyone: bool, limit: usize) -> usize {
    let content: String = content.chars().take(MAX_SCAN_CHARS).collect();
    let unique: HashSet<(bool, &str)> = MENTION.captures_iter(&content).filter_map(|c| Some((c.get(0)?.as_str().starts_with("<@&"), c.get(1)?.as_str()))).collect();
    unique.len() + if mention_everyone { limit } else { 0 }
}

/// Dashboard input: a bare domain (scheme, path, `www.` and `*.` removed), or `None` when invalid.
pub fn normalize_domain(input: &str) -> Option<String> {
    let value = normalize(input.trim());
    let value = value.strip_prefix("https://").or_else(|| value.strip_prefix("http://")).unwrap_or(&value);
    let host = value.split(['/', '?', '#']).next()?.split(':').next()?.trim_end_matches('.');
    let host = host.strip_prefix("*.").unwrap_or(host);
    let host = host.strip_prefix("www.").unwrap_or(host);
    (host.len() <= 253 && DOMAIN.is_match(host)).then(|| host.to_string())
}

/// Dashboard input: a blocked word or phrase (1–40 characters with at least one letter or digit).
pub fn normalize_word(input: &str) -> Option<String> {
    let value = input.trim();
    let count = value.chars().count();
    ((1..=40).contains(&count) && !value.chars().any(char::is_control) && !tokens(&normalize(value)).is_empty())
        .then(|| normalize(value).split_whitespace().collect::<Vec<_>>().join(" "))
}

/// One entry per line or comma, deduplicated, keeping order. Returns the valid entries and the rejected ones.
pub fn parse_entries(input: &str, normalize_one: fn(&str) -> Option<String>) -> (Vec<String>, Vec<String>) {
    let (mut valid, mut invalid) = (Vec::<String>::new(), Vec::new());
    for raw in input.split(['\n', ',']).map(str::trim).filter(|s| !s.is_empty()) {
        match normalize_one(raw) {
            Some(value) if !valid.contains(&value) => valid.push(value),
            Some(_) => {}
            None => invalid.push(raw.chars().take(60).collect()),
        }
    }
    (valid, invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profanity(text: &str) -> Option<String> {
        WordList::new(BUILTIN_PROFANITY).find(&normalize(text)).map(String::from)
    }

    #[test]
    fn catches_profanity_through_common_evasions() {
        for text in ["fuck", "FUCK off", "fuck!!", "what the |fuck|","f.u.c.k", "f u c k you", "fuuuuck","f\u{200B}uck", "sh1t", "$hit", "b!tch", "bitches", "ｆｕｃｋ", "f̸̢u̷c̶k̵", "fuсk", "𝔣𝔲𝔠𝔨"] {
            assert!(profanity(text).is_some(), "{text}");
        }
    }

    #[test]
    fn does_not_flag_innocent_words() {
        for text in ["as", "class", "assess", "passage", "Scunthorpe", "Sussex", "cocktail", "dickens is great", "pistachio", "hello world", ""] {
            assert_eq!(profanity(text), None, "{text}");
        }
    }

    #[test]
    fn matches_custom_phrases_as_whole_words() {
        let list = WordList::new(["free nitro", "scam"]);
        assert_eq!(list.find(&normalize("get FREE   nitro here")), Some("free nitro"));
        assert_eq!(list.find(&normalize("freenitro")), None);
        assert_eq!(list.find(&normalize("scams everywhere")), Some("scam"));
        assert_eq!(list.find(&normalize("nitro is free")), None);
    }

    #[test]
    fn finds_invites_including_spaced_and_lookalike_forms() {
        assert_eq!(find_invite(&normalize("join discord.gg/abc123")).as_deref(), Some("abc123"));
        assert_eq!(find_invite(&normalize("https://discord.com/invite/Raid")).as_deref(), Some("raid"));
        assert_eq!(find_invite(&normalize("discordapp.com/invite/x-y")).as_deref(), Some("x-y"));
        assert_eq!(find_invite(&normalize("discord . gg / evil")).as_deref(), Some("evil"));
        assert_eq!(find_invite(&normalize("dіscord[.]gg/evil")).as_deref(), Some("evil"));
        assert_eq!(find_invite(&normalize("dsc.gg/promo")).as_deref(), Some("promo"));
        assert_eq!(find_invite(&normalize("I love discord")), None);
        assert_eq!(find_invite(&normalize("https://discord.com/channels/1/2")), None);
    }

    #[test]
    fn extracts_link_hosts_safely() {
        let hosts = link_hosts(&normalize("see https://user:pw@Evil.Example.com:8080/path?q=1 and www.foo.org/x and <https://a.b>"));
        assert_eq!(hosts, vec!["evil.example.com", "www.foo.org", "a.b"]);
        assert!(link_hosts(&normalize("no links, just example.com and readme.md")).is_empty());
        assert!(link_hosts(&normalize("https://")).is_empty());
    }

    #[test]
    fn blocklist_and_allowlist_modes() {
        let host = |s: &str| vec![s.to_string()];
        assert_eq!(link_violation(&host("www.pornhub.com"), "blocklist", &[], &[]).as_deref(), Some("Blocked domain: pornhub.com"));
        assert_eq!(link_violation(&host("bad.net"), "blocklist", &[], &["bad.net".into()]).as_deref(), Some("Blocked domain: bad.net"));
        assert_eq!(link_violation(&host("notbad.net"), "blocklist", &[], &["bad.net".into()]), None, "suffix must be a label boundary");
        assert_eq!(link_violation(&host("youtube.com"), "blocklist", &[], &[]), None);
        assert!(link_violation(&host("youtube.com"), "allowlist", &[], &[]).is_some());
        assert_eq!(link_violation(&host("m.youtube.com"), "allowlist", &["youtube.com".into()], &[]), None);
        assert_eq!(link_violation(&host("onlyfans.com"), "blocklist", &["onlyfans.com".into()], &[]), None, "allow list wins");
    }

    #[test]
    fn lookalike_hosts_are_never_trusted_as_official_or_allowed() {
        let check = |text: &str, mode: &str, allowed: &[String]| link_violation(&link_hosts(&text.to_lowercase()), mode, allowed, &[]);
        let youtube = ["youtube.com".to_string()];
        for text in ["https://d\u{0456}scord.gift/nitro", "https://disc\u{00F3}rd.com/login", "https://STEAMCOMMUN\u{0456}TY.com"] {
            assert!(check(text, "blocklist", &[]).is_some_and(|r| r.starts_with("Suspected look-alike link: xn--")), "{text}");
        }
        for text in ["https://\u{0443}outube.com/watch", "https://yout\u{00FC}be.com/watch"] {
            assert!(check(text, "allowlist", &youtube).is_some_and(|r| r.starts_with("Suspected look-alike link: xn--")), "{text}");
        }
        assert_eq!(check("https://discord.gift/nitro https://Discord.com/x", "blocklist", &[]), None);
        assert_eq!(check("https://www.youtube.com/watch", "allowlist", &youtube), None);
        assert_eq!(check("https://\u{FF44}iscord.com", "allowlist", &[]).as_deref(), Some("Link not on the allow list: discord.com"), "fullwidth is the real host");
        assert_eq!(check("https://d\u{0456}scord-nitro.ru", "blocklist", &[]).as_deref(), Some("Suspected phishing link: discord-nitro.ru"));
        assert_eq!(check("https://gr%61bify.link/x https://grabify\u{3002}link/x", "blocklist", &[]).as_deref(), Some("Blocked domain: grabify.link"));
    }

    #[test]
    fn detects_discord_and_steam_phishing_without_flagging_official_or_fan_sites() {
        for host in ["discord-nitro.gift", "dlscord.com", "disc0rd-app.com", "discordgift.ru", "free-nitro.xyz", "steamcommunlty.com", "stearnpowered.com", "steam-giveaway.com", "discord-steam.com"] {
            assert!(is_phishing(host), "{host}");
        }
        for host in ["discord.com", "cdn.discordapp.com", "discord.gift", "steamcommunity.com", "store.steampowered.com", "discord.js.org", "discordbotlist.com", "github.com", "nitrocollege.edu"] {
            assert!(!is_phishing(host), "{host}");
        }
    }

    #[test]
    fn counts_unique_mentions() {
        assert_eq!(mention_count("<@1> <@!1> <@2> <@&3> <@&3> <@&1>", false, 5), 4, "user 1, user 2, role 3, role 1");
        assert_eq!(mention_count("@everyone hi", true, 5), 5);
        assert_eq!(mention_count("@everyone in a code block", false, 5), 0);
    }

    #[test]
    fn normalizes_dashboard_entries() {
        assert_eq!(normalize_domain("https://WWW.Example.com/path").as_deref(), Some("example.com"));
        assert_eq!(normalize_domain("*.evil.org").as_deref(), Some("evil.org"));
        assert_eq!(normalize_domain("not a domain"), None);
        assert_eq!(normalize_domain("localhost"), None);
        assert_eq!(normalize_word("  Free   Nitro ").as_deref(), Some("free nitro"));
        assert_eq!(normalize_word("..."), None);
        assert_eq!(normalize_word(&"x".repeat(41)), None);
        let (valid, invalid) = parse_entries("a.com, b.com\nbad domain\na.com", normalize_domain);
        assert_eq!(valid, vec!["a.com", "b.com"]);
        assert_eq!(invalid, vec!["bad domain"]);
    }

    #[test]
    fn hostile_input_never_panics_and_stays_bounded() {
        let inputs = [
            "\u{0}".repeat(10_000),
            "é".repeat(100_000),
            "a\u{0301}".repeat(50_000),
            "https://".repeat(5_000),
            "<@".repeat(20_000),
            "discord.gg/".repeat(3_000),
            "𝔣𝔲𝔠𝔨 ".repeat(2_000),
            "\u{202E}\u{FEFF}\u{200B}".repeat(5_000),
            String::from_utf8_lossy(&(0u8..=255).cycle().take(40_000).collect::<Vec<_>>()).into_owned(),
        ];
        let list = WordList::new(BUILTIN_PROFANITY);
        for input in &inputs {
            let n = normalize(input);
            assert!(n.chars().count() <= MAX_SCAN_CHARS * 4);
            let _ = list.find(&n);
            let _ = find_invite(&n);
            let hosts = link_hosts(&n);
            assert!(hosts.len() <= 50);
            let _ = link_violation(&hosts, "allowlist", &[], &[]);
            let _ = mention_count(input, true, 5);
            let _ = normalize_domain(input);
            let _ = normalize_word(input);
        }
    }
}
