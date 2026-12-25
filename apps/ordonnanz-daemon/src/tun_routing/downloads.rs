//! Tunnel-local service suggestions. Only a fresh, unique DNS mapping on
//! the default TCP path can opt in. Never accept a probe address from IPC.

use super::*;
use crate::profile_test_path::TestEgress;
use ordonnanz_client_core::FlowOutcome;
use ordonnanz_control::daemon::{DaemonError, DownloadChoice};
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Service = (&'static str, &'static str);

// Deliberate allowlist independent of latency targets. Shared hosts appear
// under each applicable title. Only SUBDOMAIN_ROOTS include children.
const SUBDOMAIN_ROOTS: &[&str] = &["steamcontent.com", "discord.media"];
const DOMAINS: &[(&str, &str, &str)] = &[
    ("telegram", "service", "web.telegram.org"),
    ("whatsapp", "service", "web.whatsapp.com"),
    ("signal", "service", "signal.org"),
    ("slack", "service", "app.slack.com"),
    ("teams", "service", "teams.microsoft.com"),
    ("zoom", "service", "zoom.us"),
    ("meet", "service", "meet.google.com"),
    ("messenger", "service", "messenger.com"),
    ("viber", "service", "www.viber.com"),
    ("line", "service", "line.me"),
    ("element", "service", "app.element.io"),
    ("wechat", "service", "www.wechat.com"),
    ("webex", "service", "web.webex.com"),
    ("instagram", "service", "www.instagram.com"),
    ("facebook", "service", "www.facebook.com"),
    ("threads", "service", "www.threads.com"),
    ("x-social", "service", "x.com"),
    ("tiktok", "service", "www.tiktok.com"),
    ("reddit", "service", "www.reddit.com"),
    ("linkedin", "service", "www.linkedin.com"),
    ("snapchat", "service", "web.snapchat.com"),
    ("pinterest", "service", "www.pinterest.com"),
    ("bluesky", "service", "bsky.app"),
    ("mastodon", "service", "mastodon.social"),
    ("tumblr", "service", "www.tumblr.com"),
    ("vk", "service", "vk.com"),
    ("quora", "service", "www.quora.com"),
    ("medium", "service", "medium.com"),
    ("chatgpt", "service", "chatgpt.com"),
    ("codex", "service", "developers.openai.com"),
    ("claude", "service", "claude.ai"),
    ("claude-code", "service", "code.claude.com"),
    ("opencode", "service", "opencode.ai"),
    ("zcode", "service", "zcode.z.ai"),
    ("antigravity", "service", "antigravity.google"),
    ("cursor", "service", "cursor.com"),
    ("gemini", "service", "gemini.google.com"),
    ("copilot", "service", "copilot.microsoft.com"),
    ("perplexity", "service", "www.perplexity.ai"),
    ("deepseek", "service", "chat.deepseek.com"),
    ("grok", "service", "grok.com"),
    ("mistral", "service", "chat.mistral.ai"),
    ("docker", "service", "hub.docker.com"),
    ("git", "service", "git-scm.com"),
    ("github", "service", "github.com"),
    ("gitlab", "service", "gitlab.com"),
    ("vscode", "service", "vscode.dev"),
    ("npm", "service", "www.npmjs.com"),
    ("cargo", "service", "crates.io"),
    ("postman", "service", "www.postman.com"),
    ("youtube", "service", "www.youtube.com"),
    ("twitch", "service", "www.twitch.tv"),
    ("netflix", "service", "www.netflix.com"),
    ("primevideo", "service", "www.primevideo.com"),
    ("disneyplus", "service", "www.disneyplus.com"),
    ("vimeo", "service", "vimeo.com"),
    ("kick", "service", "kick.com"),
    ("aparat", "service", "www.aparat.com"),
    ("qbittorrent", "service", "www.qbittorrent.org"),
    ("transmission", "service", "transmissionbt.com"),
    ("jdownloader", "service", "jdownloader.org"),
    ("onedrive", "service", "onedrive.live.com"),
    ("dropbox", "service", "www.dropbox.com"),
    ("gdrive", "service", "drive.google.com"),
    ("aria2", "service", "aria2.github.io"),
    ("anydesk", "service", "anydesk.com"),
    ("steam", "store", "store.steampowered.com"),
    ("steam", "api", "api.steampowered.com"),
    ("steam", "login", "login.steampowered.com"),
    ("steam", "community", "steamcommunity.com"),
    ("steam", "community", "www.steamcommunity.com"),
    ("steam", "downloads", "steamcontent.com"),
    ("steam", "downloads", "steampipe.akamaized.net"),
    ("epic", "store", "store.epicgames.com"),
    (
        "epic",
        "login",
        "account-public-service-prod03.ol.epicgames.com",
    ),
    (
        "epic",
        "friends",
        "friends-public-service-prod06.ol.epicgames.com",
    ),
    ("epic", "downloads", "fastly-download.epicgames.com"),
    ("epic", "downloads", "download.epicgames.com"),
    ("epic", "downloads", "download2.epicgames.com"),
    ("epic", "downloads", "download3.epicgames.com"),
    ("epic", "downloads", "download4.epicgames.com"),
    ("epic", "downloads", "epicgames-download1.akamaized.net"),
    ("poe2", "service", "pathofexile2.com"),
    ("finals", "service", "thefinals.com"),
    ("siege", "service", "rainbow6.ubisoft.com"),
    ("tekken7", "service", "tekken.com"),
    ("tekken8", "service", "tekken.com"),
    ("mk1", "service", "www.mortalkombat.com"),
    ("mk11", "service", "www.mortalkombat.com"),
    ("mkx", "service", "www.mortalkombat.com"),
    ("mk9", "service", "www.mortalkombat.com"),
    ("mkak", "service", "www.mortalkombat.com"),
    ("mklegacy", "service", "www.mortalkombat.com"),
    ("civ2", "service", "support.civilization.com"),
    ("civ3", "service", "support.civilization.com"),
    ("civ4", "service", "support.civilization.com"),
    ("civ4col", "service", "support.civilization.com"),
    ("civ5", "service", "support.civilization.com"),
    ("civ6", "service", "support.civilization.com"),
    ("civ7", "service", "support.civilization.com"),
    ("civbe", "service", "support.civilization.com"),
    ("anno117", "service", "www.anno-union.com"),
    ("anno1800", "service", "www.anno-union.com"),
    ("anno2205", "service", "www.anno-union.com"),
    ("anno2070", "service", "www.anno-union.com"),
    ("anno1404", "service", "www.anno-union.com"),
    ("anno1701", "service", "www.anno-union.com"),
    ("anno1503", "service", "www.anno-union.com"),
    ("anno1602", "service", "www.anno-union.com"),
    ("division", "service", "www.thedivisiongame.com"),
    ("division2", "service", "www.thedivisiongame.com"),
    ("forhonor", "service", "www.forhonorgame.com"),
    ("trackmania", "service", "www.trackmania.com"),
    ("grw", "service", "www.ubisoft.com"),
    ("grb", "service", "www.ubisoft.com"),
    ("farcry5", "service", "www.ubisoft.com"),
    ("farcry6", "service", "www.ubisoft.com"),
    ("acshadows", "service", "www.ubisoft.com"),
    ("acvalhalla", "service", "www.ubisoft.com"),
    ("acodyssey", "service", "www.ubisoft.com"),
    ("acmirage", "service", "www.ubisoft.com"),
    ("crew2", "service", "www.ubisoft.com"),
    ("motorfest", "service", "www.ubisoft.com"),
    ("skullbones", "service", "www.ubisoft.com"),
    ("watchdogs2", "service", "www.ubisoft.com"),
    ("wdlegion", "service", "www.ubisoft.com"),
    ("r6extraction", "service", "www.ubisoft.com"),
    ("nba2k24", "service", "support.nba2k.com"),
    ("nba2k25", "service", "support.nba2k.com"),
    ("nba2k26", "service", "support.nba2k.com"),
    ("nba2k27", "service", "support.nba2k.com"),
    ("wwe2k24", "service", "support.wwe2k.com"),
    ("wwe2k25", "service", "support.wwe2k.com"),
    ("wwe2k26", "service", "support.wwe2k.com"),
    ("pga2k25", "service", "support.2k.com"),
    ("topspin2k25", "service", "support.2k.com"),
    ("mafiade", "service", "support.2k.com"),
    ("mafiaold", "service", "support.2k.com"),
    ("bl2", "service", "support.borderlands.com"),
    ("bl3", "service", "support.borderlands.com"),
    ("bl4", "service", "support.borderlands.com"),
    ("wonderlands", "service", "support.borderlands.com"),
    ("xcom", "service", "www.xcom.com"),
    ("xcom2", "service", "www.xcom.com"),
    ("sims4", "service", "www.thesims.com"),
    ("nfsunbound", "service", "www.needforspeed.com"),
    ("nfsheat", "service", "www.needforspeed.com"),
    ("battlefront2", "service", "www.ea.com"),
    ("titanfall2", "service", "www.ea.com"),
    ("f124", "service", "www.ea.com"),
    ("f125", "service", "www.ea.com"),
    ("ittakestwo", "service", "www.ea.com"),
    ("splitfiction", "service", "www.ea.com"),
    ("skate", "service", "www.ea.com"),
    ("madden26", "service", "www.ea.com"),
    ("eawrc", "service", "www.ea.com"),
    ("awayout", "service", "www.ea.com"),
    ("rdr2", "service", "rockstargames.com"),
    ("eldenring", "service", "eldenring.com"),
    ("helldivers2", "service", "www.playstation.com"),
    ("palworld", "service", "www.pocketpair.jp"),
    ("destiny2", "service", "www.bungie.net"),
    ("warframe", "service", "www.warframe.com"),
    ("hunt", "service", "www.huntshowdown.com"),
    ("dbd", "service", "deadbydaylight.com"),
    ("bg3", "service", "baldursgate3.game"),
    ("cyberpunk", "service", "www.cyberpunk.net"),
    ("witcher3", "service", "www.thewitcher.com"),
    ("cs2", "service", "counter-strike.net"),
    ("dota2", "service", "dota2.com"),
    ("rust", "service", "rust.facepunch.com"),
    ("repo", "service", "semiwork.se"),
    ("phasmophobia", "service", "kineticgames.co.uk"),
    ("bf", "service", "battlefield.com"),
    ("cod", "service", "callofduty.com"),
    ("apex", "service", "apexlegends.com"),
    ("fc", "service", "ea.com"),
    ("ea", "service", "ea.com"),
    ("ubisoft", "service", "ubisoftconnect.com"),
    ("ow2", "service", "overwatch.blizzard.com"),
    ("wow", "service", "worldofwarcraft.blizzard.com"),
    ("bnet", "service", "battle.net"),
    ("valorant", "service", "playvalorant.com"),
    ("lol", "service", "leagueoflegends.com"),
    ("riot", "service", "riotgames.com"),
    ("fortnite", "service", "fortnite.com"),
    ("epic", "service", "epicgames.com"),
    ("rocket", "service", "rocketleague.com"),
    ("roblox", "service", "roblox.com"),
    ("faceit", "service", "faceit.com"),
    ("pubg", "service", "pubg.com"),
    ("delta", "service", "playdeltaforce.com"),
    ("arena", "service", "arenabreakout.com"),
    ("marvel", "service", "marvelrivals.com"),
    ("winds", "service", "wherewindsmeetgame.com"),
    ("genshin", "service", "genshin.hoyoverse.com"),
    ("genshin", "login", "account.hoyoverse.com"),
    ("genshin", "community", "www.hoyolab.com"),
    ("hsr", "service", "hsr.hoyoverse.com"),
    ("hsr", "login", "account.hoyoverse.com"),
    ("hsr", "community", "www.hoyolab.com"),
    ("zzz", "service", "zenless.hoyoverse.com"),
    ("zzz", "login", "account.hoyoverse.com"),
    ("zzz", "community", "www.hoyolab.com"),
    ("hi3", "service", "honkaiimpact3.hoyoverse.com"),
    ("hi3", "login", "account.hoyoverse.com"),
    ("hi3", "community", "www.hoyolab.com"),
    ("tof", "service", "www.toweroffantasy-global.com"),
    ("pgr", "service", "pgr.kurogame.net"),
    ("endfield", "service", "endfield.gryphline.com"),
    ("nikki", "service", "infinitynikki.infoldgames.com"),
    ("waves", "service", "wutheringwaves.kurogames.com"),
    ("albion", "service", "albiononline.com"),
    ("minecraft", "service", "minecraft.net"),
    ("gta", "service", "rockstargames.com"),
    ("rockstar", "service", "rockstargames.com"),
    ("war", "service", "warthunder.com"),
    ("arc", "service", "arcraiders.com"),
    ("discord", "service", "discord.com"),
    ("spotify", "service", "spotify.com"),
    ("soundcloud", "service", "soundcloud.com"),
    ("xbox", "service", "xbox.com"),
    ("gfn", "service", "geforce.com"),
    ("discord", "invites", "discord.gg"),
    ("discord", "gateway", "gateway.discord.gg"),
    ("discord", "voice", "discord.media"),
    ("discord", "attachments", "cdn.discordapp.com"),
    ("discord", "media", "media.discordapp.net"),
    ("discord", "updates", "updates.discord.com"),
    ("discord", "updates", "dl.discordapp.net"),
    ("discord", "updates", "stable.dl2.discordapp.net"),
    ("discord", "status", "discordstatus.com"),
    ("discord", "support", "support.discord.com"),
    ("steam", "support", "help.steampowered.com"),
    ("steam", "store", "checkout.steampowered.com"),
    ("epic", "login", "accounts.epicgames.com"),
    ("epic", "store", "launcher.store.epicgames.com"),
    (
        "epic",
        "store",
        "catalog-public-service-prod06.ol.epicgames.com",
    ),
    (
        "epic",
        "api",
        "launcher-public-service-prod06.ol.epicgames.com",
    ),
    (
        "epic",
        "api",
        "entitlement-public-service-prod08.ol.epicgames.com",
    ),
    ("epic", "media", "static-assets-prod.epicgames.com"),
    ("epic", "media", "store-content.ak.epicgames.com"),
    ("epic", "status", "status.epicgames.com"),
    ("fortnite", "status", "status.epicgames.com"),
    ("rocket", "status", "status.epicgames.com"),
    ("poe2", "community", "www.pathofexile.com"),
    ("finals", "login", "id.embark.games"),
    ("arc", "login", "id.embark.games"),
    ("ea", "support", "help.ea.com"),
    ("apex", "support", "help.ea.com"),
    ("bf", "support", "help.ea.com"),
    ("fc", "support", "help.ea.com"),
    ("sims4", "support", "help.ea.com"),
    ("nfsunbound", "support", "help.ea.com"),
    ("nfsheat", "support", "help.ea.com"),
    ("battlefront2", "support", "help.ea.com"),
    ("titanfall2", "support", "help.ea.com"),
    ("f124", "support", "help.ea.com"),
    ("f125", "support", "help.ea.com"),
    ("ittakestwo", "support", "help.ea.com"),
    ("splitfiction", "support", "help.ea.com"),
    ("skate", "support", "help.ea.com"),
    ("madden26", "support", "help.ea.com"),
    ("eawrc", "support", "help.ea.com"),
    ("awayout", "support", "help.ea.com"),
    ("ea", "login", "myaccount.ea.com"),
    ("ubisoft", "login", "account.ubisoft.com"),
    ("siege", "login", "account.ubisoft.com"),
    ("r6extraction", "login", "account.ubisoft.com"),
    ("anno117", "login", "account.ubisoft.com"),
    ("anno1800", "login", "account.ubisoft.com"),
    ("anno2205", "login", "account.ubisoft.com"),
    ("anno2070", "login", "account.ubisoft.com"),
    ("division", "login", "account.ubisoft.com"),
    ("division2", "login", "account.ubisoft.com"),
    ("forhonor", "login", "account.ubisoft.com"),
    ("trackmania", "login", "account.ubisoft.com"),
    ("grw", "login", "account.ubisoft.com"),
    ("grb", "login", "account.ubisoft.com"),
    ("farcry5", "login", "account.ubisoft.com"),
    ("farcry6", "login", "account.ubisoft.com"),
    ("acshadows", "login", "account.ubisoft.com"),
    ("acvalhalla", "login", "account.ubisoft.com"),
    ("acodyssey", "login", "account.ubisoft.com"),
    ("acmirage", "login", "account.ubisoft.com"),
    ("crew2", "login", "account.ubisoft.com"),
    ("motorfest", "login", "account.ubisoft.com"),
    ("skullbones", "login", "account.ubisoft.com"),
    ("watchdogs2", "login", "account.ubisoft.com"),
    ("wdlegion", "login", "account.ubisoft.com"),
    ("ubisoft", "store", "store.ubi.com"),
    ("ubisoft", "support", "support.ubisoft.com"),
    ("civ6", "login", "portal.2k.com"),
    ("civ7", "login", "portal.2k.com"),
    ("nba2k24", "login", "portal.2k.com"),
    ("nba2k25", "login", "portal.2k.com"),
    ("nba2k26", "login", "portal.2k.com"),
    ("nba2k27", "login", "portal.2k.com"),
    ("wwe2k24", "login", "portal.2k.com"),
    ("wwe2k25", "login", "portal.2k.com"),
    ("wwe2k26", "login", "portal.2k.com"),
    ("pga2k25", "login", "portal.2k.com"),
    ("topspin2k25", "login", "portal.2k.com"),
    ("civ2", "website", "civilization.2k.com"),
    ("civ3", "website", "civilization.2k.com"),
    ("civ4", "website", "civilization.2k.com"),
    ("civ4col", "website", "civilization.2k.com"),
    ("civ5", "website", "civilization.2k.com"),
    ("civ6", "website", "civilization.2k.com"),
    ("civ7", "website", "civilization.2k.com"),
    ("civbe", "website", "civilization.2k.com"),
    ("nba2k24", "website", "nba.2k.com"),
    ("nba2k25", "website", "nba.2k.com"),
    ("nba2k26", "website", "nba.2k.com"),
    ("nba2k27", "website", "nba.2k.com"),
    ("wwe2k24", "website", "www.wwe2k.com"),
    ("wwe2k25", "website", "www.wwe2k.com"),
    ("wwe2k26", "website", "www.wwe2k.com"),
    ("mk1", "support", "support.wbgames.com"),
    ("mk11", "support", "support.wbgames.com"),
    ("mkx", "support", "support.wbgames.com"),
    ("mk9", "support", "support.wbgames.com"),
    ("mkak", "support", "support.wbgames.com"),
    ("mklegacy", "support", "support.wbgames.com"),
    ("bnet", "login", "oauth.battle.net"),
    ("ow2", "login", "oauth.battle.net"),
    ("wow", "login", "oauth.battle.net"),
    ("riot", "login", "auth.riotgames.com"),
    ("lol", "login", "auth.riotgames.com"),
    ("valorant", "login", "auth.riotgames.com"),
    ("riot", "status", "status.riotgames.com"),
    ("lol", "status", "status.riotgames.com"),
    ("valorant", "status", "status.riotgames.com"),
    ("riot", "support", "support.riotgames.com"),
    ("lol", "support", "support.riotgames.com"),
    ("valorant", "support", "support.riotgames.com"),
    ("rockstar", "login", "signin.rockstargames.com"),
    ("gta", "login", "signin.rockstargames.com"),
    ("rdr2", "login", "signin.rockstargames.com"),
    ("rockstar", "support", "support.rockstargames.com"),
    ("gta", "support", "support.rockstargames.com"),
    ("rdr2", "support", "support.rockstargames.com"),
    ("rockstar", "community", "socialclub.rockstargames.com"),
    ("gta", "community", "socialclub.rockstargames.com"),
    ("rdr2", "community", "socialclub.rockstargames.com"),
    ("minecraft", "login", "sessionserver.mojang.com"),
    ("minecraft", "api", "api.minecraftservices.com"),
    ("minecraft", "support", "help.minecraft.net"),
    ("roblox", "login", "auth.roblox.com"),
    ("roblox", "api", "games.roblox.com"),
    ("roblox", "api", "users.roblox.com"),
    ("roblox", "website", "www.roblox.com"),
    ("faceit", "api", "open.faceit.com"),
    ("faceit", "api", "api.faceit.com"),
    ("spotify", "login", "accounts.spotify.com"),
    ("spotify", "api", "api.spotify.com"),
    ("spotify", "website", "open.spotify.com"),
    ("soundcloud", "login", "secure.soundcloud.com"),
    ("soundcloud", "api", "api.soundcloud.com"),
    ("xbox", "login", "user.auth.xboxlive.com"),
    ("xbox", "login", "xsts.auth.xboxlive.com"),
    ("xbox", "api", "profile.xboxlive.com"),
    ("gfn", "website", "play.geforcenow.com"),
    ("gfn", "status", "status.geforcenow.com"),
    ("destiny2", "support", "help.bungie.net"),
    ("warframe", "support", "support.warframe.com"),
    ("warframe", "community", "forums.warframe.com"),
    ("cod", "login", "profile.callofduty.com"),
    ("helldivers2", "support", "arrowhead.zendesk.com"),
    ("bl2", "login", "shift.gearboxsoftware.com"),
    ("bl3", "login", "shift.gearboxsoftware.com"),
    ("bl4", "login", "shift.gearboxsoftware.com"),
    ("wonderlands", "login", "shift.gearboxsoftware.com"),
    ("pubg", "support", "support.pubg.com"),
    ("dbd", "support", "support.deadbydaylight.com"),
    ("cyberpunk", "support", "support.cdprojektred.com"),
    ("witcher3", "support", "support.cdprojektred.com"),
    ("war", "support", "support.gaijin.net"),
    ("cs2", "website", "www.counter-strike.net"),
    ("dota2", "website", "www.dota2.com"),
    ("tekken7", "website", "www.bandainamcoent.com"),
    ("tekken8", "website", "www.bandainamcoent.com"),
    ("eldenring", "website", "www.bandainamcoent.com"),
    ("bg3", "community", "forums.larian.com"),
    ("xcom", "service", "support.2k.com"),
    ("xcom2", "service", "support.2k.com"),
    ("rust", "support", "support.facepunchstudios.com"),
    ("albion", "community", "forum.albiononline.com"),
];

/// Return the allowlisted base host encoded in a service-domain token.
pub(crate) fn domain_host_for_token(session: &str, token: &str) -> Option<&'static str> {
    let prefix = format!("{session}-domain-");
    let host = token.strip_prefix(&prefix)?;
    DOMAINS
        .iter()
        .find(|rule| rule.2 == host)
        .map(|rule| rule.2)
}

/// Persisted Optimizer direct domains in UI row shape, independent of tunnel state.
pub(crate) fn direct_domain_rows(hosts: &BTreeSet<String>) -> serde_json::Value {
    serde_json::Value::Array(
        hosts
            .iter()
            .filter_map(|host| {
                DOMAINS.iter().find(|rule| rule.2 == host).map(|rule| {
                    serde_json::json!({
                        "host": rule.2,
                        "subdomains": SUBDOMAIN_ROOTS.contains(&rule.2)
                    })
                })
            })
            .collect(),
    )
}

fn base(host: &str) -> &str {
    for &root in SUBDOMAIN_ROOTS {
        if host
            .strip_suffix(root)
            .is_some_and(|prefix| prefix.ends_with('.'))
        {
            return root;
        }
    }
    host
}

fn service(host: &str) -> Option<Service> {
    if host.len() > 253
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return None;
    }
    let domain = base(host);
    // Keep the first category as the canonical observation for a shared host.
    static INDEX: std::sync::OnceLock<std::collections::HashMap<&'static str, Service>> =
        std::sync::OnceLock::new();
    INDEX
        .get_or_init(|| {
            let mut index = std::collections::HashMap::new();
            for &(title, category, host) in DOMAINS {
                index.entry(host).or_insert((title, category));
            }
            index
        })
        .get(domain)
        .copied()
}

/// Browser hints never authorize a route. Exclude hosts shared by several titles.
pub(crate) fn browser_service(host: &str) -> Option<Service> {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if let Some(id) = ordonnanz_gaming::catalog::web_app(&host) {
        return Some((id, "web"));
    }
    match host.as_str() {
        "open.spotify.com" => return Some(("spotify", "web")),
        "play.geforcenow.com" => return Some(("gfn", "web")),
        "www.discord.com" => return Some(("discord", "service")),
        _ => {}
    }
    let matched = service(&host)?;
    static UNIQUE: std::sync::OnceLock<std::collections::HashSet<&'static str>> =
        std::sync::OnceLock::new();
    let unique = UNIQUE.get_or_init(|| {
        let mut owners = std::collections::HashMap::new();
        for &(id, _, domain) in DOMAINS {
            owners
                .entry(domain)
                .and_modify(|owner| {
                    if *owner != id {
                        *owner = "";
                    }
                })
                .or_insert(id);
        }
        owners
            .into_iter()
            .filter_map(|(domain, id)| {
                ordonnanz_gaming::catalog::TITLES
                    .iter()
                    .any(|t| t.id == id && !t.game)
                    .then_some(domain)
            })
            .collect()
    });
    unique.contains(base(&host)).then_some(matched)
}

#[derive(Clone, PartialEq, Eq)]
struct Endpoint {
    title: &'static str,
    category: &'static str,
    host: String,
    addr: SocketAddr,
    generation: u64,
    exit: String,
    policy: Option<&'static str>,
}

#[derive(Default)]
struct EntryState {
    revision: u64,
    entries: Vec<Entry>,
    domains: std::collections::BTreeMap<&'static str, u64>,
    generation: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Advisor(Mutex<EntryState>);

struct Entry {
    point: Endpoint,
    revision: u64,
    checking: bool,
    measured: Option<Instant>,
    direct: Option<Probe>,
    vpn: Option<Probe>,
    outbound: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Probe {
    Http(u16, u64),
    Failed(&'static str),
}

impl Probe {
    fn ms(self) -> Option<u64> {
        match self {
            Self::Http(_, ms) => Some(ms),
            _ => None,
        }
    }
    fn status(self) -> String {
        match self {
            Self::Http(code, _) => code.to_string(),
            Self::Failed(reason) => reason.into(),
        }
    }
}

impl Entry {
    fn recommended(&self) -> bool {
        matches!((self.direct,self.vpn),(Some(Probe::Http(200..=299,d)),Some(Probe::Http(200..=299,v))) if d+20<=v && d*10<=v*9)
            && self
                .measured
                .is_some_and(|t| t.elapsed() < Duration::from_secs(120))
    }
}

impl Endpoint {
    fn direct_name(&self) -> String {
        // A shared website cannot tell us which edition made the request.
        let name = match self.host.as_str() {
            "www.anno-union.com" => "anno",
            "www.ubisoft.com" => "ubisoft",
            "www.thedivisiongame.com" => "division",
            "support.nba2k.com" => "nba2k",
            "support.wwe2k.com" => "wwe2k",
            "support.2k.com" => "2k",
            "support.borderlands.com" => "borderlands",
            "www.xcom.com" => "xcom",
            "www.needforspeed.com" => "nfs",
            "www.ea.com" => "ea",
            "rockstargames.com" => "rockstar",
            "tekken.com" => "tekken",
            "www.mortalkombat.com" => "mortal-kombat",
            "support.civilization.com" => "civilization",
            "id.embark.games" => "embark",
            "portal.2k.com" => "2k",
            "civilization.2k.com" => "civilization",
            "nba.2k.com" => "nba2k",
            "www.wwe2k.com" => "wwe2k",
            "support.wbgames.com" => "wb",
            "shift.gearboxsoftware.com" => "shift",
            "support.cdprojektred.com" => "cdprojektred",
            "www.bandainamcoent.com" => "bandainamco",
            "account.hoyoverse.com" | "www.hoyolab.com" => "hoyoverse",
            _ => self.title,
        };
        format!("direct-{name}-{}", self.category)
    }
}

impl Advisor {
    fn lock(&self) -> std::sync::MutexGuard<'_, EntryState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn domain_status(
        &self,
        session: &str,
        generation: Option<u64>,
        choice: Option<&DownloadChoice>,
    ) -> Result<serde_json::Value, DaemonError> {
        let mut state = self.lock();
        state.generation = generation;
        let token = |host: &str| format!("{session}-domain-{host}");
        if let Some(choice) = choice {
            let host = DOMAINS
                .iter()
                .find(|r| token(r.2) == choice.token)
                .ok_or_else(|| DaemonError::invalid("Unknown or expired service domain"))?
                .2;
            match choice.action.as_str() {
                "domain_direct" => {
                    state.revision += 1;
                    let revision = state.revision;
                    state.domains.insert(host, revision);
                }
                "domain_remove" => {
                    state.domains.remove(host);
                }
                _ => return Err(DaemonError::invalid("Invalid domain action")),
            }
        }
        Ok(serde_json::Value::Array(DOMAINS.iter().map(|&(title,category,host)|serde_json::json!({
            "title": title, "category": category, "host": host, "token":token(host),
            "subdomains":SUBDOMAIN_ROOTS.contains(&host), "enabled":state.domains.contains_key(host)
        })).collect()))
    }

    /// Replace the live domain approvals with the persisted optimizer direct hosts.
    /// Generation changes must keep these approvals instead of clearing them.
    pub(crate) fn sync_persistent(&self, hosts: &BTreeSet<String>, generation: Option<u64>) {
        let mut state = self.lock();
        state.generation = generation;
        let wanted: BTreeSet<&'static str> = DOMAINS
            .iter()
            .map(|rule| rule.2)
            .filter(|host| hosts.contains(*host))
            .collect();
        state.domains.retain(|host, _| wanted.contains(host));
        for host in wanted {
            if !state.domains.contains_key(host) {
                state.revision += 1;
                let revision = state.revision;
                state.domains.insert(host, revision);
            }
        }
    }

    #[cfg(test)]
    fn observe(&self, point: Endpoint) -> Option<(u64, String)> {
        self.observe_with_freshness(point, true)
    }

    /// Remember a service endpoint and apply saved direct domains by name.
    /// A saved domain rule does not need a fresh DNS hint to take effect;
    /// unapproved endpoints still require one before they become suggestions.
    fn observe_with_freshness(&self, point: Endpoint, fresh: bool) -> Option<(u64, String)> {
        let mut state = self.lock();
        let domain = (point.policy.is_none() && state.generation == Some(point.generation))
            .then(|| state.domains.get(base(&point.host)).copied())
            .flatten()
            .map(|revision| (revision, point.direct_name()));
        if !fresh && domain.is_none() {
            return None;
        }
        Self::record(&mut state, point).or(domain)
    }

    fn record(state: &mut EntryState, point: Endpoint) -> Option<(u64, String)> {
        if let Some(entry) = state.entries.iter().find(|e| e.point == point) {
            return entry.outbound.clone().map(|name| (entry.revision, name));
        }
        state
            .entries
            .retain(|e| e.point.generation == point.generation);
        // Keep a small number of CDN nodes per service. Never evict an approval.
        if state
            .entries
            .iter()
            .filter(|e| e.point.title == point.title && e.point.category == point.category)
            .count()
            >= 4
        {
            let index = state.entries.iter().position(|e| {
                e.point.title == point.title
                    && e.point.category == point.category
                    && !e.checking
                    && e.measured
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(120))
                    && e.outbound.is_none()
            })?;
            state.entries.remove(index);
        }
        state.revision += 1;
        let revision = state.revision;
        state.entries.push(Entry {
            point,
            revision,
            checking: false,
            measured: None,
            direct: None,
            vpn: None,
            outbound: None,
        });
        None
    }

    pub(super) fn failed(&self, revision: u64) {
        let mut state = self.lock();
        state.domains.retain(|_, id| *id != revision);
        if let Some(entry) = state.entries.iter_mut().find(|e| e.revision == revision) {
            entry.outbound = None;
            entry.direct = Some(Probe::Failed("fallback"));
            entry.vpn = None;
            entry.measured = Some(Instant::now());
        }
    }
}

fn current(domains: &DomainCache, point: &Endpoint) -> bool {
    domains.scheduling_hint(point.addr.ip()).as_deref() == Some(&point.host)
}

impl RoutedFlowDialer {
    pub(super) fn download_route(
        &self,
        snapshot: &RuntimeSnapshot,
        key: &FlowKey,
        info: &FlowRouteInfo,
    ) -> Option<(u64, String)> {
        if !crate::control::is_public_ip(key.destination.ip()) {
            return None;
        }
        let host = info.domain.as_deref()?;
        let (title, category) = service(host)?;
        let saved_direct = self.downloads.lock().domains.contains_key(base(host));
        if !matches!(key.destination.port(), 80 | 443) && !saved_direct {
            return None;
        }
        let fresh = self
            .domains
            .scheduling_hint(key.destination.ip())
            .as_deref()
            == Some(host);
        let policy = match info.outcome {
            FlowOutcome::Block => Some("blocked"),
            FlowOutcome::Direct => Some("direct"),
            FlowOutcome::Proxy if info.stage != "final" => Some("rule"),
            FlowOutcome::Proxy
                if self.direct_egress.is_none() || snapshot.outbound(&info.outbound).is_none() =>
            {
                Some("unavailable")
            }
            FlowOutcome::Proxy => None,
        };
        self.downloads.observe_with_freshness(
            Endpoint {
                title,
                category,
                host: host.to_owned(),
                addr: key.destination,
                generation: snapshot.generation(),
                exit: info.outbound.clone(),
                policy,
            },
            fresh,
        )
    }

    pub(crate) fn download_status(
        &self,
        choice: Option<DownloadChoice>,
        session: &str,
        handle: &tokio::runtime::Handle,
    ) -> Result<serde_json::Value, DaemonError> {
        let snapshot = self.runtime.snapshot();
        let choice = if choice
            .as_ref()
            .is_some_and(|c| c.action.starts_with("domain_"))
        {
            self.downloads
                .domain_status(session, Some(snapshot.generation()), choice.as_ref())?;
            None
        } else {
            choice
        };
        let generation = snapshot.generation();
        let mut state = self.downloads.lock();
        state.generation = Some(generation);
        state.entries.retain(|e| {
            e.point.generation == snapshot.generation()
                && (e.outbound.is_some()
                    || e.checking
                    || e.measured.is_some()
                    || current(&self.domains, &e.point))
        });
        let token = |e: &Entry| format!("{session}-{}", e.revision);
        let invalid =
            || DaemonError::invalid("Service route changed or unavailable. Refresh Gaming.");
        if let Some(choice) = choice {
            let entry = state
                .entries
                .iter_mut()
                .find(|e| token(e) == choice.token)
                .ok_or_else(invalid)?;
            if entry.point.policy.is_some() {
                return Err(invalid());
            }
            match choice.action.as_str() {
                "remove" => entry.outbound = None,
                "direct" if !entry.checking && current(&self.domains, &entry.point) => {
                    entry.outbound = Some(entry.point.direct_name());
                }
                "compare"
                    if !entry.checking
                        && current(&self.domains, &entry.point)
                        && entry
                            .measured
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) =>
                {
                    let egress = self.direct_egress.clone().ok_or_else(invalid)?;
                    let config = snapshot
                        .outbound(&entry.point.exit)
                        .cloned()
                        .ok_or_else(invalid)?;
                    let advisor = self.downloads.clone();
                    let point = entry.point.clone();
                    let revision = entry.revision;
                    entry.checking = true;
                    entry.direct = None;
                    entry.vpn = None;
                    handle.spawn(async move {
                        let (direct, vpn) = compare(point, egress, config).await;
                        if let Some(e) = advisor
                            .lock()
                            .entries
                            .iter_mut()
                            .find(|e| e.revision == revision)
                        {
                            e.checking = false;
                            e.measured = Some(Instant::now());
                            e.direct = Some(direct);
                            e.vpn = Some(vpn);
                        }
                    });
                }
                _ => return Err(invalid()),
            }
        }
        Ok(serde_json::Value::Array(state.entries.iter().map(|e|serde_json::json!({
            "token":token(e),"title":e.point.title,"category":e.point.category,"policy":e.point.policy,"host":e.point.host,"address":e.point.addr.to_string(),
            "checking":e.checking,"tested":e.measured.is_some(),"direct_ms":e.direct.and_then(Probe::ms),"vpn_ms":e.vpn.and_then(Probe::ms),
            "direct_status":e.direct.map(Probe::status),"vpn_status":e.vpn.map(Probe::status),
            "domain_direct":e.point.policy.is_none() && state.generation == Some(e.point.generation) && state.domains.contains_key(base(&e.point.host)),
            "recommended":e.recommended(),"outbound":e.outbound,"fresh":current(&self.domains,&e.point),
            "cooldown":e.measured.is_some_and(|t|t.elapsed()<Duration::from_secs(5))
        })).collect()))
    }
}

async fn compare(
    point: Endpoint,
    egress: Arc<dyn DirectEgress>,
    config: OutboundConfig,
) -> (Probe, Probe) {
    let host = match point.addr.ip() {
        IpAddr::V4(ip) => Host::Ipv4(ip),
        IpAddr::V6(ip) => Host::Ipv6(ip),
    };
    let hybrid = config
        .tls()
        .is_some_and(|tls| tls.require_hybrid_key_exchange);
    let vpn = TestEgress::Vpn(Box::new(config), Target::new(host, 443));
    let direct = async {
        let interface =
            tokio::task::spawn_blocking(move || egress.interface().map(|name| (egress, name)))
                .await;
        let Ok(Ok(interface)) = interface else {
            return Probe::Failed("interface");
        };
        response(
            TestEgress::Direct {
                endpoint: point.addr,
                bound: Some(interface),
            },
            &point.host,
            hybrid,
        )
        .await
    };
    let limit = Duration::from_secs(8);
    let (a, b) = tokio::join!(
        tokio::time::timeout(limit, direct),
        tokio::time::timeout(limit, response(vpn, &point.host, hybrid))
    );
    (
        a.unwrap_or(Probe::Failed("timeout")),
        b.unwrap_or(Probe::Failed("timeout")),
    )
}

async fn response(path: TestEgress, host: &str, hybrid: bool) -> Probe {
    try_response(path, host, hybrid)
        .await
        .unwrap_or_else(Probe::Failed)
}

async fn try_response(path: TestEgress, host: &str, hybrid: bool) -> Result<Probe, &'static str> {
    let start = Instant::now();
    let socket = path.tcp().await.map_err(|_| "connect")?;
    let (mut stream, _) = ordonnanz_client_core::outbound::fresh_https_stream_with_policy(
        socket.stream,
        host,
        hybrid,
    )
    .await
    .map_err(|_| "tls")?;
    stream
        .write_all(
            format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .map_err(|_| "http")?;
    stream.flush().await.map_err(|_| "http")?;
    let code = response_status(&mut stream).await.ok_or("http")?;
    Ok(Probe::Http(code, start.elapsed().as_millis() as u64))
}

async fn response_status(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<u16> {
    let mut buffer = [0; 8192];
    let mut n = 0;
    while !buffer[..n].windows(4).any(|s| s == b"\r\n\r\n") {
        let read = stream.read(&mut buffer[n..]).await.ok()?;
        if read == 0 {
            return None;
        }
        n += read;
    }
    let status = std::str::from_utf8(buffer[..n].split(|b| *b == b'\n').next()?).ok()?;
    let mut parts = status.split_whitespace();
    if !matches!(parts.next()?, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code = parts.next()?;
    let value = code.parse::<u16>().ok()?;
    (code.len() == 3 && (200..600).contains(&value)).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_client_core::Transport;
    use ordonnanz_dns::{Pipeline, PipelineConfig};
    use ordonnanz_route::Router;

    #[tokio::test]
    async fn service_distinguishes_denial_redirect_and_incomplete_headers() {
        for (reply, ok) in [
            ("HTTP/1.1 200 OK\r\n\r\n", Some(200)),
            ("HTTP/1.1 302 Found\r\n\r\n", Some(302)),
            ("HTTP/1.1 403 Forbidden\r\n\r\n", Some(403)),
            ("HTTP/1.1 200 OK\r\n", None),
            ("bad 200 OK\r\n\r\n", None),
        ] {
            assert_eq!(response_status(&mut reply.as_bytes()).await, ok);
        }
    }

    #[test]
    fn service_categories_have_independent_limits_and_routes() {
        let advisor = Advisor::default();
        for host in [
            "a.steamcontent.com",
            "b.steamcontent.com",
            "c.steamcontent.com",
            "d.steamcontent.com",
            "store.steampowered.com",
            "api.steampowered.com",
            "login.steampowered.com",
            "steamcommunity.com",
        ] {
            let (title, category) = service(host).unwrap();
            let point = Endpoint {
                title,
                category,
                host: host.into(),
                addr: "192.0.2.1:443".parse().unwrap(),
                generation: 1,
                exit: "vpn".into(),
                policy: None,
            };
            assert!(advisor.observe(point).is_none());
        }
        let state = advisor.lock();
        assert_eq!(state.entries.len(), 8);
        assert_eq!(
            state.entries[4..]
                .iter()
                .map(|e| e.point.category)
                .collect::<Vec<_>>(),
            ["store", "api", "login", "community"]
        );
    }

    #[test]
    fn series_sites_share_only_the_confirmed_exact_host() {
        for (host, family, count) in [
            ("genshin.hoyoverse.com", "genshin", 1),
            ("www.anno-union.com", "anno", 8),
            ("support.nba2k.com", "nba2k", 4),
            ("www.ea.com", "ea", 10),
            ("tekken.com", "tekken", 2),
            ("www.mortalkombat.com", "mortal-kombat", 6),
            ("support.civilization.com", "civilization", 8),
        ] {
            let (title, category) = service(host).unwrap();
            assert!(service(&format!("other.{host}")).is_none());
            let point = Endpoint {
                title,
                category,
                host: host.into(),
                addr: "192.0.2.1:443".parse().unwrap(),
                generation: 1,
                exit: "vpn".into(),
                policy: None,
            };
            let advisor = Advisor::default();
            assert!(advisor.observe(point.clone()).is_none());
            let choice = DownloadChoice {
                token: format!("test-domain-{host}"),
                action: "domain_direct".into(),
            };
            let rules = advisor
                .domain_status("test", Some(1), Some(&choice))
                .unwrap();
            let enabled: Vec<_> = rules
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["enabled"] == true)
                .collect();
            assert_eq!(enabled.len(), count);
            assert!(
                enabled
                    .iter()
                    .all(|r| r["host"] == host && r["subdomains"] == false)
            );
            assert_eq!(
                advisor.observe(point).unwrap().1,
                format!("direct-{family}-service")
            );
        }
    }

    #[test]
    fn persistent_domains_sync_survive_generation_changes_and_remove_cleanly() {
        assert_eq!(
            domain_host_for_token("next-1", "next-1-domain-steamcontent.com"),
            Some("steamcontent.com")
        );
        assert_eq!(
            domain_host_for_token("next-1", "next-2-domain-steamcontent.com"),
            None
        );
        assert_eq!(
            domain_host_for_token("next-1", "next-1-domain-unknown.example"),
            None
        );
        let live = Advisor::default();
        let enabled = |advisor: &Advisor, generation| {
            let status = advisor.domain_status("next", generation, None).unwrap();
            status
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["enabled"] == true)
                .map(|r| r["host"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let mut hosts = BTreeSet::new();
        hosts.insert("steamcontent.com".to_string());
        live.sync_persistent(&hosts, Some(42));
        assert_eq!(enabled(&live, Some(42)), ["steamcontent.com"]);
        assert_eq!(enabled(&live, Some(43)), ["steamcontent.com"]);
        hosts.clear();
        live.sync_persistent(&hosts, Some(43));
        assert!(enabled(&live, Some(43)).is_empty());
        for title in ordonnanz_gaming::catalog::TITLES
            .iter()
            .filter(|t| !t.service.is_empty())
        {
            assert!(
                DOMAINS
                    .iter()
                    .any(|r| r.0 == title.id && r.2 == title.service),
                "{}",
                title.id
            );
        }
    }

    #[test]
    fn all_service_routes_have_known_titles_and_consistent_scope() {
        let mut pairs = std::collections::HashSet::new();
        for &(id, category, host) in DOMAINS {
            assert!(
                ordonnanz_gaming::catalog::TITLES
                    .iter()
                    .any(|t| t.id == id && !t.service.is_empty())
            );
            assert!(pairs.insert((id, host)), "{id} {host}");
            assert_eq!(base(host), host);
            assert_eq!(service(host).unwrap().1, category);
            assert_eq!(
                service(&format!("edge.{host}")).is_some(),
                SUBDOMAIN_ROOTS.contains(&host)
            );
            assert!(service(&format!("{host}.invalid")).is_none());
        }
    }

    #[test]
    fn discord_scopes_are_separate_and_regional_voice_is_opt_in() {
        let advisor = Advisor::default();
        let regional = "rotterdam-123.discord.media";
        assert_eq!(service(regional), Some(("discord", "voice")));
        assert_eq!(service("gateway.discord.gg"), Some(("discord", "gateway")));
        assert_eq!(service("discord.gg"), Some(("discord", "invites")));
        for host in [
            "fake.discord.gg",
            "notdiscord.media",
            "x.discord.media.evil.test",
            ".discord.media",
            "bad..discord.media",
            "cdn.discordapp.com.evil.test",
        ] {
            assert_eq!(service(host), None);
        }
        let point = |host: &str| Endpoint {
            title: "discord",
            category: service(host).unwrap().1,
            host: host.into(),
            addr: "192.0.2.1:443".parse().unwrap(),
            generation: 1,
            exit: "vpn".into(),
            policy: None,
        };
        assert!(advisor.observe(point(regional)).is_none());
        let mut choice = DownloadChoice {
            token: "test-domain-discord.media".into(),
            action: "domain_direct".into(),
        };
        let rules = advisor
            .domain_status("test", Some(1), Some(&choice))
            .unwrap();
        let enabled: Vec<_> = rules
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["enabled"] == true)
            .collect();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0]["subdomains"], true);
        for host in [regional, "sydney-42.discord.media", "discord.media"] {
            assert_eq!(
                advisor.observe(point(host)).unwrap().1,
                "direct-discord-voice"
            );
        }
        for host in [
            "discord.com",
            "discord.gg",
            "gateway.discord.gg",
            "media.discordapp.net",
        ] {
            assert!(advisor.observe(point(host)).is_none());
        }
        choice.action = "domain_remove".into();
        advisor
            .domain_status("test", Some(1), Some(&choice))
            .unwrap();
        assert!(advisor.observe(point(regional)).is_none());
    }

    #[test]
    fn download_domains_are_specific_and_valid() {
        assert_eq!(
            service("cache1.example.steamcontent.com"),
            Some(("steam", "downloads"))
        );
        assert_eq!(
            service("epicgames-download1.akamaized.net"),
            Some(("epic", "downloads"))
        );
        for host in [
            "badstore.steampowered.com",
            "steamcommunity.com.example",
            "notsteamcontent.com",
            "steamcontent.com.other.com",
            "foo..steamcontent.com",
            "a\r\n.steamcontent.com",
            "login.epicgames.com",
            "x.akamaized.net",
        ] {
            assert_eq!(service(host), None);
        }
    }

    #[test]
    fn saved_direct_domain_applies_without_a_fresh_scheduling_hint() {
        let advisor = Advisor::default();
        let hosts = BTreeSet::from(["steamcontent.com".to_string()]);
        advisor.sync_persistent(&hosts, Some(7));
        let point = |host: &str| Endpoint {
            title: "steam",
            category: "downloads",
            host: host.into(),
            addr: "192.0.2.1:80".parse().unwrap(),
            generation: 7,
            exit: "vpn".into(),
            policy: None,
        };
        for host in ["steamcontent.com", "cache1.steamcontent.com"] {
            assert_eq!(
                advisor
                    .observe_with_freshness(point(host), false)
                    .unwrap()
                    .1,
                "direct-steam-downloads"
            );
        }
        assert!(
            advisor
                .observe_with_freshness(point("store.steampowered.com"), false)
                .is_none()
        );
        assert!(
            advisor
                .observe_with_freshness(point("cache2.steamcontent.com"), true)
                .is_some()
        );
    }

    #[tokio::test]
    async fn download_consent_is_scoped_and_reversible() {
        let config = OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "vpn.example".into(),
            port: 443,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
            flow: None,
            encryption: Some("none".into()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        });
        let runtime = Runtime::with_outbounds(
            Router::compile(&[], "proxy").unwrap(),
            Pipeline::new(PipelineConfig::default()).unwrap(),
            [("proxy".into(), config)].into(),
        );
        let domains = Arc::new(DomainCache::default());
        let dialer = RoutedFlowDialer::new(
            Arc::new(runtime),
            domains.clone(),
            Some(Arc::new(
                super::super::tests::RecordingDirectEgress::default(),
            )),
        );
        let key = FlowKey::new(
            Transport::Tcp,
            "192.0.2.1:1000".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        );
        let snapshot = dialer.runtime.snapshot();
        let host = "cache1.steamcontent.com";
        let ip = key.destination.ip();
        domains.record(host, &[ip]);
        let mut info = route_decision(
            &snapshot,
            &domains,
            &Target::new(Host::Domain(host.into()), 443),
            Network::Tcp,
        )
        .1;
        let observe = |info: &FlowRouteInfo| dialer.download_route(&snapshot, &key, info);
        assert!(observe(&info).is_none());
        let act = |token: &str, action: &str| {
            dialer.download_status(
                Some(DownloadChoice {
                    token: token.into(),
                    action: action.into(),
                }),
                "vpn",
                &tokio::runtime::Handle::current(),
            )
        };
        act("vpn-1", "direct").unwrap();
        act("vpn-1", "remove").unwrap();
        {
            let mut state = dialer.downloads.lock();
            let entry = &mut state.entries[0];
            entry.measured = Some(Instant::now());
            entry.vpn = Some(Probe::Http(200, 200));
            entry.direct = Some(Probe::Http(200, 195));
            assert!(!entry.recommended());
            entry.direct = Some(Probe::Http(403, 60));
            assert!(!entry.recommended());
            entry.direct = Some(Probe::Http(200, 110));
            assert!(entry.recommended());
        }
        assert!(act("old-1", "direct").is_err());
        assert!(observe(&info).is_none());
        act("vpn-1", "direct").unwrap();
        assert_eq!(observe(&info).unwrap().1, "direct-steam-downloads");
        info.stage = "domain".into();
        assert!(observe(&info).is_none());
        info.stage = "final".into();
        info.outcome = FlowOutcome::Block;
        assert!(observe(&info).is_none());
        assert!(act("vpn-3", "direct").is_err());
        assert!(act("vpn-3", "compare").is_err());
        info.outcome = FlowOutcome::Proxy;
        act("vpn-1", "remove").unwrap();
        assert!(observe(&info).is_none());
        act("vpn-1", "direct").unwrap();
        dialer.downloads.failed(1);
        assert!(observe(&info).is_none());
        let result = act("vpn-1", "direct").unwrap();
        assert_eq!(result[0]["direct_status"], "fallback");
        act("vpn-1", "remove").unwrap();
        assert!(act("vpn-domain-other.example", "domain_direct").is_err());
        assert!(act("old-domain-steamcontent.com", "domain_direct").is_err());
        act("vpn-domain-steamcontent.com", "domain_direct").unwrap();
        assert_eq!(observe(&info).unwrap().1, "direct-steam-downloads");
        info.stage = "domain".into();
        assert!(observe(&info).is_none());
        info.stage = "final".into();
        act("vpn-domain-steamcontent.com", "domain_remove").unwrap();
        assert!(observe(&info).is_none());
        act("vpn-domain-steamcontent.com", "domain_direct").unwrap();
        dialer.downloads.failed(observe(&info).unwrap().0);
        assert!(observe(&info).is_none());
        act("vpn-domain-steamcontent.com", "domain_direct").unwrap();
        domains.record("other.example", &[ip]);
        info = route_decision(
            &snapshot,
            &domains,
            &Target::new(Host::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 443),
            Network::Tcp,
        )
        .1;
        assert!(observe(&info).is_none());
        assert!(act("vpn-1", "compare").is_err());
        assert!(act("vpn-1", "direct").is_err());
        let report = dialer
            .download_status(None, "vpn", &tokio::runtime::Handle::current())
            .unwrap();
        assert_eq!(report[0]["fresh"], false);
        assert_eq!(report[0]["direct_status"], "fallback");
    }
}
