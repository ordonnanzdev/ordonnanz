//! Offline desktop title identities. Service hosts are for user-requested HTTPS
//! timing only. They are never used as match endpoints or route selectors.

/// Activity groups for the desktop Optimizer.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    /// Games and their launchers.
    Gaming,
    /// Voice calls and messaging.
    Communication,
    /// Social networks and communities.
    Social,
    /// Assistants and coding agents.
    Ai,
    /// Developer tools and repositories.
    Development,
    /// Media playback.
    Streaming,
    /// File transfer and sync.
    Downloads,
}

impl Group {
    /// Stable lowercase category key used by APIs and saved selections.
    pub fn key(self) -> &'static str {
        match self {
            Self::Gaming => "gaming",
            Self::Communication => "communication",
            Self::Social => "social",
            Self::Ai => "ai",
            Self::Development => "development",
            Self::Streaming => "streaming",
            Self::Downloads => "downloads",
        }
    }
}

/// A desktop title, launcher or local network category.
pub struct Title {
    /// Stable identifier for saved selections.
    pub id: &'static str,
    /// Optional publisher group for library filters. Never used for scheduling.
    pub publisher: Option<&'static str>,
    /// Display name.
    pub name: &'static str,
    /// A client or background application must not promote all its downloads.
    pub game: bool,
    /// Publisher or service host for an optional reachability test.
    pub service: &'static str,
    /// Where the player can check the actual region.
    pub region: &'static str,
    /// Optimizer category. Game eligibility still requires a game executable.
    pub group: Group,
    web: &'static [&'static str],
    aliases: &'static [&'static str],
}

macro_rules! title {
    ($publisher:literal => $($rest:tt)*) => {
        Title { publisher: Some($publisher), ..title!($($rest)*) }
    };
    ($id:literal,$name:literal,$game:literal,$service:literal,$region:expr,$($alias:literal),*) => {
        Title { group:Group::Gaming, web:&[], publisher:None, id:$id, name:$name, game:$game, service:$service, region:$region, aliases:&[$($alias),*] }
    };
}

macro_rules! app {
    ($group:ident, $id:literal, $name:literal, [$host:literal $(,$web:literal)*], [$($alias:literal),*]) => {
        Title {group:Group::$group, web:&[$host, $($web),*], ..title!($id,$name,false,$host,CLIENT,$($alias),*)}
    };
}

impl Title {
    /// Whether this entry has a native executable matcher.
    pub fn native(&self) -> bool {
        !self.aliases.is_empty()
    }

    /// Keep the original Gaming catalogue's socket protection and include native chat.
    pub fn protects_socket(&self) -> bool {
        matches!(self.group, Group::Gaming | Group::Communication)
            || matches!(self.id, "spotify" | "soundcloud")
    }

    /// Streaming and playback apps that use the media-start scheduling hint.
    pub fn media(&self) -> bool {
        matches!(
            self.id,
            "spotify"
                | "soundcloud"
                | "youtube"
                | "twitch"
                | "netflix"
                | "primevideo"
                | "disneyplus"
                | "vimeo"
                | "kick"
                | "aparat"
        )
    }

    /// Bulk file-transfer and sync apps. They keep ordinary priority unless selected.
    pub fn download(&self) -> bool {
        matches!(
            self.id,
            "qbittorrent"
                | "transmission"
                | "jdownloader"
                | "onedrive"
                | "dropbox"
                | "gdrive"
                | "aria2"
        )
    }
}

/// Look up an exact web service separately from user-approved direct routing.
pub fn web_app(host: &str) -> Option<&'static str> {
    static HOSTS: std::sync::OnceLock<std::collections::HashMap<&'static str, &'static str>> =
        std::sync::OnceLock::new();
    HOSTS
        .get_or_init(|| {
            TITLES
                .iter()
                .flat_map(|t| t.web.iter().map(move |&h| (h, t.id)))
                .collect()
        })
        .get(host)
        .copied()
}

/// Find a catalogue entry by stable preference key.
pub fn by_id(id: &str) -> Option<&'static Title> {
    static INDEX: std::sync::OnceLock<std::collections::HashMap<&'static str, &'static Title>> =
        std::sync::OnceLock::new();
    INDEX
        .get_or_init(|| TITLES.iter().map(|t| (t.id, t)).collect())
        .get(id)
        .copied()
}

const SITE: &str = "This test measures the publisher website. Use live connections to inspect multiplayer traffic.";
const FIGHT: &str = "The series website measures web response only. Check the in-game connection display for opponent latency.";
const CIV: &str = "The support website measures web response only. Check the multiplayer session for the host or relay.";
const MATCH: &str = "Matchmaking chooses the server. Check the in-game network display.";
const CLIENT: &str =
    "Service edge only. The client can use different locations for login and downloads.";
const REALM: &str = "Check the selected realm or account region in game.";
const RELAY: &str =
    "The visible endpoint can be a relay. Check the match display for the server region.";
const HOST: &str = "The server owner or party host chooses the location.";

/// Curated desktop catalogue. Each executable belongs to at most one entry.
#[rustfmt::skip]
pub static TITLES: &[Title] = &[
    title!("poe2","Path of Exile 2",true,"pathofexile2.com","Check the login gateway and the current instance in game.","pathofexile2","pathofexile2steam","pathofexile2_x64","pathofexile2_x64steam","path of exile 2"),
    title!("finals","THE FINALS",true,"thefinals.com","Check the preferred region in Gameplay. The party leader can affect matchmaking.","discovery","discovery-d","discovery-e","discovery-win64-shipping","thefinals","the finals"),
    title!("Ubisoft" => "siege","Rainbow Six Siege",true,"rainbow6.ubisoft.com","Check the data center and ping in the in-game settings menu.","rainbowsix","rainbowsix_dx11","rainbowsix_dx12","rainbowsix_vulkan","rainbowsixgame","rainbowsixgame_win64_shipping"),
    title!("steam","Steam",false,"store.steampowered.com",CLIENT,"steam","steam_osx","steamwebhelper"),
    title!("tekken7","TEKKEN 7",true,"tekken.com",FIGHT,"tekken 7","tekkengame-win64-shipping"),
    title!("tekken8","TEKKEN 8",true,"tekken.com",FIGHT,"tekken 8","polaris-win64-shipping"),
    title!("mk1","Mortal Kombat 1",true,"www.mortalkombat.com",FIGHT,"mk12"),
    title!("mk11","Mortal Kombat 11",true,"www.mortalkombat.com",FIGHT,"mk11","mk11_dx12","mk11game-retail"),
    title!("mkx","Mortal Kombat X / XL",true,"www.mortalkombat.com",FIGHT,"mk10"),
    title!("mk9","Mortal Kombat Komplete Edition",true,"www.mortalkombat.com",FIGHT,"mkke"),
    title!("mkak","Mortal Kombat Arcade Kollection",true,"www.mortalkombat.com",FIGHT,"mkhdgame"),
    title!("mklegacy","Mortal Kombat Legacy Kollection",true,"www.mortalkombat.com",FIGHT,"mk_legacy_kollection"),
    title!("2K" => "civ2","Civilization II",true,"support.civilization.com",CIV,"civ2"),
    title!("2K" => "civ3","Civilization III",true,"support.civilization.com",CIV,"civilization3","civilization3x","civ3conquests"),
    title!("2K" => "civ4","Civilization IV",true,"support.civilization.com",CIV,"civilization4","civ4warlords","civ4beyondsword"),
    title!("2K" => "civ4col","Civilization IV: Colonization",true,"support.civilization.com",CIV,"colonization"),
    title!("2K" => "civ5","Civilization V",true,"support.civilization.com",CIV,"civilizationv","civilizationv_dx11","civilizationv_tablet","civ5xp","civilization v"),
    title!("2K" => "civ6","Civilization VI",true,"support.civilization.com",CIV,"civilizationvi","civilizationvi_dx12","civ6sub","civ6_exe"),
    title!("2K" => "civ7","Civilization VII",true,"support.civilization.com",CIV,"civ7_win64_dx12_release","civ7_win64_dx12_finalrelease","civ7_win64_vulkan_finalrelease","civ7_linux_vulkan_finalrelease","civilizationvii"),
    title!("2K" => "civbe","Civilization: Beyond Earth",true,"support.civilization.com",CIV,"civilizationbe_dx11","civilizationbe_mantle","civbe","civbe_exe","civilization beyond earth"),
    title!("Ubisoft" => "anno117","Anno 117: Pax Romana",true,"www.anno-union.com",SITE,"anno117"),
    title!("Ubisoft" => "anno1800","Anno 1800",true,"www.anno-union.com",SITE,"anno1800"),
    title!("Ubisoft" => "anno2205","Anno 2205",true,"www.anno-union.com",SITE,"anno2205"),
    title!("Ubisoft" => "anno2070","Anno 2070",true,"www.anno-union.com",SITE,"anno5"),
    title!("Ubisoft" => "anno1404","Anno 1404",true,"www.anno-union.com",SITE,"anno1404","anno1404addon","anno4"),
    title!("Ubisoft" => "anno1701","Anno 1701",true,"www.anno-union.com",SITE,"anno1701","1701"),
    title!("Ubisoft" => "anno1503","Anno 1503",true,"www.anno-union.com",SITE,"anno1503"),
    title!("Ubisoft" => "anno1602","Anno 1602",true,"www.anno-union.com",SITE,"anno1602"),
    title!("Ubisoft" => "division","The Division",true,"www.thedivisiongame.com",SITE,"thedivision"),
    title!("Ubisoft" => "division2","The Division 2",true,"www.thedivisiongame.com",SITE,"thedivision2"),
    title!("Ubisoft" => "forhonor","For Honor",true,"www.forhonorgame.com",SITE,"forhonor"),
    title!("Ubisoft" => "trackmania","Trackmania",true,"www.trackmania.com",SITE,"trackmania"),
    title!("Ubisoft" => "grw","Ghost Recon Wildlands",true,"www.ubisoft.com",SITE,"grw"),
    title!("Ubisoft" => "grb","Ghost Recon Breakpoint",true,"www.ubisoft.com",SITE,"grb","grb_vulkan"),
    title!("Ubisoft" => "farcry5","Far Cry 5",true,"www.ubisoft.com",SITE,"farcry5"),
    title!("Ubisoft" => "farcry6","Far Cry 6",true,"www.ubisoft.com",SITE,"farcry6"),
    title!("Ubisoft" => "acshadows","Assassin's Creed Shadows",true,"www.ubisoft.com",SITE,"acshadows"),
    title!("Ubisoft" => "acvalhalla","Assassin's Creed Valhalla",true,"www.ubisoft.com",SITE,"acvalhalla"),
    title!("Ubisoft" => "acodyssey","Assassin's Creed Odyssey",true,"www.ubisoft.com",SITE,"acodyssey"),
    title!("Ubisoft" => "acmirage","Assassin's Creed Mirage",true,"www.ubisoft.com",SITE,"acmirage"),
    title!("Ubisoft" => "crew2","The Crew 2",true,"www.ubisoft.com",SITE,"thecrew2"),
    title!("Ubisoft" => "motorfest","The Crew Motorfest",true,"www.ubisoft.com",SITE,"thecrewmotorfest"),
    title!("Ubisoft" => "skullbones","Skull and Bones",true,"www.ubisoft.com",SITE,"skullandbones"),
    title!("Ubisoft" => "watchdogs2","Watch Dogs 2",true,"www.ubisoft.com",SITE,"watchdogs2"),
    title!("Ubisoft" => "wdlegion","Watch Dogs: Legion",true,"www.ubisoft.com",SITE,"watchdogslegion"),
    title!("Ubisoft" => "r6extraction","Rainbow Six Extraction",true,"www.ubisoft.com",SITE,"r6-extraction"),
    title!("2K" => "nba2k24","NBA 2K24",true,"support.nba2k.com",SITE,"nba2k24"),
    title!("2K" => "nba2k25","NBA 2K25",true,"support.nba2k.com",SITE,"nba2k25"),
    title!("2K" => "nba2k26","NBA 2K26",true,"support.nba2k.com",SITE,"nba2k26"),
    title!("2K" => "nba2k27","NBA 2K27",true,"support.nba2k.com",SITE,"nba2k27"),
    title!("2K" => "wwe2k24","WWE 2K24",true,"support.wwe2k.com",SITE,"wwe2k24_x64"),
    title!("2K" => "wwe2k25","WWE 2K25",true,"support.wwe2k.com",SITE,"wwe2k25_x64"),
    title!("2K" => "wwe2k26","WWE 2K26",true,"support.wwe2k.com",SITE,"wwe2k26_x64"),
    title!("2K" => "pga2k25","PGA TOUR 2K25",true,"support.2k.com",SITE,"pgatour2k25"),
    title!("2K" => "topspin2k25","TopSpin 2K25",true,"support.2k.com",SITE,"topspin2k25"),
    title!("2K" => "mafiade","Mafia: Definitive Edition",true,"support.2k.com",SITE,"mafiadefinitiveedition"),
    title!("2K" => "mafiaold","Mafia: The Old Country",true,"support.2k.com",SITE,"mafiatheoldcountry","nero-win64-shipping"),
    title!("2K" => "bl2","Borderlands 2",true,"support.borderlands.com",SITE,"borderlands2"),
    title!("2K" => "bl3","Borderlands 3",true,"support.borderlands.com",SITE,"borderlands3"),
    title!("2K" => "bl4","Borderlands 4",true,"support.borderlands.com",SITE,"borderlands4"),
    title!("2K" => "wonderlands","Tiny Tina's Wonderlands",true,"support.borderlands.com",SITE,"wonderlands"),
    title!("2K" => "xcom","XCOM: Enemy Unknown / Enemy Within",true,"www.xcom.com",SITE,"xcomgame","xcomew"),
    title!("2K" => "xcom2","XCOM 2",true,"www.xcom.com",SITE,"xcom2"),
    title!("EA" => "sims4","The Sims 4",true,"www.thesims.com",SITE,"ts4_x64","ts4_dx9_x64","ts4_x64_fpb","ts4","the sims 4"),
    title!("EA" => "nfsunbound","Need for Speed Unbound",true,"www.needforspeed.com",SITE,"needforspeedunbound"),
    title!("EA" => "nfsheat","Need for Speed Heat",true,"www.needforspeed.com",SITE,"needforspeedheat"),
    title!("EA" => "battlefront2","Star Wars Battlefront II",true,"www.ea.com",SITE,"starwarsbattlefrontii"),
    title!("EA" => "titanfall2","Titanfall 2",true,"www.ea.com",SITE,"titanfall2"),
    title!("EA" => "f124","F1 24",true,"www.ea.com",SITE,"f1_24"),
    title!("EA" => "f125","F1 25",true,"www.ea.com",SITE,"f1_25"),
    title!("EA" => "ittakestwo","It Takes Two",true,"www.ea.com",SITE,"ittakestwo"),
    title!("EA" => "splitfiction","Split Fiction",true,"www.ea.com",SITE,"splitfiction"),
    title!("EA" => "skate","skate.",true,"www.ea.com",SITE,"skate"),
    title!("EA" => "madden26","Madden NFL 26",true,"www.ea.com",SITE,"madden26"),
    title!("EA" => "eawrc","EA Sports WRC",true,"www.ea.com",SITE,"wrc"),
    title!("EA" => "awayout","A Way Out",true,"www.ea.com",SITE,"awayout"),
    title!("rdr2","Red Dead Redemption 2",true,"rockstargames.com",SITE,"rdr2"),
    title!("eldenring","Elden Ring",true,"eldenring.com",SITE,"eldenring"),
    title!("helldivers2","Helldivers 2",true,"www.playstation.com",SITE,"helldivers2"),
    title!("palworld","Palworld",true,"www.pocketpair.jp",SITE,"palworld","palworld-win64-shipping"),
    title!("destiny2","Destiny 2",true,"www.bungie.net",SITE,"destiny2"),
    title!("warframe","Warframe",true,"www.warframe.com",SITE,"warframe.x64"),
    title!("hunt","Hunt: Showdown 1896",true,"www.huntshowdown.com",SITE,"huntgame","hunt"),
    title!("dbd","Dead by Daylight",true,"deadbydaylight.com",SITE,"deadbydaylight","deadbydaylight-win64-shipping"),
    title!("bg3","Baldur's Gate 3",true,"baldursgate3.game",SITE,"bg3","bg3_dx11","baldur's gate 3"),
    title!("cyberpunk","Cyberpunk 2077",true,"www.cyberpunk.net",SITE,"cyberpunk2077"),
    title!("witcher3","The Witcher 3: Wild Hunt",true,"www.thewitcher.com",SITE,"witcher3"),
    title!("cs2","Counter-Strike 2",true,"counter-strike.net",RELAY,"cs2"),
    title!("dota2","Dota 2",true,"dota2.com",RELAY,"dota2","dota2_osx64","dota2_linux64"),
    title!("rust","Rust",true,"rust.facepunch.com",HOST,"rustclient","rustclient.x86_64"),
    title!("repo","R.E.P.O.",true,"semiwork.se",HOST,"repo"),
    title!("phasmophobia","Phasmophobia",true,"kineticgames.co.uk",HOST,"phasmophobia"),
    title!("EA" => "bf","Battlefield",true,"battlefield.com",MATCH,"bf1","bf3","bf4","bfv","bf2042","bf6"),
    title!("cod","Call of Duty",true,"callofduty.com",MATCH,"cod","cod22","blackops3","modernwarfare","blackopscoldwar"),
    title!("EA" => "apex","Apex Legends",true,"apexlegends.com","Check Data Center on the title screen.","r5apex","r5apex_dx12"),
    title!("EA" => "fc","EA Sports FC",true,"ea.com",MATCH,"fc24","fc25","fc26","fc27"),
    title!("EA" => "ea","EA app",false,"ea.com",CLIENT,"eadesktop","ea app","ealauncher"),
    title!("Ubisoft" => "ubisoft","Ubisoft Connect",false,"ubisoftconnect.com",CLIENT,"ubisoftconnect","upc","uplaywebcore"),
    title!("ow2","Overwatch 2",true,"overwatch.blizzard.com",MATCH,"overwatch"),
    title!("wow","World of Warcraft",true,"worldofwarcraft.blizzard.com",REALM,"wow","wowclassic","wowclassict","world of warcraft","world of warcraft classic"),
    title!("bnet","Battle.net",false,"battle.net",CLIENT,"battle.net","battle.net launcher"),
    title!("valorant","Valorant",true,"playvalorant.com","Check the server list in your account shard.","valorant-win64-shipping","valorant"),
    title!("lol","League of Legends",true,"leagueoflegends.com",REALM,"league of legends","leagueoflegends"),
    title!("riot","Riot Client",false,"riotgames.com",CLIENT,"riotclientservices","riotclientux","riot client"),
    title!("fortnite","Fortnite",true,"fortnite.com","Check Matchmaking Region in game.","fortniteclient-win64-shipping","fortniteclient-mac-shipping","fortniteclient"),
    title!("epic","Epic Games",false,"epicgames.com",CLIENT,"epicgameslauncher","epicwebhelper"),
    title!("rocket","Rocket League",true,"rocketleague.com",MATCH,"rocketleague","rocketleague.x86_64"),
    title!("roblox","Roblox",true,"roblox.com",MATCH,"robloxplayerbeta","robloxplayer","roblox"),
    title!("faceit","FACEIT",false,"faceit.com",CLIENT,"faceit","faceitclient"),
    title!("pubg","PUBG",true,"pubg.com",MATCH,"tslgame"),
    title!("delta","Delta Force",true,"playdeltaforce.com",MATCH,"deltaforceclient-win64-shipping","deltaforceclient"),
    title!("arena","Arena Breakout",true,"arenabreakout.com",MATCH,"uagreygame","uagreygame-win64-shipping"),
    title!("marvel","Marvel Rivals",true,"marvelrivals.com",MATCH,"marvel-win64-shipping","marvelrivals"),
    title!("winds","Where Winds Meet",true,"wherewindsmeetgame.com",MATCH,"wwm","wherewindsmeet"),
    title!("HoYoverse" => "genshin","Genshin Impact",true,"genshin.hoyoverse.com",REALM,"genshinimpact","yuanshen"),
    title!("HoYoverse" => "hsr","Honkai: Star Rail",true,"hsr.hoyoverse.com",REALM,"starrail"),
    title!("HoYoverse" => "zzz","Zenless Zone Zero",true,"zenless.hoyoverse.com",REALM,"zenlesszonezero"),
    title!("HoYoverse" => "hi3","Honkai Impact 3rd",true,"honkaiimpact3.hoyoverse.com",REALM,"bh3"),
    title!("tof","Tower of Fantasy",true,"www.toweroffantasy-global.com",REALM,"qrsl","qrsl_dx12"),
    title!("Kuro Games" => "pgr","Punishing: Gray Raven",true,"pgr.kurogame.net",REALM,"pgr"),
    title!("endfield","Arknights: Endfield",true,"endfield.gryphline.com",REALM,"endfield"),
    title!("nikki","Infinity Nikki",true,"infinitynikki.infoldgames.com",REALM,"x6game-win64-shipping","infinitynikki"),
    title!("Kuro Games" => "waves","Wuthering Waves",true,"wutheringwaves.kurogames.com",REALM,"wuthering waves","wutheringwaves","wutheringwaves-win64-shipping"),
    title!("albion","Albion Online",true,"albiononline.com","Check the selected Americas, Asia or Europe world.","albion-online","albion-online.x86_64","albiononline"),
    title!("minecraft","Minecraft",true,"minecraft.net",HOST,"minecraft.windows","minecraft","minecraft.dungeons"),
    title!("gta","Grand Theft Auto V",true,"rockstargames.com",HOST,"gta5","gta5_enhanced"),
    title!("rockstar","Rockstar Games",false,"rockstargames.com",CLIENT,"rockstarservice","socialclubhelper","rockstar games launcher"),
    title!("war","War Thunder",true,"warthunder.com","Check the selected game server regions.","aces","aces64","war thunder"),
    title!("arc","ARC Raiders",true,"arcraiders.com",MATCH,"pioneergame","pioneergame-win64-shipping","arcraiders"),
    Title {group:Group::Communication, ..title!("discord","Discord",false,"discord.com","Voice region can differ from the service edge.","discord","discordcanary","discordptb")},
    Title {group:Group::Streaming, ..title!("spotify","Spotify",false,"spotify.com",CLIENT,"spotify")},
    Title {group:Group::Streaming, ..title!("soundcloud","SoundCloud",false,"soundcloud.com",CLIENT,"soundcloud")},
    title!("xbox","Xbox",false,"xbox.com",CLIENT,"xboxpcapp","xboxapp","gamingapp"),
    title!("gfn","NVIDIA / GeForce NOW",false,"geforce.com","Check server location in the streaming client.","geforcenow","geforcenowstreamer"),
    app!(Communication, "telegram", "Telegram", ["web.telegram.org","telegram.org"], ["telegram","telegram-desktop","telegram desktop"]),
    app!(Communication, "whatsapp", "WhatsApp", ["web.whatsapp.com","whatsapp.com","www.whatsapp.com"], ["whatsapp","whatsappbeta","whatsapp helper"]),
    app!(Communication, "signal", "Signal", ["signal.org"], ["signal","signal-desktop","signal helper"]),
    app!(Communication, "slack", "Slack", ["app.slack.com","slack.com"], ["slack","slack helper"]),
    app!(Communication, "teams", "Microsoft Teams", ["teams.microsoft.com","teams.live.com"], ["ms-teams","teams","microsoft teams","microsoft teams helper"]),
    app!(Communication, "zoom", "Zoom", ["zoom.us","app.zoom.us"], ["zoom","zoom.us","zoom workplace"]),
    app!(Communication, "meet", "Google Meet", ["meet.google.com"], []),
    app!(Communication, "messenger", "Messenger", ["messenger.com","www.messenger.com"], ["messenger","messenger helper"]),
    app!(Communication, "viber", "Viber", ["www.viber.com"], ["viber"]),
    app!(Communication, "line", "LINE", ["line.me"], ["lineapp"]),
    app!(Communication, "element", "Element", ["app.element.io"], ["element-desktop","element helper"]),
    app!(Communication, "wechat", "WeChat", ["www.wechat.com","web.wechat.com"], ["wechat","weixin"]),
    app!(Communication, "webex", "Webex", ["web.webex.com","www.webex.com"], ["webex","ciscocollabhost"]),
    app!(Social, "instagram", "Instagram", ["www.instagram.com","instagram.com"], ["instagram"]),
    app!(Social, "facebook", "Facebook", ["www.facebook.com","facebook.com","m.facebook.com"], ["facebook"]),
    app!(Social, "threads", "Threads", ["www.threads.com","threads.com","threads.net"], []),
    app!(Social, "x-social", "X / Twitter", ["x.com","www.x.com","twitter.com"], ["twitter"]),
    app!(Social, "tiktok", "TikTok", ["www.tiktok.com","tiktok.com"], ["tiktok"]),
    app!(Social, "reddit", "Reddit", ["www.reddit.com","reddit.com","old.reddit.com"], []),
    app!(Social, "linkedin", "LinkedIn", ["www.linkedin.com","linkedin.com"], []),
    app!(Social, "snapchat", "Snapchat", ["web.snapchat.com","www.snapchat.com"], ["snapchat"]),
    app!(Social, "pinterest", "Pinterest", ["www.pinterest.com","pinterest.com"], []),
    app!(Social, "bluesky", "Bluesky", ["bsky.app"], []),
    app!(Social, "mastodon", "Mastodon", ["mastodon.social"], []),
    app!(Social, "tumblr", "Tumblr", ["www.tumblr.com","tumblr.com"], []),
    app!(Social, "vk", "VK", ["vk.com","m.vk.com"], []),
    app!(Social, "quora", "Quora", ["www.quora.com","quora.com"], []),
    app!(Social, "medium", "Medium", ["medium.com"], []),
    app!(Ai, "chatgpt", "ChatGPT", ["chatgpt.com","chat.openai.com"], ["chatgpt","chatgpt helper"]),
    app!(Ai, "codex", "Codex", ["developers.openai.com"], ["codex","codex helper","codex-x86_64-pc-windows-msvc","codex-aarch64-apple-darwin","codex-x86_64-unknown-linux-musl"]),
    app!(Ai, "claude", "Claude", ["claude.ai"], ["claude desktop","claude helper"]),
    app!(Ai, "claude-code", "Claude Code", ["code.claude.com"], ["claude","claude-code"]),
    app!(Ai, "opencode", "OpenCode", ["opencode.ai"], ["opencode","opencode-cli","opencode desktop"]),
    app!(Ai, "zcode", "ZCode", ["zcode.z.ai"], ["zcode","zcode helper"]),
    app!(Ai, "antigravity", "Antigravity", ["antigravity.google"], ["antigravity","antigravity helper"]),
    app!(Ai, "cursor", "Cursor", ["cursor.com"], ["cursor","cursor helper"]),
    app!(Ai, "gemini", "Gemini", ["gemini.google.com"], ["gemini-cli"]),
    app!(Ai, "copilot", "Microsoft Copilot", ["copilot.microsoft.com"], ["copilot"]),
    app!(Ai, "perplexity", "Perplexity", ["www.perplexity.ai","perplexity.ai"], ["perplexity"]),
    app!(Ai, "deepseek", "DeepSeek", ["chat.deepseek.com"], []),
    app!(Ai, "grok", "Grok", ["grok.com"], []),
    app!(Ai, "mistral", "Le Chat", ["chat.mistral.ai"], []),
    app!(Development, "docker", "Docker", ["hub.docker.com","docs.docker.com"], ["docker","dockerd","docker desktop","com.docker.backend","docker desktop helper"]),
    app!(Development, "git", "Git", ["git-scm.com"], ["git","git-remote-https","git-remote-http"]),
    app!(Development, "github", "GitHub", ["github.com","gist.github.com"], ["githubdesktop","github desktop","github desktop helper"]),
    app!(Development, "gitlab", "GitLab", ["gitlab.com"], ["glab"]),
    app!(Development, "vscode", "Visual Studio Code", ["vscode.dev","code.visualstudio.com"], ["visual studio code","code helper"]),
    app!(Development, "npm", "npm", ["www.npmjs.com","registry.npmjs.org"], ["npm","pnpm"]),
    app!(Development, "cargo", "Cargo", ["crates.io","index.crates.io"], ["cargo"]),
    app!(Development, "postman", "Postman", ["www.postman.com","web.postman.co"], ["postman","postman helper"]),
    app!(Streaming, "youtube", "YouTube", ["www.youtube.com","youtube.com","m.youtube.com","music.youtube.com"], ["youtube"]),
    app!(Streaming, "twitch", "Twitch", ["www.twitch.tv","twitch.tv"], ["twitch"]),
    app!(Streaming, "netflix", "Netflix", ["www.netflix.com","netflix.com"], ["netflix"]),
    app!(Streaming, "primevideo", "Prime Video", ["www.primevideo.com","primevideo.com"], []),
    app!(Streaming, "disneyplus", "Disney+", ["www.disneyplus.com","disneyplus.com"], []),
    app!(Streaming, "vimeo", "Vimeo", ["vimeo.com","player.vimeo.com"], []),
    app!(Streaming, "kick", "Kick", ["kick.com"], []),
    app!(Streaming, "aparat", "Aparat", ["www.aparat.com","aparat.com"], []),
    app!(Downloads, "qbittorrent", "qBittorrent", ["www.qbittorrent.org"], ["qbittorrent","qbittorrent-nox"]),
    app!(Downloads, "transmission", "Transmission", ["transmissionbt.com"], ["transmission-gtk","transmission-daemon","transmission-qt"]),
    app!(Downloads, "jdownloader", "JDownloader", ["jdownloader.org"], ["jdownloader","jdownloader2"]),
    app!(Downloads, "onedrive", "OneDrive", ["onedrive.live.com"], ["onedrive"]),
    app!(Downloads, "dropbox", "Dropbox", ["www.dropbox.com","dropbox.com"], ["dropbox","dropbox helper"]),
    app!(Downloads, "gdrive", "Google Drive", ["drive.google.com"], ["google drive","googledrivefs"]),
    app!(Downloads, "aria2", "aria2", ["aria2.github.io"], ["aria2c"]),
    app!(Communication, "anydesk", "AnyDesk", ["anydesk.com","www.anydesk.com"], ["anydesk","anydeskservice"]),
    title!("lan","LAN",false,"","Local network. No public latency target or VPN override.",),
];

/// Match an executable basename without reading process arguments or using substrings.
pub fn identify(command: &str) -> Option<&'static Title> {
    let path = command.trim().replace('\\', "/").to_ascii_lowercase();
    let file = path.rsplit('/').next()?;
    let name = file.strip_suffix(".exe").unwrap_or(file);
    // Desktop chat clients also open sockets in their own helper processes.
    // Accept only complete names, never a generic Electron helper.
    let name = match name {
        "discord ptb" | "discord canary" => "discord",
        _ => match name.split_once(" helper") {
            Some((
                "discord" | "discordptb" | "discordcanary" | "discord ptb" | "discord canary",
                "" | " (renderer)" | " (gpu)" | " (plugin)",
            )) => "discord",
            _ => name,
        },
    };
    let special = match name {
        "claude" if path.contains("/claude.app/") || path.contains("/anthropicclaude/") => "claude",
        "code" if path.contains("/microsoft vs code/") || path.contains("/share/code/") => "vscode",
        "pathofexilesteam" | "pathofexile" | "pathofexile_x64steam" | "pathofexile_x64"
            if path.contains("/path of exile 2/") || path.contains("/pathofexile2/") =>
        {
            "poe2"
        }
        "client-win64-shipping"
            if path.split('/').any(|part| {
                matches!(
                    part,
                    "wuthering waves" | "wuthering waves game" | "wuthering waves.app"
                )
            }) =>
        {
            "waves"
        }
        "launcher" if path.contains("/rockstar games/") => "rockstar",
        "discovery" | "discovery-d" | "discovery-e"
            if path.contains('/')
                && !path.contains("/the finals/")
                && !path.contains("/thefinals/")
                && !path.contains("/the-finals/")
                && !path.contains("/the_finals/")
                && !path.contains("/discovery/binaries/") =>
        {
            return None;
        }
        "bh3" | "qrsl" | "pgr" | "repo" | "cod" | "aces" | "wwm" | "upc" | "civ2"
        | "colonization" | "mk10" | "mk11" | "mk12" | "mkke" | "1701" | "grw" | "grb" | "hunt"
        | "wrc" | "skate" | "bg3"
            if !file.ends_with(".exe") =>
        {
            return None;
        }
        _ => {
            static ALIASES: std::sync::OnceLock<
                std::collections::HashMap<&'static str, &'static Title>,
            > = std::sync::OnceLock::new();
            return ALIASES
                .get_or_init(|| {
                    TITLES
                        .iter()
                        .flat_map(|title| title.aliases.iter().map(move |&alias| (alias, title)))
                        .collect()
                })
                .get(name)
                .copied();
        }
    };
    TITLES.iter().find(|t| t.id == special)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discord_uses_only_exact_client_and_helper_names() {
        for command in [
            "Discord.exe",
            "Discord PTB",
            "DiscordCanary Helper",
            "Discord Helper (Renderer)",
            "/opt/discord/Discord Helper",
        ] {
            assert_eq!(identify(command).map(|t| t.id), Some("discord"));
        }
        for command in [
            "Discord Helper Tool",
            "Electron Helper",
            "Browser Helper (Renderer)",
            "DiscordUpdater.exe",
        ] {
            assert!(identify(command).is_none());
        }
    }

    #[test]
    fn fighting_and_strategy_titles_distinguish_editions_and_renderers() {
        for (command, id) in [
            ("TekkenGame-Win64-Shipping.exe", "tekken7"),
            (
                r"C:\Games\TEKKEN 8\Polaris\Binaries\Win64\Polaris-Win64-Shipping.exe",
                "tekken8",
            ),
            ("MK12.exe", "mk1"),
            ("MK11_DX12.exe", "mk11"),
            ("MK10.exe", "mkx"),
            ("MKKE.exe", "mk9"),
            ("MKHDGame.exe", "mkak"),
            ("mk_legacy_kollection.exe", "mklegacy"),
            ("Civ2.exe", "civ2"),
            ("Civ3Conquests.exe", "civ3"),
            ("Civ4BeyondSword.exe", "civ4"),
            ("Colonization.exe", "civ4col"),
            ("CivilizationV_DX11.exe", "civ5"),
            ("/games/Civ5XP", "civ5"),
            ("CivBE_Exe", "civbe"),
            ("CivilizationVI_DX12.exe", "civ6"),
            ("Civ6Sub", "civ6"),
            ("/Applications/Civ6.app/Contents/MacOS/Civ6_Exe", "civ6"),
            ("Civ7_Win64_DX12_FinalRelease.exe", "civ7"),
            ("Civ7_Win64_Vulkan_FinalRelease.exe", "civ7"),
            ("Civ7_linux_Vulkan_FinalRelease", "civ7"),
            ("CivilizationVII.app/Contents/MacOS/CivilizationVII", "civ7"),
        ] {
            let title = identify(command).unwrap_or_else(|| panic!("missing {command}"));
            assert!(title.game);
            assert_eq!(title.id, id, "{command}");
        }
        for other in [
            "Launcher.exe",
            "LaunchPad.exe",
            "Polaris.exe",
            "MKXLauncher.exe",
            "MK12.exe.bak",
            "Civ7_linux_Vulkan.sh",
            "dosbox.exe",
            "Civ2",
            "mk12",
        ] {
            assert!(identify(other).is_none(), "{other}");
        }
    }

    #[test]
    fn publisher_titles_match_game_binaries_and_ignore_shared_helpers() {
        for (command, id) in [
            ("Anno117.exe", "anno117"),
            ("Anno1800.exe", "anno1800"),
            ("Anno2205.exe", "anno2205"),
            ("Anno5.exe", "anno2070"),
            ("Anno1404Addon.exe", "anno1404"),
            ("Anno1701.exe", "anno1701"),
            ("Anno1503.exe", "anno1503"),
            ("Anno1602.exe", "anno1602"),
            (r"C:\Games\GRB_vulkan.exe", "grb"),
            ("WWE2K26_x64.exe", "wwe2k26"),
            ("NBA2K26.exe", "nba2k26"),
            ("F1_25.exe", "f125"),
            ("/games/Palworld-Win64-Shipping.exe", "palworld"),
            ("TS4_DX9_x64.exe", "sims4"),
            ("bg3_dx11.exe", "bg3"),
        ] {
            assert_eq!(identify(command).map(|t| t.id), Some(id), "{command}");
        }
        for other in [
            "Anno1602Editor.exe",
            "Anno1800.exe.bak",
            "Game.exe",
            "Addon.exe",
            "TheDivision2Launcher.exe",
            "Launcher.exe",
            "start_protected_game.exe",
            "EACLaunch.exe",
            "EAAntiCheat.GameServiceLauncher.exe",
            "1701",
            "hunt",
            "grw",
            "wrc",
            "skate",
        ] {
            assert!(identify(other).is_none(), "{other}");
        }
    }

    #[test]
    fn gaming_shared_client_needs_the_actual_game_directory() {
        for folder in [
            "Wuthering Waves",
            "Wuthering Waves Game",
            "Wuthering Waves.app",
        ] {
            let path = format!("D:/Games/{folder}/Client/Binaries/Win64/Client-Win64-Shipping.exe");
            assert_eq!(identify(&path).map(|t| t.id), Some("waves"));
        }
        assert!(identify("D:/Games/Wuthering Waves Tools/Client-Win64-Shipping.exe").is_none());
        assert!(identify("Client-Win64-Shipping.exe").is_none());
    }

    #[test]
    fn action_rpg_clients_are_distinct_from_launchers() {
        for (command, id) in [
            (r"C:\Games\Genshin Impact game\GenshinImpact.exe", "genshin"),
            ("YuanShen.exe", "genshin"),
            ("StarRail.exe", "hsr"),
            ("ZenlessZoneZero.exe", "zzz"),
            ("BH3.exe", "hi3"),
            ("QRSL_dx12.exe", "tof"),
            ("PGR.exe", "pgr"),
            ("Endfield.exe", "endfield"),
            ("X6Game-Win64-Shipping.exe", "nikki"),
        ] {
            let game = identify(command).unwrap();
            assert!(game.game);
            assert_eq!(game.id, id);
        }
        for other in [
            "HoYoPlay.exe",
            "launcher.exe",
            "GenshinImpactLauncher.exe",
            "EndLauncher.exe",
            "pgr",
            "qrsl",
            "bh3",
        ] {
            assert!(identify(other).is_none());
        }
    }

    #[test]
    fn exact_names_and_ambiguous_clients() {
        for (command, id) in [
            (r"C:\Games\Path of Exile 2\PathOfExileSteam.exe", "poe2"),
            ("/games/THE FINALS/Discovery.exe", "finals"),
            ("D:/Games/THE_FINALS/Discovery.exe", "finals"),
            ("D:/Games/Discovery/Binaries/Win64/Discovery.exe", "finals"),
            (
                r"C:\Program Files (x86)\Steam\steamapps\common\The Finals\Discovery\Binaries\Win64\Discovery-d.exe",
                "finals",
            ),
            (
                r"C:\Program Files (x86)\Steam\steamapps\common\The Finals\Discovery\Binaries\Win64\Discovery-e.exe",
                "finals",
            ),
            ("Discovery-Win64-Shipping.exe", "finals"),
            ("Discovery.exe", "finals"),
            ("Discovery", "finals"),
            ("Discovery-d.exe", "finals"),
            ("Discovery-e.exe", "finals"),
            ("Discovery-d", "finals"),
            ("Discovery-e", "finals"),
            ("RainbowSix_DX11.exe", "siege"),
            ("/opt/Steam.app/Contents/MacOS/steam_osx", "steam"),
            ("steam", "steam"),
            ("AnyDesk.exe", "anydesk"),
            ("AnyDeskService.exe", "anydesk"),
        ] {
            assert_eq!(identify(command).map(|t| t.id), Some(id));
        }
        for unrelated in [
            "java",
            "D:/Tools/Discovery.exe",
            "D:/Tools/Discovery-d.exe",
            "D:/Tools/Discovery-e.exe",
            "launcher.exe",
            "PathOfExile.exe",
            "notsteam",
            "browser --steam",
        ] {
            assert!(identify(unrelated).is_none());
        }
        let mut ids = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        assert_eq!(TITLES.len(), 201);
        let mut hosts = std::collections::HashSet::new();
        for title in TITLES {
            for host in title.web {
                assert!(hosts.insert(host));
                assert_eq!(web_app(host), Some(title.id));
            }
        }
        assert_eq!(
            identify("/Applications/Claude.app/Contents/MacOS/Claude")
                .unwrap()
                .id,
            "claude"
        );
        for generic in [
            "node",
            "python",
            "java",
            "code",
            "electron",
            "x",
            "docker-update",
            "telegram-backup",
        ] {
            assert!(identify(generic).is_none());
        }
        for title in TITLES {
            assert!(ids.insert(title.id));
            if title.id.starts_with("anno") || title.id == "siege" {
                assert_eq!(title.publisher, Some("Ubisoft"));
            }
            if title.id.starts_with("nba2k") || title.id == "civ7" {
                assert_eq!(title.publisher, Some("2K"));
            }
            if matches!(title.id, "fc" | "bf" | "ea" | "sims4") {
                assert_eq!(title.publisher, Some("EA"));
            }
            for name in title.aliases {
                assert!(names.insert(name));
                assert_eq!(
                    identify(&format!("{name}.exe")).map(|t| t.id),
                    Some(title.id),
                    "{name}"
                );
            }
            assert!(title.id == "lan" || !title.service.is_empty());
        }
    }
}
