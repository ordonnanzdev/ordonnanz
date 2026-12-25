import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { screenById } from "../navigation";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import { testingApi, type GamingStatus } from "../daemonApi";
import { filterLibrary, defaultFilters } from "./GamingFilters";
import { visibleFlows } from "./GamingConnections";
import sources from "./gamingIconSources.json";
import { GamingIcon } from "./GamingIcon";
import { hasObservedHost } from "./GamingServices";
import { gamingChoices } from "./GamingCombo";
import { GamingPriorityOverview, priorityForTitle, prioritizedTitleIds } from "./GamingPriority";
import { featuredTitle, gamingActivity, gamingPanelKeys, GamingScreen, timeService } from "./GamingScreen";

const initial: GamingStatus = {
  active: true, measured_groups: true, available: true, enabled: true, update_seconds: 0,
  titles: [
    {id:"steam", name:"Steam", running:true, game:false, service:"store.example", region:"Service edge"},
    {id:"poe2", name:"Path of Exile 2", running:true, game:true, service:"game.example", region:"Gateway"},
  ],
  flows:[{id:1, title:"poe2", destination:"192.0.2.1:1234", transport:"udp", outbound:"exit-a", priority:true,
    first_reply_ms:26, bytes_up:50, bytes_down:90, stage:"gaming", region_hint:"eu-west-1"}],
};

describe("Gaming", () => {
  it("keeps the existing shortcut destination and separates the optimizer groups", () => {
    expect(screenById("gaming").title).toBe("Optimizer");
    const app = initial.titles[0]!;
    const titles: GamingStatus["titles"] = [
      {...app, id:"telegram", name:"Telegram", group:"communication", native:true},
      {...app, id:"whatsapp", name:"WhatsApp", group:"communication", native:true},
      {...app, id:"reddit", name:"Reddit", group:"social", native:false},
      {...app, id:"codex", name:"Codex", group:"ai", native:true},
      {...initial.titles[1]!, group:"gaming"},
    ];
    expect(filterLibrary(titles,{...defaultFilters,group:"communication"},new Set(),new Set())
      .map(t=>t.id)).toEqual(["telegram","whatsapp"]);
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...initial, profile:"developer", titles, flows:[
        {...initial.flows[0]!, title:"codex", transport:"tcp", priority:false, focus:"responsive"},
      ]}} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    for (const label of ["Overview","Gaming","Communication","Social","AI &amp; Agents","Developer","Short replies","Include in Custom preset","Traffic preset"]) {
      expect(html).toContain(label);
    }
    expect(html).not.toContain("Pause Windows Update");
  });

  it("shows service lists and uncertain browser matches separately", () => {
    const title = {...initial.titles[0]!, id:"telegram", name:"Telegram", geo_tags:["geosite-telegram","geoip-telegram"]};
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...initial, titles:[title], geo_loaded:["geoip-telegram"], flows:[
        {...initial.flows[0]!, title:title.id, source:"web", geo_match:"geoip", priority:false},
      ]}} platform="windows"/>
    </I18nProvider></ThemeProvider>);
    for (const label of ["Browser detection lists","GeoIP estimate","geosite-telegram","Loaded","Missing","Load missing lists"]) expect(html).toContain(label);
  });

  it("does not offer unsupported preset writes to older daemons", () => {
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={initial} platform="macos"/>
    </I18nProvider></ThemeProvider>);
    expect(html).not.toContain("Load missing lists");
    expect(html).not.toContain("Traffic preset");
    expect(html).toContain("Priority overview");
    expect(html).toContain("Preset information is not available from the current core");
    expect(html).toContain('aria-label="Optimizer views"');
    expect(html).toContain('aria-orientation="horizontal"');
    expect(html).toMatch(/role="tab"[^>]*>.*?data-icon="gauge"/);
    expect(html).toMatch(/role="tab"[^>]*>.*?data-icon="layers"/);
    expect(html).toContain('class="optimizer-categories ui-segmented"');
    expect(html).toContain('aria-label="Activity category"');
    expect(html).not.toContain("Always prioritize");
    expect(html).toContain("Priority for this game");
  });
  it("separates app and web sockets while keeping one total for the title", () => {
    const socket = {...initial.flows[0]!, title:"discord", priority:false};
    const status: GamingStatus = {...initial,
      titles: [{id:"discord", name:"Discord", game:false, running:true, service:"chat.example", region:"Relay"}],
      flows: [{...socket, source:"app"}, {...socket, id:2, source:"web", interactive:true},
        {...socket, id:3, transport:"tcp", source:"web"}],
    };
    expect(visibleFlows(status.flows, "udp", "", "", "web").map(f=>f.id)).toEqual([2]);
    expect(visibleFlows(status.flows, "", "", "", "app").map(f=>f.id)).toEqual([1]);
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={status} platform="windows"/>
    </I18nProvider></ThemeProvider>);
    expect(html).toContain("App · 1  /  Web · 2");
    expect(html).toContain("<dt>Connections</dt><dd>3</dd>");
    expect(html).toContain("<dt>TCP</dt><dd>1</dd>");
    expect(html).toContain("All sources");
    expect(html).toContain("Web matches a browser connection");
  });
  it("shows identified proxy traffic without enabling the TUN test", () => {
    const status = {...initial, active:false, flows:[{...initial.flows[0]!, priority:false}]};
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={status} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    expect(html).toContain("<dt>Connections</dt><dd>1</dd>");
    expect(html).toContain("<dt>TCP</dt><dd>0</dd>");
    expect(html).toContain("<dt>UDP</dt><dd>1</dd>");
    expect(html.match(/<button\b.*?<\/button>/g)?.find(b => b.includes("Test latency"))).toContain("disabled");
  });
  it("uses only bundled artwork and falls back to text for custom or missing titles", () => {
    for (const id of ["poe2", "discord", "steam", "genshin", "hsr", "hi3", "zzz", "pgr", "tof", "nikki", "endfield"]) {
      const icon = renderToStaticMarkup(<GamingIcon title={{id, name:id}}/>);
      expect(icon).toContain(id + ".webp");
      expect(icon).toContain('alt=""');
      expect(icon).not.toContain("https:");
    }
    const fallback = (id: string) => renderToStaticMarkup(<GamingIcon title={{id,name:"Example"}}/>);
    for (const id of ["civ2","telegram","whatsapp","chatgpt","codex","opencode","zcode","docker","instagram"]) {
      expect(fallback(id)).toContain(id + ".webp");
    }
    expect(fallback("custom:https://example.invalid")).toContain(">E<");
    expect(fallback("unknown")).not.toContain("<img");
  });
  it("requires a source for every bundled icon and labels only real images", () => {
    const ids = Object.keys(import.meta.glob("../assets/gaming/*.webp"))
      .map(path => path.split("/").pop()!.replace(/\.webp$/, ""));
    expect(Object.keys(sources).sort()).toEqual(ids.sort());
    for (const [id, source] of Object.entries(sources)) {
      expect(["Original","Unofficial"]).toContain(source);
      const html = renderToStaticMarkup(<GamingIcon title={{id,name:id}} caption/>);
      expect(html).toContain('aria-label="' + source + ' icon"');
      expect(html).toContain(">" + source + "</span>");
    }
    expect(sources.aria2).toBe("Unofficial");
    expect(sources.telegram).toBe("Original");
    expect(renderToStaticMarkup(<GamingIcon title={{id:"custom:ea",name:"EA"}} caption/>))
      .not.toContain("game-icon-source");
  });
  it("keeps concurrent game, chat and launcher sockets separate even when a title closes", () => {
    const socket = initial.flows[0]!;
    const concurrent: GamingStatus = {
      ...initial,
      titles: [...initial.titles, {id:"discord", name:"Discord", game:false, running:true, service:"chat.example", region:"Relay"}],
      flows: [
        {...socket, id:2, title:"steam", priority:false, transport:"tcp"},
        {...socket, id:3, title:"discord", priority:false, interactive:true},
        {...socket, id:4, title:"discord", priority:false, transport:"tcp"},
        socket,
      ],
    };
    expect(gamingActivity(concurrent).map(a => [a.title.id, a.flows.length, a.priority, a.interactive]))
      .toEqual([["poe2",1,true,false],["discord",2,false,true],["steam",1,false,false]]);
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={concurrent} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    for (const label of ["Game priority","Interactive UDP","Standard","Discord","Steam","Path of Exile 2"]) expect(html).toContain(label);
    expect(html.match(/class="game-activity"/g)).toHaveLength(3);
    expect(html).toContain("<dt>Connections</dt>");
    expect(html).toContain("Received");
    expect(html).toContain("Title settings");
    const titleSettingsAt = html.indexOf("Title settings");
    expect(html.slice(html.lastIndexOf("<h2", titleSettingsAt), titleSettingsAt))
      .toContain("game-title-heading");
    expect(html.lastIndexOf("game-icon game-icon--caption", titleSettingsAt))
      .toBeGreaterThan(html.lastIndexOf("<h2", titleSettingsAt));
    const after = {...concurrent, titles: concurrent.titles.filter(t=>!t.game), flows: concurrent.flows.filter(f=>f.title!=="poe2")};
    expect(featuredTitle(after)?.id).toBe("discord");
    expect(gamingActivity(after)).toHaveLength(2);
  });
  it("keeps recommendations separate from the manual choice and shows failed services", () => {
    const route = {title:"steam", category:"downloads", token:"session-1", host:"cdn.steamcontent.com",address:"192.0.2.1:443",
      tested:true,checking:false,cooldown:false,fresh:true,direct_ms:50,vpn_ms:145,recommended:true,outbound:null};
    const render = (status: GamingStatus) => renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={status} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    const selectedGame = render({...initial, downloads:[route]});
    expect(selectedGame).toContain("Game connections");
    expect(selectedGame).not.toContain("cdn.steamcontent.com");
    const steam = {...initial, titles:initial.titles.filter(t => t.id==="steam"), flows:[]};
    const available = {...steam, downloads:[route]};
    const html = render(available);
    for (const label of ["View results","Use direct","public IP","cdn.steamcontent.com","50 ms","145 ms"]) expect(html).toContain(label);
    const denied = {...route,token:"store",category:"store",host:"store.steampowered.com",recommended:false,direct_status:"403",vpn_status:"200"};
    const services = render({...steam,downloads:[route,denied]});
    for (const label of ["Store","Sign-in","Online API","Community","Downloads","HTTP 403","HTTP 200"]) expect(services).toContain(label);
    expect(services.match(/Use direct/g)).toHaveLength(2);
    expect(render({...steam,downloads:[{...denied,direct_status:"timeout",direct_ms:null}]})).toContain("Only VPN returned HTTP headers");
    expect(render({...steam,downloads:[{...denied,policy:"blocked"}]})).toContain("Blocked by your routing rules");
    for (const change of [{fresh:false},{checking:true},{policy:"blocked" as const}]) {
      expect(render({...steam,downloads:[{...route,...change}]})).not.toContain("Use direct");
    }
    const enabled = render({...steam,downloads:[{...route,outbound:"direct-steam-downloads"}]});
    expect(enabled).toContain("Remove direct route");
    expect(enabled).toContain("direct-steam-downloads");
    expect(render({...available,active:false})).not.toContain("Service routes");
    expect(render(initial)).not.toContain("Compare with direct");
  });
  it("keeps historical Discord checks separate from DNS eligibility and active voice", () => {
    const title = {id:"discord", name:"Discord", game:false, running:true, service:"discord.com", region:"Voice"};
    const route = {title:title.id, category:"voice", host:"weu.discord.media", token:"voice", address:"192.0.2.9:443",
      tested:true,checking:false,cooldown:false,fresh:false,direct_ms:null,vpn_ms:577,recommended:false,outbound:null,
      vpn_status:"404",direct_status:"tls"};
    const render = (r: typeof route) => renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...initial,titles:[title],flows:[],downloads:[r]}} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    const stale = render(route);
    for (const text of ["Previous results","HTTP 404","TLS failed","DNS match unavailable"]) expect(stale).toContain(text);
    expect(stale).not.toContain("Use direct");
    expect(render({...route,fresh:true})).toContain("View results");
    expect(render({...route,fresh:true,checking:true})).toContain("Comparing");
    expect(render({...route,fresh:true,tested:false})).toContain("Test address");
  });
  it("offers a domain preview without a connection and scopes pending rules to the title", () => {
    const rule = {title:"poe2",host:"game.example",category:"service",token:"next-game",subdomains:false,enabled:false};
    const render = (enabled:boolean) => renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...initial,active:false,domain_routes:[{...rule,enabled},
        {...rule,title:"steam",host:"store.example",token:"next-store"}],
        optimizer_direct_domains:[{host:"game.example",subdomains:false}]}} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    const html = render(false);
    expect(html).toContain("No eligible address observed");
    expect(html).toContain("Add by domain");
    expect(html).not.toContain("store.example");
    expect(html).toContain("Compare with direct");
    expect(html).toContain("VPN by default");
    expect(html).not.toContain('role="dialog"');
    expect(html).not.toContain("Confirm for next TUN session");
    expect(html).toContain("Direct domain rules are saved on this device and apply the next time TUN connects.");
    expect(html).toContain("Removing a domain rule here returns it to normal routing");
    expect(html).toContain("deleting its routing rule elsewhere is restored automatically");
    expect(render(true)).toContain("Remove domain rule");
  });
  it("keeps unseen sibling domains pending and respects DNS label boundaries", () => {
    const rule = {title:"discord", category:"updates", token:"a", enabled:false, subdomains:false, host:"updates.discord.com"};
    const observed = [{host:"dl.discordapp.net"}];
    expect(hasObservedHost(rule, observed)).toBe(false);
    expect(hasObservedHost({...rule,host:"dl.discordapp.net"}, observed)).toBe(true);
    const voice = {...rule, category:"voice", host:"discord.media", subdomains:true};
    expect(hasObservedHost(voice, [{host:"notdiscord.media"}])).toBe(false);
    expect(hasObservedHost(voice, [{host:"region-42.discord.media"}])).toBe(true);
    expect(hasObservedHost({...voice, subdomains:false}, [{host:"region-42.discord.media"}])).toBe(false);
  });
  it("shows separate Discord domains and explains the scope of regional voice routing", () => {
    const title = {id:"discord", name:"Discord", game:false, running:true, service:"discord.com", region:"Voice"};
    const domain_routes = [
      ["invites","discord.gg"], ["gateway","gateway.discord.gg"], ["voice","discord.media"],
      ["attachments","cdn.discordapp.com"], ["media","media.discordapp.net"], ["updates","updates.discord.com"],
    ].map(([category,host]) => ({title:title.id, category, host, token:host, subdomains:category==="voice", enabled:false}));
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...initial,active:false,titles:[title],flows:[],domain_routes}} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    for (const label of ["Invites","Gateway","Voice signaling","*.discord.media","Attachments","Media proxy","Updates","UDP voice"]) {
      expect(html).toContain(label);
    }
    expect(html).not.toContain("*.discord.gg");
    expect(html.match(/Add by domain/g)).toHaveLength(6);
  });
  it("orders the title dropdown by display name and edition without changing region or source order", () => {
    const choices = [
      {id:"a", name:"TEKKEN 10"}, {id:"b", name:"tekken 8"},
      {id:"steam", name:"Steam"}, {id:"custom:alpha", name:"alpha"},
    ];
    expect(gamingChoices(choices, "").map(t => t.name)).toEqual(["alpha", "Steam", "tekken 8", "TEKKEN 10"]);
    expect(gamingChoices(choices, "TEK").map(t => t.id)).toEqual(["b", "a"]);
    expect(gamingChoices(choices, "", "region").map(t => t.id)).toEqual(["a", "b", "steam", "custom:alpha"]);
    expect(choices[0].id).toBe("a");
  });
  it("finds RPGs by short ID and without the display colon", () => {
    const titles = [{id:"hsr",name:"Honkai: Star Rail"}, {id:"hi3",name:"Honkai Impact 3rd"}];
    for (const query of ["hsr", "Honkai Star Rail", "Honkai: Star Rail"]) {
      expect(gamingChoices(titles,query)).toEqual([titles[0]]);
    }
  });
  it("finds series names, spelling variants and numbered editions", () => {
    const choices = [
      {id:"civ6",name:"Civilization VI"}, {id:"civ7",name:"Civilization VII"},
      {id:"mk11",name:"Mortal Kombat 11"}, {id:"mk1",name:"Mortal Kombat 1"},
      {id:"tekken8",name:"TEKKEN 8"},
    ];
    for (const [query,id] of [["civ 7","civ7"],["Civilization 6","civ6"],["civ VII","civ7"],
      ["Mortal Combat","mk1"],["MK 1","mk1"],["Tekken8","tekken8"]]) {
      expect(gamingChoices(choices,query)[0]?.id).toBe(id);
    }
    expect(gamingChoices(choices,"Civ")).toHaveLength(2);
  });
  it("shows a shared website result but keeps live connections specific to the game", () => {
    const titles = ["tekken8","tekken7"].map(id => ({
      id, name:id, service:"tekken.com", running:true, game:true, region:"Opponent",
    }));
    const domain_routes = titles.map(t => ({title:t.id, category:"service", host:t.service,
      token:"same", enabled:false, subdomains:false}));
    const downloads = [{title:"tekken7",category:"service",host:"tekken.com",token:"address",address:"192.0.2.1:443",
      tested:true,checking:false,cooldown:false,fresh:true,direct_ms:71,vpn_ms:145,recommended:true,outbound:null}];
    const flows = [{...initial.flows[0],title:"tekken7",destination:"192.0.2.5:7890"}];
    const status = {...initial,titles,domain_routes,downloads,flows};
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...status,flows:[{...flows[0],id:5,title:"tekken8",destination:"192.0.2.6:7890"},...flows]}} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    expect(html).toContain("71 ms");
    expect(html).toContain("shared website");
    expect(html).toContain("192.0.2.6:7890");
    expect(html).not.toContain("192.0.2.5:7890");
  });
  it("combines type, publisher, saved and live filters without changing the source", () => {
    const titles = [
      {...initial.titles[0],id:"ubisoft",publisher:"Ubisoft"},
      {...initial.titles[1],id:"anno1800",publisher:"Ubisoft",running:false},
      {...initial.titles[1],id:"nba2k26",publisher:"2K"},
      {...initial.titles[0],id:"lan"},
    ];
    const active = new Set(["anno1800","ubisoft"]);
    const saved = new Set(["anno1800"]);
    const ids = (change: Partial<typeof defaultFilters>) =>
      filterLibrary(titles,{...defaultFilters,...change},active,saved).map(t=>t.id);
    expect(ids({kind:"games",publisher:"Ubisoft",running:true,saved:true})).toEqual(["anno1800"]);
    expect(ids({kind:"apps"})).toEqual(["ubisoft"]);
    expect(ids({kind:"apps",publisher:"2K"})).toEqual([]);
    expect(ids({})).toHaveLength(4);
  });
  it("keeps sibling Live connections and Service routes panels on distinct React keys", () => {
    const keys = gamingPanelKeys("discord", "1-2-3");
    expect(keys.connections).not.toBe(keys.services);
    expect(keys.connections).toContain("discord:1-2-3");
    expect(keys.services).toContain("discord:1-2-3");
  });
  it("places every matching connection in one table between service tests and routes", () => {
    const flows = Array.from({length: 8}, (_, id) => ({
      ...initial.flows[0], id, destination: "192.0.2.1:" + (9000 + id),
      outbound: "Long exit name ".repeat(20) + id, source: "app" as const,
    }));
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...initial, flows, downloads:[]}} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    const table = html.indexOf('<table aria-label="Live connections"');
    expect(table).toBeGreaterThan(html.indexOf("Service test"));
    expect(table).toBeLessThan(html.indexOf("Service routes"));
    expect(html.match(/<tbody>.*?<\/tbody>/s)?.[0].match(/<tr>/g)).toHaveLength(8);
    expect(html.match(/class="game-flow-scroll"/g)).toHaveLength(1);
    expect(html.match(/<table aria-label="Live connections"/g)).toHaveLength(1);
    expect(html).toContain('title="' + flows[7].outbound + '"');
    expect(html).toContain('title="UDP 192.0.2.1:9007"');
    expect(html).toContain("192.0.2.1:9007");
    expect(html).toContain("Scroll to view all 8 connections");
    expect(html).not.toContain("Show more");
  });
  it("searches and orders connections without treating a missing reply as zero", () => {
    const [a] = initial.flows;
    const flows = [{...a,first_reply_ms:null},{...a,id:2,bytes_down:600},{...a,id:3,transport:"tcp",outbound:"other"}];
    expect(visibleFlows(flows,"udp","EXIT","reply").map(f=>f.id)).toEqual([2,1]);
    expect(visibleFlows(flows,"","other","down").map(f=>f.id)).toEqual([3]);
    expect(visibleFlows(flows,"","192.0.2","down")[0].id).toBe(2);
    expect(flows[0].id).toBe(1);
  });
  it("searches titles by name and catalogue id without changing the library", () => {
    expect(gamingChoices(initial.titles,"  EXILE ").map(t => t.id)).toEqual(["poe2"]);
    expect(gamingChoices(initial.titles,"poe").map(t => t.id)).toEqual(["poe2"]);
    expect(gamingChoices(initial.titles,"custom")).toEqual([]);
    expect(gamingChoices(initial.titles,"")).toHaveLength(2);
  });
  it("renders the selected game's saved region, ping and independent priority", () => {
    const preferences = {
      steam:{id:"steam",region:"Other region",ping_ms:61,priority:false},
      poe2:{id:"poe2",region:"Custom area",ping_ms:48,priority:false},
    };
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...initial,preferences,service_keepalive:true}} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    expect(html).toContain('value="Custom area"');
    expect(html).toContain('value="48"');
    expect(html).not.toContain("Other region");
    expect(html).toContain('aria-checked="false"');
    expect(html).toContain("HTTPS total");
    expect(html).toContain("20 seconds idle or 30 seconds total");
    expect(html).toContain("verifies the server again");
    expect(html.match(/role="combobox"/g)).toHaveLength(2);
  });
  it.each(["windows","macos","linux","other"] as const)("limits update controls on %s", platform => {
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={initial} platform={platform}/>
    </I18nProvider></ThemeProvider>);
    expect(html.includes("Windows Update")).toBe(platform === "windows");
    for (const text of ["Steam","Path of Exile 2","192.0.2.1:1234","eu-west-1","exit-a","26 ms","First reply"]) expect(html).toContain(text);
  });
  it("adds an always-prioritize switch above Include in Custom preset and a Priority overview tab", () => {
    const titles: GamingStatus["titles"] = [
      {id:"dropbox", name:"Dropbox", game:false, running:false, group:"downloads", service:"dropbox.example", region:""},
      {id:"telegram", name:"Telegram", game:false, running:false, group:"communication", service:"telegram.example", region:""},
    ];
    const preferences = {
      dropbox:{id:"dropbox", region:"", ping_ms:null, priority:false, always_priority:true},
    };
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...initial, profile:"balanced", titles, flows:[], preferences}} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    const always = html.indexOf("Always prioritize this app");
    const custom = html.indexOf("Include in Custom preset");
    expect(always).toBeGreaterThan(-1);
    expect(custom).toBeGreaterThan(always);
    expect(html).toMatch(/Always prioritize this app<\/label>.*?aria-checked="true"/s);
    expect(html).toContain("Traffic preset");
    expect(html).toContain("Priority overview");
    expect(html).toContain("Optimizer");
  });
  it("adds custom apps and offers destination rules from observed traffic", () => {
    const title = {
      id:"custom:AnyDesk", name:"AnyDesk", game:false, running:true,
      service:"", region:"App rule", custom:true, native:true, process:"anydesk",
      route:"observe" as const, rules:[{destination:"relay.example", route:"vpn" as const}],
    };
    const status: GamingStatus = {
      ...initial, profile:"auto",
      traffic_priority:{downloads:true, downloads_over_apps:false, video:true, media:true},
      titles:[title],
      flows:[{...initial.flows[0]!, title:title.id, priority:false}],
      observed:{"custom:AnyDesk":[
        {host:"api.anydesk.com", ip:"203.0.113.10", transport:"tcp", outbound:"proxy", bytes_up:10, bytes_down:20},
        {host:null, ip:"198.51.100.7", transport:"udp", outbound:"proxy", bytes_up:5, bytes_down:9},
      ]},
    };
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={status} platform="windows"/>
    </I18nProvider></ThemeProvider>);
    for (const label of [
      "Other","Prioritize downloads","Prioritize downloads above apps",
      "Prioritize video streaming","Prioritize media","detected traffic",
      "Custom apps","Add app","App name","Executable name","Route for this app",
      "Observed destinations","api.anydesk.com","198.51.100.7","Direct rule","VPN rule",
      "Save app","Remove app","relay.example","Discover destinations",
    ]) expect(html).toContain(label);
    expect(html).not.toContain("Custom titles store notes only");
  });
  it("keeps always-prioritized apps in every preset while Custom stays a separate selection", () => {
    const titles: GamingStatus["titles"] = [
      {id:"telegram", name:"Telegram", game:false, running:false, group:"communication", service:"telegram.example", region:""},
      {id:"codex", name:"Codex", game:false, running:false, group:"ai", service:"codex.example", region:""},
      {id:"dropbox", name:"Dropbox", game:false, running:false, group:"downloads", service:"dropbox.example", region:""},
      {id:"youtube", name:"YouTube", game:false, running:false, group:"streaming", service:"youtube.example", region:""},
      {id:"poe2", name:"Path of Exile 2", game:true, running:false, group:"gaming", service:"game.example", region:""},
    ];
    const preferences = {
      dropbox:{id:"dropbox", region:"", ping_ms:null, priority:false, always_priority:true},
      youtube:{id:"youtube", region:"", ping_ms:null, priority:false, always_priority:true},
      codex:{id:"codex", region:"", ping_ms:null, priority:true, always_priority:false},
      poe2:{id:"poe2", region:"", ping_ms:null, priority:false, always_priority:false},
    };
    for (const profile of ["auto","balanced","gaming","developer","work","streaming","custom"] as const) {
      expect(priorityForTitle(titles[2]!, profile, preferences)?.reasons).toContain("always");
      expect(priorityForTitle(titles[3]!, profile, preferences)?.kind).toBe("media");
      expect(priorityForTitle(titles[0]!, profile, preferences)?.reasons ?? []).toEqual(
        ["auto","balanced","work"].includes(profile) ? ["preset"] : []);
    }
    expect(priorityForTitle(titles[1]!, "custom", preferences)?.reasons).toEqual(["custom"]);
    expect(priorityForTitle(titles[1]!, "balanced", preferences)).toBeNull();
    expect(priorityForTitle(titles[4]!, "balanced", preferences)).toBeNull();
    expect(priorityForTitle(titles[4]!, "balanced", {})?.reasons).toEqual(["game"]);
    expect(priorityForTitle({...titles[0]!, id:"custom:Note"}, "custom", preferences)).toBeNull();
    expect([...prioritizedTitleIds(titles, "gaming", preferences)].sort()).toEqual(["dropbox","youtube"]);
  });
  it("shows a priority overview for each traffic preset and app category", () => {
    const titles: GamingStatus["titles"] = [
      {id:"telegram", name:"Telegram", game:false, running:false, group:"communication", service:"telegram.example", region:""},
      {id:"codex", name:"Codex", game:false, running:false, group:"ai", service:"codex.example", region:""},
      {id:"dropbox", name:"Dropbox", game:false, running:false, group:"downloads", service:"dropbox.example", region:""},
      {id:"youtube", name:"YouTube", game:false, running:false, group:"streaming", service:"youtube.example", region:""},
      {id:"poe2", name:"Path of Exile 2", game:true, running:false, group:"gaming", service:"game.example", region:""},
    ];
    const preferences = {
      dropbox:{id:"dropbox", region:"", ping_ms:null, priority:false, always_priority:true},
      youtube:{id:"youtube", region:"", ping_ms:null, priority:false, always_priority:true},
    };
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingPriorityOverview status={{...initial, profile:"streaming", titles, flows:[], preferences}}
        titles={titles} profile="streaming"/>
    </I18nProvider></ThemeProvider>);
    for (const label of ["Priority overview","Current · Streaming","Always prioritize","Media startup",
      "All categories","Communication","AI &amp; Agents","Downloads","Streaming","Gaming",
      "No app priority in AI &amp; Agents for the Streaming preset.","Games keep their own priority switch. 1 game has game priority on."]) {
      expect(html).toContain(label);
    }
    expect(html).toContain('aria-label="Traffic preset filter"');
    expect(html).toContain('aria-label="App category filter"');
    for (const preset of ["Auto","Balanced","Gaming","Developer","Work","Streaming","Custom"]) expect(html).toContain(preset);
  });
  it("lets users build a Custom Auto preset from chosen categories", () => {
    const titles: GamingStatus["titles"] = [
      {id:"telegram", name:"Telegram", game:false, running:false, group:"communication", service:"telegram.example", region:""},
      {id:"youtube", name:"YouTube", game:false, running:false, group:"streaming", service:"youtube.example", region:""},
      {id:"reddit", name:"Reddit", game:false, running:false, group:"social", service:"reddit.example", region:""},
    ];
    expect(priorityForTitle(titles[0]!, "custom_auto", {}, ["communication", "streaming"])?.kind).toBe("responsive");
    expect(priorityForTitle(titles[1]!, "custom_auto", {}, ["communication", "streaming"])?.kind).toBe("media");
    expect(priorityForTitle(titles[2]!, "custom_auto", {}, ["communication", "streaming"])).toBeNull();
    expect([...prioritizedTitleIds(titles, "custom_auto", {}, ["communication", "streaming"])]).toEqual(["telegram","youtube"]);
    const html = renderToStaticMarkup(<ThemeProvider><I18nProvider>
      <GamingScreen initial={{...initial, profile:"custom_auto", auto_categories:["communication","streaming"], titles, flows:[]}} platform="linux"/>
    </I18nProvider></ThemeProvider>);
    for (const label of [
      "Custom Auto","Custom Auto categories","Pick the categories your Custom Auto favors",
      "Communication","Social","AI &amp; Agents","Development","Streaming","Downloads","Gaming",
    ]) expect(html).toContain(label);
    expect(html).toMatch(/aria-label="Custom Auto categories"[^>]*>.*?aria-pressed="true"[^>]*>Communication<\/button>/s);
    expect(html).toMatch(/aria-label="Custom Auto categories"[^>]*>.*?aria-pressed="true"[^>]*>Streaming<\/button>/s);
    expect(html).toMatch(/aria-label="Custom Auto categories"[^>]*>.*?aria-pressed="false"[^>]*>Social<\/button>/s);
  });

  it("filters the library to prioritized titles for the active preset", () => {
    const titles: GamingStatus["titles"] = [
      {...initial.titles[0], id:"telegram", group:"communication"},
      {...initial.titles[0], id:"dropbox", group:"downloads"},
      {...initial.titles[1], id:"poe2", group:"gaming"},
    ];
    const prioritized = new Set(["dropbox","poe2"]);
    expect(filterLibrary(titles, {...defaultFilters, prioritized:true}, new Set(), new Set(), prioritized)
      .map(t => t.id)).toEqual(["dropbox","poe2"]);
    expect(filterLibrary(titles, {...defaultFilters, prioritized:true, group:"downloads"}, new Set(), new Set(), prioritized)
      .map(t => t.id)).toEqual(["dropbox"]);
  });
  it("prefers an attributed game to a launcher or idle game", () => {
    expect(featuredTitle(initial)?.id).toBe("poe2");
    expect(featuredTitle({...initial, titles:initial.titles.map(t=>({...t,running:false}))})?.id).toBe("poe2");
  });
  it("waits through long queues and stops polling after a session change", async () => {
    vi.useFakeTimers();
    const queued = {id:3, kind:"latency", status:"queued", created_at:0, started_at:null, finished_at:null, result:null, error:null} as const;
    const create = vi.spyOn(testingApi, "create").mockResolvedValue(queued);
    let polls = 0;
    const get = vi.spyOn(testingApi, "get").mockImplementation(async () =>
      ++polls === 45 ? {...queued, status:"pass" as const} : queued);
    try {
      const first = timeService("game.example", () => false);
      await vi.advanceTimersByTimeAsync(26000);
      expect(polls).toBe(45);
      expect((await first).status).toBe("pass");
      let stale = false;
      const second = timeService("game.example", () => stale);
      await vi.advanceTimersByTimeAsync(50);
      stale = true;
      await vi.advanceTimersByTimeAsync(100);
      await second;
      expect(polls).toBe(45);
    } finally {
      get.mockRestore();
      create.mockRestore();
      vi.useRealTimers();
    }
  });
  it("times only the chosen service using the active profile", async () => {
    const create = vi.spyOn(testingApi, "create").mockResolvedValue({id:3, kind:"latency", status:"pass", created_at:0, started_at:0, finished_at:1, result:null, error:null});
    try {
      expect((await timeService("game.example", () => false)).status).toBe("pass");
      expect(create).toHaveBeenCalledWith({kind:"latency", url:"https://game.example/", timeout_secs:10});
      await timeService("store.steampowered.com", () => false, true);
      expect(create).toHaveBeenLastCalledWith({kind:"gaming_latency",url:"https://store.steampowered.com/",timeout_secs:10});
    } finally { create.mockRestore(); }
  });
});
