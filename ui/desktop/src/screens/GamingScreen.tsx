import { GamingIcon } from "./GamingIcon";
import { GamingConnections } from "./GamingConnections";
import { categories, defaultFilters, filterLibrary, GamingFilters } from "./GamingFilters";
import { GamingPriorityOverview, optimizerPresets, prioritizedTitleIds } from "./GamingPriority";
import { GamingServices } from "./GamingServices";
import { useCallback, useEffect, useRef, useState } from "react";
import { gamingApi, testingApi, type ActivityGroup, type CustomAppAction, type CustomAppRoute, type DownloadAction, type GamingStatus, type GameTitle, type OptimizerProfile, type TestJobView, type TrafficPrioritySettings } from "../daemonApi";
import { Badge, Button, Panel, SelectField, Switch, Tabs, TextField } from "../components/ui";
import { currentPlatform, type DesktopPlatform } from "../platform";
import { useI18n } from "../i18n";
import { useDesktopLayout } from "../desktopLayout";
import { shouldPoll } from "../polling";
import { GamingCombo } from "./GamingCombo";
import "./gaming.css";

interface Draft {region:string; ping:string; priority:boolean; always_priority:boolean}
const customTitle = (id:string) => ({id, name:id.slice(7), region:"", service:"", game:false, running:false, custom:false});
const regions = ["Europe", "North America", "South America", "Asia", "Middle East", "Oceania", "Africa",
  "Frankfurt", "Amsterdam", "London", "Paris", "Singapore", "Tokyo", "Sydney", "São Paulo", "Washington DC", "Texas", "California"];
export const customRoutes: Record<CustomAppRoute, [string, string]> = {
  default: ["Configured routing", "Keep the existing rules and profile route."],
  direct: ["Direct", "Send all traffic from this app outside the VPN."],
  vpn: ["VPN", "Force traffic from this app through the configured proxy outbound."],
  observe: ["Discover destinations", "Keep normal routing and record domains and IPs for rules."],
};
const customRouteOptions = Object.keys(customRoutes) as CustomAppRoute[];


export function gamingActivity(status: GamingStatus) {
  const groups = new Map<string, GamingStatus["flows"]>();
  for (const flow of status.flows) {
    const group = groups.get(flow.title);
    if (group) group.push(flow);
    else groups.set(flow.title, [flow]);
  }
  return status.titles.flatMap(title => {
    const flows = groups.get(title.id) ?? [];
    if (!title.running && !flows.length) return [];
    const priority = flows.some(f => f.priority);
    const interactive = flows.some(f => f.interactive);
    const focused = flows.some(f => f.focus === "responsive" || f.focus === "media");
    const rank = priority ? 0 : title.game && flows.length ? 1 : interactive ? 2 :
      focused ? 3 : flows.length ? 4 : title.game ? 5 : 6;
    const web = flows.filter(f => f.source === "web").length;
    const app = flows.filter(f => f.source === "app").length;
    return [{title, flows, priority, interactive, rank, web, app}];
  }).sort((a, b) => a.rank - b.rank);
}

export function featuredTitle(status: GamingStatus, activity = gamingActivity(status)) {
  return activity[0]?.title ?? status.titles[0];
}

export async function timeService(host: string, cancelled: () => boolean, keepAlive = false): Promise<TestJobView> {
  let job = await testingApi.create({kind: keepAlive ? "gaming_latency" : "latency", url: "https://" + host + "/", timeout_secs: 10});
  for (let attempt = 0; ["running", "queued"].includes(job.status); attempt++) {
    await new Promise(resolve => setTimeout(resolve, attempt < 4 ? 125 : attempt < 43 ? 500 : 1500));
    if (cancelled()) break;
    job = await testingApi.get(job.id);
  }
  return job;
}

export const gamingPanelKeys = (titleId: string, session?: string) => {
  const suffix = titleId + ":" + (session ?? "");
  return { connections: "connections:" + suffix, services: "services:" + suffix };
};

export function GamingScreen({initial, platform = currentPlatform()}: {
  initial?: GamingStatus; platform?: DesktopPlatform;
}) {
  const {formatBytes} = useI18n();
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const [filters,setFilters] = useState(defaultFilters);
  const [view, setView] = useState<"optimizer" | "priority">("optimizer");
  const [data, setData] = useState(initial);
  const [selected, select] = useState("");
  const [notice, setNotice] = useState<{id:string; ok:boolean} | null>(null);
  const [downloadError, setDownloadError] = useState<string>();
  const [saving, save] = useState(false);
  const [error, fail] = useState(false);
  const [testing, test] = useState<Record<string, boolean>>({});
  const [results, setResults] = useState<Record<string, TestJobView | null>>({});
  const [notes, setNotes] = useState<Record<string, Draft>>({});
  const version = useRef(0);
  const alive = useRef(true);
  const session = useRef(initial?.active ? initial.session ?? "active" : "");
  const epoch = useRef(0);
  const acceptStatus = useCallback((status: GamingStatus) => {
    const next = status.active ? status.session ?? "active" : "";
    if (session.current !== next) {
      session.current = next;
      epoch.current++;
      setDownloadError(undefined);
      setResults({});
      test({});
    }
    setData(status);
  }, []);
  useEffect(() => {
    alive.current = true;
    if (initial) return () => { alive.current = false; };
    let pending = false;
    const refresh = async () => {
      if (pending || !shouldPoll()) return;
      pending = true;
      const ticket = version.current;
      try {
        const status = await gamingApi.status();
        if (version.current === ticket) { acceptStatus(status); fail(false); }
      } catch {
        if (version.current === ticket) fail(true);
      } finally { pending = false; }
    };
    void refresh();
    const timer = setInterval(refresh, 5000);
    return () => { alive.current = false; version.current++; clearInterval(timer); };
  }, [initial, acceptStatus]);
  const configure = async (enabled: boolean, pause?: boolean) => {
    version.current++;
    save(true);
    try { acceptStatus(await gamingApi.configure(enabled, pause)); fail(false); }
    catch { fail(true); }
    finally { version.current++; save(false); }
  };
  const [appDraft, setAppDraft] = useState<{name:string; process:string; route:CustomAppRoute}>({name:"", process:"", route:"default"});
  const [appError, setAppError] = useState(false);
  const [appBusy, setAppBusy] = useState(false);
  const [trafficBusy, setTrafficBusy] = useState(false);
  const [trafficError, setTrafficError] = useState(false);
  const [autoBusy, setAutoBusy] = useState(false);
  const [autoError, setAutoError] = useState(false);
  const autoCategories: ActivityGroup[] = data?.auto_categories ??
    (["communication", "social", "ai", "development", "streaming"] as ActivityGroup[]);
  const toggleAutoCategory = async (group: ActivityGroup, include: boolean) => {
    if (!data || saving || autoBusy || error) return;
    const next = include
      ? Array.from(new Set([...autoCategories, group]))
      : autoCategories.filter(item => item !== group);
    const enabled = data.enabled;
    version.current++;
    setAutoBusy(true);
    setAutoError(false);
    try {
      acceptStatus(await gamingApi.autoCategories(enabled, next));
    } catch {
      setAutoError(true);
    } finally {
      version.current++;
      setAutoBusy(false);
    }
  };
  const traffic = data?.traffic_priority ?? {downloads:true, downloads_over_apps:false, video:true, media:true};
  const saveTraffic = async (patch: Partial<TrafficPrioritySettings>) => {
    if (!data || saving || trafficBusy || error) return;
    const next = {...traffic, ...patch};
    if (!next.downloads) next.downloads_over_apps = false;
    const enabled = data.enabled;
    version.current++;
    setTrafficBusy(true);
    setTrafficError(false);
    try {
      acceptStatus(await gamingApi.trafficPriority(enabled, next));
    } catch {
      setTrafficError(true);
    } finally {
      version.current++;
      setTrafficBusy(false);
    }
  };
  const sendCustomApp = async (action: CustomAppAction) => {
    if (!data || saving || appBusy || error) return false;
    const enabled = data.enabled;
    version.current++;
    setAppBusy(true);
    setAppError(false);
    try {
      acceptStatus(await gamingApi.customApp(enabled, action));
      return true;
    } catch {
      setAppError(true);
      return false;
    } finally {
      version.current++;
      setAppBusy(false);
    }
  };
  const addCustomApp = async () => {
    if (!appDraft.name.trim() || !appDraft.process.trim()) {
      setAppError(true);
      return;
    }
    if (await sendCustomApp({action:"save", name:appDraft.name.trim(), process:appDraft.process.trim(), route:appDraft.route})) {
      setAppDraft({name:"", process:"", route:"default"});
    }
  };
  const [geoError, setGeoError] = useState("");
  const loadGeo = async (id: string) => {
    if (!data || saving || error || data.geo_loading != null) return;
    version.current++;
    save(true);
    setGeoError("");
    try { acceptStatus(await gamingApi.loadGeo(data.enabled, id)); }
    catch { setGeoError(id); }
    finally { version.current++; save(false); }
  };
  const [presetError, setPresetError] = useState(false);
  const preset = async (profile: OptimizerProfile) => {
    if (!data || saving || error) return;
    version.current++;
    save(true);
    setPresetError(false);
    try { acceptStatus(await gamingApi.preset(data.enabled, profile)); }
    catch { setPresetError(true); }
    finally { version.current++; save(false); }
  };
  const problem = "Optimizer status unavailable. Check the local daemon. Retrying…";
  if (!data) return <p role="status">{error ? problem : "Looking for apps and games…"}</p>;
  const preferences = data.preferences ?? {};
  const knownIds = new Set(data.titles.map(t => t.id));
  const customIds = new Set([...Object.keys(preferences), ...Object.keys(notes), selected].filter(id => id.startsWith("custom:") && !knownIds.has(id)));
  const titles = [...data.titles, ...Array.from(customIds, customTitle)];
  const activity = gamingActivity(data);
  const prioritized = prioritizedTitleIds(titles, data.profile, preferences, data.auto_categories);
  const library = filterLibrary(titles, filters, new Set(activity.map(a=>a.title.id)), new Set(Object.keys(preferences)), prioritized);
  const visible = new Set(library.map(t=>t.id));
  const running = activity.filter(a=>visible.has(a.title.id));
  const title = library.find(t => t.id === selected) ?? running[0]?.title ?? library[0];
  const unfiltered = !filters.group && filters.kind === "all" && !filters.publisher && !filters.running && !filters.saved && !filters.prioritized;
  const flows = running.find(item => item.title.id === title?.id)?.flows ?? [];
  const customTitles = titles.filter(t => t.custom);
  const observed = title?.custom ? (data.observed?.[title.id] ?? []) : [];
  const choose = (id: string) => { select(id); setNotice(null); };
  const run = async () => {
    if (!title?.service || testing[title.id]) return;
    test(prev => ({...prev, [title.id]: true}));
    const ticket = epoch.current;
    const stale = () => !alive.current || ticket !== epoch.current;
    const result = await timeService(title.service, stale, data.service_keepalive).catch(() => null);
    if (!stale()) { setResults(prev => ({...prev, [title.id]: result})); test(prev => ({...prev, [title.id]: false})); }
  };
  const job = title && !testing[title.id] && !error ? results[title.id] : undefined;
  const saved = title && preferences[title.id];
  const note = (title && notes[title.id]) ?? {
    region:saved?.region ?? "", ping:saved?.ping_ms?.toString() ?? "", priority:saved?.priority ?? !!title?.game,
    always_priority:saved?.always_priority ?? false,
  };
  const regionOptions = Array.from(new Set([
    ...flows.map(f => f.region_hint), saved?.region, ...regions,
  ].filter((r): r is string => !!r)), name => ({id:name, name}));
  const change = (draft: Partial<Draft>) => {
    if (!title) return;
    select(title.id);
    setNotice(null);
    setNotes(prev => ({...prev, [title.id]:{...note,...draft}}));
  };
  const valid = !note.ping || (/^[0-9]+$/.test(note.ping) && Number(note.ping) <= 60000);
  const persist = async () => {
    if (!title || !valid || saving) return;
    const id = title.id;
    select(id);
    version.current++;
    save(true);
    setNotice(null);
    try {
      const updated = await gamingApi.save(data.enabled, {
        id, region:note.region.trim(), ping_ms:note.ping ? Number(note.ping) : null, priority:note.priority,
        ...(data.profile ? {always_priority:note.always_priority} : {}),
      });
      if (!updated.preferences?.[id]) throw new Error("Missing saved title");
      acceptStatus(updated);
      setNotes(prev => { const next = {...prev}; delete next[id]; return next; });
      setNotice({id,ok:true});
    } catch { setNotice({id,ok:false}); }
    finally { version.current++; save(false); }
  };
  const download = async (token: string, action: DownloadAction) => {
    if (saving || (!data.active && !action.startsWith("domain_")) || error) return;
    version.current++;
    save(true);
    setDownloadError(undefined);
    const ticket = epoch.current;
    try {
      const updated = await gamingApi.download(data.enabled, token, action);
      if (alive.current && epoch.current === ticket) acceptStatus(updated);
    } catch {
      if (alive.current && epoch.current === ticket) setDownloadError(title?.id);
    } finally { version.current++; save(false); }
  };
  const reused = job?.result?.reused_connection ? "Reused" : undefined;
  const ms = (value?: number | null) => value == null ? "—" : value + " ms";
  const active = data.active && !error;
  const showStats = !error && (data.active || flows.length > 0);
  const up = flows.reduce((n,f) => n + f.bytes_up, 0);
  const down = flows.reduce((n,f) => n + f.bytes_down, 0);
  const udp = flows.filter(f => f.transport.toLowerCase() === "udp").length;
  const tcp = flows.filter(f => f.transport.toLowerCase() === "tcp").length;
  const panelKeys = gamingPanelKeys(title?.id ?? "", data.session);
  const priorityHelp = "New VPN connections can use a steadier exit in the same monitored group. Game priority gives more weight to jitter. Open connections keep their route.";
  const serviceTestHelp = data.service_keepalive
    ? "TLS stays active during reuse. After 20 seconds idle or 30 seconds total, the next test opens a new connection and verifies the server again. Each test requests fresh headers. Match ping can differ."
    : "HTTPS total includes connector setup, TLS and the wait for response headers. A match may use a different server.";
  const dashboard = <>
    <Panel className="game-dashboard" title="App & game library" actions={<Button shortcut="gaming.auto" size="sm" onClick={() => choose("")}>{"Auto select"}</Button>}>
      {data.profile && optimizerPresets[data.profile] && <div className="optimizer-preset">
        <SelectField label="Traffic preset" value={data.profile} disabled={saving || error}
          hint={`${optimizerPresets[data.profile][1]} Changes apply to TUN and are saved automatically.`}
          onChange={event => void preset(event.target.value as OptimizerProfile)}>
          {Object.entries(optimizerPresets).map(([id,[label]]) => <option key={id} value={id}>{label}</option>)}
        </SelectField>
        {data.profile === "custom_auto" && <div className="optimizer-auto-categories">
          <div className="optimizer-categories ui-segmented" role="group" aria-label="Custom Auto categories">
            {(Object.keys(categories) as ActivityGroup[]).map(group =>
              <button key={group} type="button" aria-pressed={autoCategories.includes(group)}
                disabled={saving || autoBusy || error}
                onClick={() => void toggleAutoCategory(group, !autoCategories.includes(group))}>
                {categories[group]}
              </button>)}
          </div>
          {autoError && <small role="alert">{"Could not save the category selection. Try again."}</small>}
          <small>{"Pick the categories your Custom Auto favors. Streaming uses media startup; other chosen categories favor short replies. Games keep their own priority switch. Changes apply live."}</small>
        </div>}
        {!data.enabled && <div><small>Priority is off.</small></div>}
      </div>}
      {presetError && <small role="alert">Could not save this preset. Try again.</small>}
      <GamingFilters filters={filters} change={setFilters} titles={titles} count={library.length}/>
      <div className="game-overview">
        <div className="game-picker">
          {title && <GamingIcon title={title}/>}
          <GamingCombo label={"Game or app"} shortcut="gaming.search"
            value={title?.name ?? ""} options={library} allowCustom={unfiltered} onSelect={item => choose(item.id)} disabled={saving}/>
          {!title && <div className="game-line">
            <small role="status">{"No matching titles."}</small>
            <Button size="sm" onClick={()=>setFilters(defaultFilters)}>{"Show all titles"}</Button>
          </div>}
        </div>
        {title && <dl className="game-stats">
          <div><dt>Connections</dt><dd>{showStats ? flows.length : "—"}</dd></div>
          <div><dt>TCP</dt><dd>{showStats ? tcp : "—"}</dd></div>
          <div><dt>UDP</dt><dd>{showStats ? udp : "—"}</dd></div>
          <div><dt>Sent</dt><dd dir="ltr">{showStats ? formatBytes(up) : "—"}</dd></div>
          <div><dt>Received</dt><dd dir="ltr">{showStats ? formatBytes(down) : "—"}</dd></div>
        </dl>}
      </div>
    </Panel>
    <Panel title={"Running now"} guidance={priorityHelp} actions={<Badge tone={active ? "success" : "neutral"}>
      {active ? "TUN connected" : "TUN unavailable"}
    </Badge>}>
      <div className="game-roster">
        {running.map(({title:t, flows:connections, priority, interactive, app, web}) =>
          <button type="button" className="game-activity" key={t.id} aria-pressed={title?.id === t.id}
            onClick={() => choose(t.id)}>
            <GamingIcon title={t}/>
            <strong dir="auto">{t.name}</strong>
            <span>{priority ? "Game priority" : preferences[t.id]?.always_priority ? "Always priority" : interactive ? "Interactive UDP" :
              connections.some(f => f.focus === "responsive") ? "Short replies" :
              connections.some(f => f.focus === "media") ? "Media startup" :
              connections.length ? "Standard" : "No identified flows"}</span>
            <small>{app + web === connections.length && connections.length > 0
              ? [app && `App · ${app}`, web && `Web · ${web}`].filter(Boolean).join("  /  ")
              : `Connections · ${connections.length}`}
              {testing[t.id] ? " · Testing…" :
                !error && results[t.id]?.result?.latency_ms != null && <bdi> · HTTPS {ms(results[t.id]?.result?.latency_ms)}{results[t.id]?.result?.reused_connection && " (reused)"}</bdi>}
            </small>
          </button>)}

        {!running.length && !unfiltered && <small>{"No running titles match these filters."}</small>}
        {!running.length && unfiltered && data.available && <span>Start a supported app or game, or choose one above.</span>}
        {!data.available && <span>{"Process list unavailable. Only identified sockets are shown."}</span>}
      </div>
      <Switch label={data.profile ? "Enable traffic priority" : "Prioritize game traffic"} checked={data.enabled} disabled={saving || error}
        hint="Games go first in every preset. Calls and short replies share the next turn. Ordinary traffic keeps a turn, even under load."
        onChange={enabled => void configure(enabled)} />
      {active && !data.measured_groups
        ? <small>{compact ? "No measured group. Using the configured route." : "No measured group on this tunnel. Game priority keeps the configured route."}</small>
        : !compact && <small>{priorityHelp}</small>}
      {platform === "windows" && <Switch label={"Pause Windows Update downloads" +
        (data.update_seconds ? " · " + Math.ceil(data.update_seconds / 60) + " min" : "")}
        essentialHint hint={"Up to 30 minutes during game traffic. Filters new TUN flows to known download hosts only."}
        checked={data.update_seconds > 0} disabled={saving || !active || !data.enabled} onChange={v => void configure(data.enabled, v)} />}
    </Panel>
    {!error && !!data.traffic_priority && <Panel title="Other" guidance="Detected traffic types that do not belong to an application. Prioritized apps stay stable; turn on downloads above apps to let detected downloads take the first turns even when an app uses Always prioritize. Games and calls keep bounded turns, and recognized transfers use larger buffers and deeper queues for higher throughput.">
      <Switch label="Prioritize downloads" checked={traffic.downloads} disabled={saving || trafficBusy}
        hint="Recognize bulk downloads and uploads, such as Steam content, and schedule them ahead of ordinary traffic. Larger buffers and deeper queues improve throughput."
        onChange={downloads => void saveTraffic({downloads, ...(downloads ? {} : {downloads_over_apps:false})})}/>
      <Switch label="Prioritize downloads above apps" checked={traffic.downloads_over_apps}
        disabled={saving || trafficBusy || !traffic.downloads}
        hint="Independent of Always prioritize. Detected downloads get the first turns while games, calls and apps keep bounded turns."
        onChange={downloads_over_apps => void saveTraffic({downloads_over_apps})}/>
      <Switch label="Prioritize video streaming" checked={traffic.video} disabled={saving || trafficBusy}
        hint="Favor detected video and audio stream starts and recurring segments over ordinary traffic."
        onChange={video => void saveTraffic({video})}/>
      <Switch label="Prioritize media" checked={traffic.media} disabled={saving || trafficBusy}
        hint="Favor detected image and other media responses over ordinary traffic."
        onChange={media => void saveTraffic({media})}/>
      {trafficError && <small role="alert">{"Could not save these traffic priorities. Try again."}</small>}
      <small>{"Detected traffic types are scheduled only while Enable traffic priority is on. Changing these switches does not replace open connections or change their route."}</small>
    </Panel>}
    {!error && <Panel title="Custom apps" guidance="Add any application by its executable name. Direct sends its traffic outside the VPN, VPN forces the configured proxy outbound, and Discover destinations records hosts and IPs for rules. Rules apply to new TUN connections.">
      <div className="game-custom-app">
        <TextField label="App name" value={appDraft.name} maxLength={60}
          hint="Shown in Optimizer and the library."
          onChange={e => setAppDraft({...appDraft, name:e.target.value})}/>
        <TextField label="Executable name" value={appDraft.process} maxLength={120}
          hint="Process file name only, such as AnyDesk or tool.exe. Paths are reduced to the file name."
          onChange={e => setAppDraft({...appDraft, process:e.target.value})}/>
        <SelectField label="Route" value={appDraft.route} hint={customRoutes[appDraft.route][1]}
          onChange={e => setAppDraft({...appDraft, route:e.target.value as CustomAppRoute})}>
          {customRouteOptions.map(id => <option key={id} value={id}>{customRoutes[id][0]}</option>)}
        </SelectField>
        <div className="game-line">
          <Button variant="primary" loading={appBusy} disabled={saving || appBusy || !appDraft.name.trim() || !appDraft.process.trim()}
            onClick={() => void addCustomApp()}>{"Add app"}</Button>
        </div>
      </div>
      {appError && <small role="alert">{"Could not save the custom app. Check the name and executable, then try again."}</small>}
      {!!customTitles.length && <div className="games-running" role="group" aria-label="Saved custom apps">
        {customTitles.map(app => <Button size="sm" key={app.id} aria-pressed={title?.id === app.id}
          onClick={() => choose(app.id)}>{app.name}</Button>)}
      </div>}
      <small>{"Saved apps appear in Running now when detected and stay in the library. Destination rules match only the chosen app."}</small>
    </Panel>}
    {title && <div className="gaming-columns">
      <Panel title={<span className="game-title-heading"><GamingIcon title={title} caption/><span>Title settings</span></span>}>
        <div className="games-running">
          <strong dir="auto">{title.name}</strong>
          {"group" in title && title.group && <Badge>{categories[title.group]}</Badge>}
          {"native" in title && title.native === false && title.id !== "lan" && <Badge>Web only</Badge>}
          {title.publisher && <Badge>{title.publisher}</Badge>}
          {saved && <Badge tone="success">{"Saved"}</Badge>}
          {!!flows.length && <Badge>{flows.length} {"live"}</Badge>}
        </div>
        {title.id.startsWith("custom:") && !title.custom && <small>{"Custom titles store notes only. Automatic detection and tests require a supported title."}</small>}
        {!!title.geo_tags?.length && <details className="game-more" key={"geo:" + title.id}>
          <summary>Browser detection lists</summary>
          <small>GeoSite matches extra domains. GeoIP gives an estimate only when the domain is missing. Estimates keep standard priority.</small>
          {title.geo_tags.map(tag => <div key={tag}><code>{tag}</code>{" "}
            <Badge>{data.geo_loaded?.includes(tag) ? "Loaded" : "Missing"}</Badge></div>)}
          {title.geo_tags.some(tag => !data.geo_loaded?.includes(tag)) && <>
            <small>Loading contacts the rule-set mirror for these lists and stores them locally. Your routes stay unchanged.</small>
            <Button size="sm" disabled={saving || error || data.geo_loading != null}
              onClick={() => void loadGeo(title.id)}>{data.geo_loading != null ? "Loading lists…" : "Load missing lists"}</Button>
            {(geoError === title.id || data.geo_error === title.id) && data.geo_loading == null &&
              <small role="alert">Some lists could not be loaded. Built-in detection still works.</small>}
          </>}
        </details>}
        {!!data.profile && !title.game && title.id !== "lan" && !(title.id.startsWith("custom:") && !title.custom) && <>
          <Switch label="Always prioritize this app" checked={note.always_priority} disabled={saving}
            hint="Keep short replies, or media startup for Streaming apps, prioritized in every preset including Custom. Separate from the Custom selection. Save to apply."
            onChange={always_priority => change({always_priority})}/>
          <Switch label="Include in Custom preset" checked={note.priority} disabled={saving}
            hint="Save this app, then choose Custom to favor short replies or media startup. Large downloads still share capacity."
            onChange={priority => change({priority})}/>
        </>}
        {title.game && <Switch label={"Priority for this game"} checked={note.priority}
          essentialHint hint={"Requires traffic priority. Save to apply."}
          disabled={saving} onChange={priority => change({priority})}/>}
        {title.custom ? <CustomAppEditor key={title.id} title={title} busy={saving || appBusy}
          onSave={(draft) => sendCustomApp({action:"save", id:title.id, name:draft.name, process:draft.process, route:draft.route})}
          onRemove={() => sendCustomApp({action:"remove", id:title.id})}
          onRemoveRule={(destination) => sendCustomApp({action:"remove_rule", id:title.id, destination})}/> : <>
          <GamingCombo key={title.id} label={"Region"} value={note.region} options={regionOptions}
            onEdit={region => change({region})} onSelect={item => change({region:item.name})} disabled={saving}/>
          {title.region && <small dir="auto">{title.region}</small>}
          <TextField type="number" min={0} max={60000} step={1} label={"Reported ping (ms)"}
            disabled={saving} value={note.ping} onChange={e => change({ping:e.target.value})}
            error={valid ? undefined : "Enter a whole number from 0 to 60000."}
            hint={"Region and ping are local notes. Suggestions do not change the match server."}/>
          <div className="game-line">
            <small role="status">{notice?.id === title.id ? (notice.ok ? "Saved" :
              "Save failed. Your edits are still here.") :
              notes[title.id] ? "Unsaved changes" : ""}</small>
            <Button variant="primary" loading={saving} disabled={!valid || error}
              onClick={() => void persist()}>{"Save for this title"}</Button>
          </div>
        </>}
      </Panel>
      {title.service && <Panel title={"Service test"} guidance={serviceTestHelp} actions={<Button shortcut="gaming.test" variant="primary" loading={!!testing[title.id]}
        disabled={!active || !!testing[title.id]} onClick={() => void run()}>{"Test latency"}</Button>}>
        <div className="game-line"><b dir="auto">{title.name}</b><span dir="ltr">{title.service}</span></div>
        {job?.result?.reused_connection != null && <Badge tone={job.result.reused_connection ? "success" : "neutral"}>
          {job.result.reused_connection ? "Reused HTTPS connection" : "New HTTPS connection"}
        </Badge>}
        <div role="status" className="game-timing game-results">
          <span>{"VPN setup"} <b dir="auto">{reused ?? ms(job?.result?.connect_ms)}</b></span>
          <span>TLS <b dir="auto">{reused ?? ms(job?.result?.tls_ms)}</b></span>
          <span>{"Response"} <b dir="ltr">{ms(job?.result?.response_ms)}</b></span>
          <span>{"HTTPS total"} <b dir="ltr">{ms(job?.result?.latency_ms)}</b></span>
          {job !== undefined && job?.status !== "pass" && <Badge tone="warning">{"Test incomplete"}</Badge>}
        </div>
        {!compact && <details className="game-more">
          <summary>{"How to read the test"}</summary>
          <p className="ui-field__hint">{serviceTestHelp}</p>
        </details>}
      </Panel>}
    </div>}
    {title?.custom && !error && <Panel title="Observed destinations" guidance="Hosts and IPs seen from this app during the current tunnel session. Turn one into a direct or VPN rule for this app. Rules apply to new TUN connections from the matching executable.">
      {observed.length ? <ul className="game-observed">
        {observed.map(entry => {
          const destination = (entry.host ?? entry.ip).toLowerCase();
          const rule = title.rules?.find(rule => rule.destination === destination);
          return <li key={destination + ":" + entry.transport} className="game-flow">
            <div className="game-line">
              <strong dir="ltr">{entry.host ?? entry.ip}</strong>
              <Badge>{entry.transport.toUpperCase()}</Badge>
              {entry.outbound && <Badge>{entry.outbound}</Badge>}
              <small dir="ltr">↑ {formatBytes(entry.bytes_up)} · ↓ {formatBytes(entry.bytes_down)}</small>
            </div>
            <div className="game-line">
              {rule ? <><Badge tone={rule.route === "direct" ? "success" : "neutral"}>{customRoutes[rule.route][0] + " rule"}</Badge>
                <Button size="sm" disabled={saving || appBusy}
                  onClick={() => void sendCustomApp({action:"remove_rule", id:title.id, destination})}>{"Remove rule"}</Button></> : <>
                <Button size="sm" disabled={saving || appBusy}
                  onClick={() => void sendCustomApp({action:"add_rule", id:title.id, destination, route:"direct"})}>{"Direct rule"}</Button>
                <Button size="sm" disabled={saving || appBusy}
                  onClick={() => void sendCustomApp({action:"add_rule", id:title.id, destination, route:"vpn"})}>{"VPN rule"}</Button>
              </>}
            </div>
          </li>;
        })}
      </ul> : <small>{"No destinations observed yet. Keep the tunnel connected, use the app, and choose Discover destinations if you also want its normal traffic recorded without changing routes."}</small>}
    </Panel>}
    {title && <GamingConnections key={panelKeys.connections} flows={flows}/>}
    {!error && title && (data.domain_routes || (active && data.downloads)) &&
      <GamingServices key={panelKeys.services} data={data} selected={title.id} saving={saving}
        failed={downloadError === title.id} change={download}/>}
  </>;
  return <div className="gaming-screen">
    {error && <p role="alert">{problem}</p>}
    <Tabs ariaLabel="Optimizer views" active={view} keepMounted
      onChange={next => setView(next === "priority" ? "priority" : "optimizer")}
      tabs={[
        { id: "optimizer", icon: "gauge", label: "Optimizer", content: dashboard },
        { id: "priority", icon: "layers", label: "Priority overview",
          content: data.profile
            ? <GamingPriorityOverview status={data} titles={titles} profile={data.profile}/>
            : <Panel title="Priority overview">
                <p role="status">Preset information is not available from the current core. Existing game priority settings remain available in Optimizer.</p>
              </Panel> },
      ]} />
  </div>;
}

function CustomAppEditor({title, busy, onSave, onRemove, onRemoveRule}: {
  title: GameTitle; busy: boolean;
  onSave: (draft: {name:string; process:string; route:CustomAppRoute}) => Promise<boolean> | boolean;
  onRemove: () => Promise<boolean> | boolean;
  onRemoveRule: (destination: string) => Promise<boolean> | boolean;
}) {
  const [draft, setDraft] = useState({name:title.name, process:title.process ?? "", route:(title.route ?? "default") as CustomAppRoute});
  useEffect(() => {
    setDraft({name:title.name, process:title.process ?? "", route:(title.route ?? "default") as CustomAppRoute});
  }, [title.id, title.name, title.process, title.route]);
  const valid = !!draft.name.trim() && !!draft.process.trim();
  return <div className="game-custom-app">
    <TextField label="App name" value={draft.name} maxLength={60}
      hint="Shown in Optimizer and the library."
      onChange={e => setDraft({...draft, name:e.target.value})}/>
    <TextField label="Executable name" value={draft.process} maxLength={120}
      hint="Process file name only, such as AnyDesk or tool.exe. Paths are reduced to the file name."
      onChange={e => setDraft({...draft, process:e.target.value})}/>
    <SelectField label="Route for this app" value={draft.route} hint={customRoutes[draft.route][1]}
      onChange={e => setDraft({...draft, route:e.target.value as CustomAppRoute})}>
      {customRouteOptions.map(id => <option key={id} value={id}>{customRoutes[id][0]}</option>)}
    </SelectField>
    <div className="game-line">
      <Button variant="primary" loading={busy} disabled={busy || !valid}
        onClick={() => void onSave({name:draft.name.trim(), process:draft.process.trim(), route:draft.route})}>{"Save app"}</Button>
      <Button disabled={busy} onClick={() => void onRemove()}>{"Remove app"}</Button>
    </div>
    {!!title.rules?.length && <div className="game-observed">
      <strong>{"Destination rules"}</strong>
      {title.rules.map(rule => <div key={rule.destination} className="game-line">
        <code dir="ltr">{rule.destination}</code>
        <Badge>{customRoutes[rule.route][0]}</Badge>
        <Button size="sm" disabled={busy} onClick={() => void onRemoveRule(rule.destination)}>{"Remove rule"}</Button>
      </div>)}
    </div>}
    <small>{"A route rule applies only to this executable. Remove the app to return all its traffic to configured routing."}</small>
  </div>;
}
