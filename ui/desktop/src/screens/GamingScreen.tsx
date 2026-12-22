import { GamingIcon } from "./GamingIcon";
import { GamingConnections } from "./GamingConnections";
import { categories, defaultFilters, filterLibrary, GamingFilters } from "./GamingFilters";
import { GamingServices } from "./GamingServices";
import { useCallback, useEffect, useRef, useState } from "react";
import { gamingApi, testingApi, type DownloadAction, type GamingStatus, type OptimizerProfile, type TestJobView } from "../daemonApi";
import { Badge, Button, Panel, SelectField, Switch, TextField } from "../components/ui";
import { currentPlatform, type DesktopPlatform } from "../platform";
import { useI18n } from "../i18n";
import { shouldPoll } from "../polling";
import { GamingCombo } from "./GamingCombo";
import "./gaming.css";

const presets: Record<OptimizerProfile, [string,string]> = {
  auto:["Auto","Favor short replies in chat, social, AI and development apps, plus the start of media playback."],
  balanced:["Balanced","Favor short replies in communication apps. Leave other apps on normal scheduling."],
  gaming:["Gaming","Keep game and voice priority without extra boosts for other apps."],
  developer:["Developer","Favor short replies from coding tools and AI agents. Large transfers keep their normal turn."],
  work:["Work","Favor messaging, meetings and AI assistants."],
  streaming:["Streaming","Favor the start of playback and recurring media segments."],
  custom:["Custom","Choose apps in Title settings and save each selection. Games retain their own priority settings."],
};

interface Draft {region:string; ping:string; priority:boolean}
const customTitle = (id:string) => ({id, name:id.slice(7), region:"", service:"", game:false, running:false});
const regions = ["Europe", "North America", "South America", "Asia", "Middle East", "Oceania", "Africa",
  "Frankfurt", "Amsterdam", "London", "Paris", "Singapore", "Tokyo", "Sydney", "São Paulo", "Washington DC", "Texas", "California"];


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

export function GamingScreen({initial, platform = currentPlatform()}: {
  initial?: GamingStatus; platform?: DesktopPlatform;
}) {
  const {language, formatBytes} = useI18n();
  const [filters,setFilters] = useState(defaultFilters);
  const tr = (en: string, fa: string) => language === "fa" ? fa : en;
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
  const problem = tr("Optimizer status unavailable. Check the local daemon. Retrying…", "وضعیت بازی‌ها در دسترس نیست. سرویس محلی را بررسی کنید. تلاش دوباره…");
  if (!data) return <p role="status">{error ? problem : tr("Looking for apps and games…", "در حال بررسی بازی‌ها…")}</p>;
  const preferences = data.preferences ?? {};
  const customIds = new Set([...Object.keys(preferences), ...Object.keys(notes), selected].filter(id => id.startsWith("custom:")));
  const titles = [...data.titles, ...Array.from(customIds, customTitle)];
  const activity = gamingActivity(data);
  const library = filterLibrary(titles, filters, new Set(activity.map(a=>a.title.id)), new Set(Object.keys(preferences)));
  const visible = new Set(library.map(t=>t.id));
  const running = activity.filter(a=>visible.has(a.title.id));
  const title = library.find(t => t.id === selected) ?? running[0]?.title ?? library[0];
  const unfiltered = !filters.group && filters.kind === "all" && !filters.publisher && !filters.running && !filters.saved;
  const flows = running.find(item => item.title.id === title?.id)?.flows ?? [];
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
  const reused = job?.result?.reused_connection ? tr("Reused", "اتصال قبلی") : undefined;
  const ms = (value?: number | null) => value == null ? "—" : value + " ms";
  const active = data.active && !error;
  const showStats = !error && (data.active || flows.length > 0);
  const up = flows.reduce((n,f) => n + f.bytes_up, 0);
  const down = flows.reduce((n,f) => n + f.bytes_down, 0);
  const udp = flows.filter(f => f.transport.toLowerCase() === "udp").length;
  return <div className="gaming-screen">
    {error && <p role="alert">{problem}</p>}
    <Panel className="game-dashboard" title="App & game library" actions={<Button shortcut="gaming.auto" size="sm" onClick={() => choose("")}>{tr("Auto select", "انتخاب خودکار")}</Button>}>
      {data.profile && presets[data.profile] && <div className="optimizer-preset">
        <SelectField label="Traffic preset" value={data.profile} disabled={saving || error}
          onChange={event => void preset(event.target.value as OptimizerProfile)}>
          {Object.entries(presets).map(([id,[label]]) => <option key={id} value={id}>{label}</option>)}
        </SelectField>
        <small>{!data.enabled && "Priority is off. "}{presets[data.profile][1]} Changes apply to TUN and are saved automatically.</small>
      </div>}
      {presetError && <small role="alert">Could not save this preset. Try again.</small>}
      <GamingFilters filters={filters} change={setFilters} titles={titles} count={library.length}/>
      <div className="game-overview">
        <div className="game-picker">
          {title && <GamingIcon title={title}/>}
          <GamingCombo label={tr("Game or app", "بازی یا برنامه")} shortcut="gaming.search"
            value={title?.name ?? ""} options={library} allowCustom={unfiltered} onSelect={item => choose(item.id)} disabled={saving}/>
          {!title && <div className="game-line">
            <small role="status">{tr("No matching titles.","عنوانی با این فیلترها پیدا نشد.")}</small>
            <Button size="sm" onClick={()=>setFilters(defaultFilters)}>{tr("Show all titles","نمایش همهٔ عنوان‌ها")}</Button>
          </div>}
        </div>
        {title && <dl className="game-stats">
          <div><dt>Connections</dt><dd>{showStats ? flows.length : "—"}</dd></div>
          <div><dt>UDP</dt><dd>{showStats ? udp : "—"}</dd></div>
          <div><dt>Sent</dt><dd dir="ltr">{showStats ? formatBytes(up) : "—"}</dd></div>
          <div><dt>Received</dt><dd dir="ltr">{showStats ? formatBytes(down) : "—"}</dd></div>
        </dl>}
      </div>
    </Panel>
    <Panel title={tr("Running now", "در حال اجرا")} actions={<Badge tone={active ? "success" : "neutral"}>
      {active ? tr("TUN connected", "تونل متصل است") : tr("TUN unavailable", "تونل در دسترس نیست")}
    </Badge>}>
      <div className="game-roster">
        {running.map(({title:t, flows:connections, priority, interactive, app, web}) =>
          <button type="button" className="game-activity" key={t.id} aria-pressed={title?.id === t.id}
            onClick={() => choose(t.id)}>
            <GamingIcon title={t}/>
            <strong dir="auto">{t.name}</strong>
            <span>{priority ? tr("Game priority", "اولویت بازی") : interactive ? tr("Interactive UDP", "UDP تعاملی") :
              connections.some(f => f.focus === "responsive") ? "Short replies" :
              connections.some(f => f.focus === "media") ? "Media startup" :
              connections.length ? tr("Standard", "عادی") : tr("No identified flows", "بدون اتصال شناسایی‌شده")}</span>
            <small>{app + web === connections.length && connections.length > 0
              ? [app && `App · ${app}`, web && `Web · ${web}`].filter(Boolean).join("  /  ")
              : `Connections · ${connections.length}`}
              {testing[t.id] ? tr(" · Testing…", " · در حال تست…") :
                !error && results[t.id]?.result?.latency_ms != null && <bdi> · HTTPS {ms(results[t.id]?.result?.latency_ms)}{results[t.id]?.result?.reused_connection && tr(" (reused)", " (اتصال قبلی)")}</bdi>}
            </small>
          </button>)}

        {!running.length && !unfiltered && <small>{tr("No running titles match these filters.","هیچ عنوان در حال اجرایی با فیلترها مطابقت ندارد.")}</small>}
        {!running.length && unfiltered && data.available && <span>Start a supported app or game, or choose one above.</span>}
        {!data.available && <span>{tr("Process list unavailable. Only identified sockets are shown.", "فهرست برنامه‌ها در دسترس نیست. فقط اتصال‌های شناسایی‌شده نمایش داده می‌شوند.")}</span>}
      </div>
      <Switch label={data.profile ? "Enable traffic priority" : "Prioritize game traffic"} checked={data.enabled} disabled={saving || error}
        hint="Games go first in every preset. Calls and short replies share the next turn. Ordinary traffic keeps a turn, even under load."
        onChange={enabled => void configure(enabled)} />
      <small>{active && !data.measured_groups ? tr("No measured group on this tunnel. Game priority keeps the configured route.",
        "این تونل گروه خروجی با سنجش پیاپی ندارد. اولویت بازی روی مسیر تنظیم‌شده اعمال می‌شود.") : tr("New VPN connections can use a steadier exit in the same monitored group. Game priority gives more weight to jitter. Open connections keep their route.",
        "اتصال‌های جدید VPN می‌توانند از خروجی پایدارتر همان گروه استفاده کنند. با اولویت بازی، نوسان تأخیر وزن بیشتری دارد. مسیر اتصال باز ثابت می‌ماند.")}</small>
      {platform === "windows" && <Switch label={tr("Pause Windows Update downloads", "توقف دانلودهای Windows Update") +
        (data.update_seconds ? " · " + Math.ceil(data.update_seconds / 60) + " min" : "")}
        hint={tr("Up to 30 minutes during game traffic. Filters new TUN flows to known download hosts only.", "تا ۳۰ دقیقه هنگام فعالیت بازی، فقط اتصال جدید تونل به میزبان‌های شناخته‌شدهٔ دانلود مسدود می‌شود.")}
        checked={data.update_seconds > 0} disabled={saving || !active || !data.enabled} onChange={v => void configure(data.enabled, v)} />}
    </Panel>
    {title && <div className="gaming-columns">
      <Panel title="Title settings" actions={<GamingIcon title={title} caption/>}>
        <div className="games-running">
          <strong dir="auto">{title.name}</strong>
          {"group" in title && title.group && <Badge>{categories[title.group]}</Badge>}
          {"native" in title && title.native === false && title.id !== "lan" && <Badge>Web only</Badge>}
          {title.publisher && <Badge>{title.publisher}</Badge>}
          {saved && <Badge tone="success">{tr("Saved","ذخیره‌شده")}</Badge>}
          {!!flows.length && <Badge>{flows.length} {tr("live","فعال")}</Badge>}
        </div>
        {title.id.startsWith("custom:") && <small>{tr("Custom titles store notes only. Automatic detection and tests require a supported title.",
          "عنوان دلخواه فقط برای یادداشت است. تشخیص خودکار و تست به عنوان پشتیبانی‌شده نیاز دارند.")}</small>}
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
        {!!data.profile && !title.game && title.id !== "lan" && !title.id.startsWith("custom:") &&
          <Switch label="Include in Custom preset" checked={note.priority} disabled={saving}
            hint="Save this app, then choose Custom to favor short replies or media startup. Large downloads still share capacity."
            onChange={priority => change({priority})}/>}
        {title.game && <Switch label={tr("Priority for this game", "اولویت این بازی")} checked={note.priority}
          hint={tr("Requires traffic priority. Save to apply.", "کلید اصلی اولویت بازی باید روشن باشد. برای اعمال، ذخیره کنید.")}
          disabled={saving} onChange={priority => change({priority})}/>}
        <GamingCombo key={title.id} label={tr("Region", "منطقه")} value={note.region} options={regionOptions}
          onEdit={region => change({region})} onSelect={item => change({region:item.name})} disabled={saving}/>
        {title.region && <small dir="auto">{title.region}</small>}
        <TextField type="number" min={0} max={60000} step={1} label={tr("Reported ping (ms)", "پینگ گزارش‌شده (میلی‌ثانیه)")}
          disabled={saving} value={note.ping} onChange={e => change({ping:e.target.value})}
          error={valid ? undefined : tr("Enter a whole number from 0 to 60000.", "عدد صحیح بین ۰ تا ۶۰۰۰۰ وارد کنید.")}
          hint={tr("Region and ping are local notes. Suggestions do not change the match server.",
            "منطقه و پینگ یادداشت محلی‌اند. انتخاب گزینهٔ پیشنهادی سرور مسابقه را تغییر نمی‌دهد.")}/>
        <div className="game-line">
          <small role="status">{notice?.id === title.id ? (notice.ok ? tr("Saved", "ذخیره شد") :
            tr("Save failed. Your edits are still here.", "ذخیره نشد. تغییرات همچنان در فرم هستند.")) :
            notes[title.id] ? tr("Unsaved changes", "ذخیره نشده") : ""}</small>
          <Button variant="primary" loading={saving} disabled={!valid || error}
            onClick={() => void persist()}>{tr("Save for this title", "ذخیره برای این عنوان")}</Button>
        </div>
      </Panel>
      {title.service && <Panel title={tr("Service test", "تست سرویس")} actions={<Button shortcut="gaming.test" variant="primary" loading={!!testing[title.id]}
        disabled={!active || !!testing[title.id]} onClick={() => void run()}>{tr("Test latency", "سنجش تأخیر")}</Button>}>
        <div className="game-line"><b dir="auto">{title.name}</b><span dir="ltr">{title.service}</span></div>
        {job?.result?.reused_connection != null && <Badge tone={job.result.reused_connection ? "success" : "neutral"}>
          {job.result.reused_connection ? tr("Reused HTTPS connection", "استفادهٔ مجدد از اتصال HTTPS") : tr("New HTTPS connection","اتصال جدید HTTPS")}
        </Badge>}
        <div role="status" className="game-timing game-results">
          <span>{tr("VPN setup", "اتصال از مسیر VPN")} <b dir="auto">{reused ?? ms(job?.result?.connect_ms)}</b></span>
          <span>TLS <b dir="auto">{reused ?? ms(job?.result?.tls_ms)}</b></span>
          <span>{tr("Response", "پاسخ")} <b dir="ltr">{ms(job?.result?.response_ms)}</b></span>
          <span>{tr("HTTPS total", "کل HTTPS")} <b dir="ltr">{ms(job?.result?.latency_ms)}</b></span>
          {job !== undefined && job?.status !== "pass" && <Badge tone="warning">{tr("Test incomplete", "تست ناقص")}</Badge>}
        </div>
        <details className="game-more">
          <summary>{tr("How to read the test","راهنمای نتیجهٔ تست")}</summary>
          <small>{data.service_keepalive ? tr("TLS stays active during reuse. After 20 seconds idle or 30 seconds total, the next test opens a new connection and verifies the server again. Each test requests fresh headers. Match ping can differ.",
          "روی اتصال قبلی هم TLS فعال است. پس از ۲۰ ثانیه بیکاری یا ۳۰ ثانیه از شروع اتصال، تست بعدی اتصال تازه می‌سازد و هویت سرور را دوباره بررسی می‌کند. هر تست هدرهای تازه می‌گیرد. پینگ مسابقه ممکن است متفاوت باشد.") :
          tr("HTTPS total includes connector setup, TLS and the wait for response headers. A match may use a different server.",
          "زمان کل شامل اتصال، TLS و انتظار برای هدر پاسخ سرویس است. سرور مسابقه ممکن است متفاوت باشد.")}</small>
        </details>
      </Panel>}
    </div>}
    {title && <GamingConnections key={title.id + ":" + data.session} flows={flows}/>}
    {!error && title && (data.domain_routes || (active && data.downloads)) &&
      <GamingServices key={title.id + ":" + data.session} data={data} selected={title.id} saving={saving}
        failed={downloadError === title.id} change={download}/>}
  </div>;
}
