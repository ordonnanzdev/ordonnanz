import { useState } from "react";
import { createPortal } from "react-dom";
import { Badge, Button, Dialog, DialogActions, Panel } from "../components/ui";
import type { DomainRoute, DownloadAction, DownloadRoute, GamingStatus } from "../daemonApi";
import { useI18n } from "../i18n";

const categories: Record<string, string[]> = {
  steam: ["store", "login", "api", "community", "downloads"],
  epic: ["store", "login", "friends", "downloads"],
};

/** An observed sibling must not hide an unobserved domain in the same category. */
export function hasObservedHost(domain: DomainRoute, routes: Pick<DownloadRoute, "host">[]) {
  return routes.some(r => matchesDomain(domain, r.host));
}

function matchesDomain(domain: DomainRoute, host: string) {
  return host === domain.host || (domain.subdomains && host.endsWith("." + domain.host));
}

export function GamingServices({data, selected, saving, failed, change}: {
  data: GamingStatus;
  selected: string;
  saving: boolean;
  failed: boolean;
  change: (token: string, action: DownloadAction) => void;
}) {
  const {language} = useI18n();
  const tr = (en: string, fa: string) => language === "fa" ? fa : en;
  const labels: Record<string,string> = {
    store: tr("Store", "فروشگاه"), login: tr("Sign-in", "ورود"),
    api: tr("Online API", "سرویس آنلاین API"), community: tr("Community", "انجمن"),
    invites: tr("Invites", "دعوت‌ها"), gateway: tr("Gateway", "درگاه پیام‌ها"),
    voice: tr("Voice signaling", "برقراری تماس صوتی"),
    attachments: tr("Attachments", "پیوست‌ها"), media: selected === "discord" ? tr("Media proxy", "واسط رسانه") : tr("Media assets", "فایل‌های رسانه‌ای"),
    updates: tr("Updates", "به‌روزرسانی‌ها"), status: tr("Service status", "وضعیت سرویس"),
    support: tr("Support", "پشتیبانی"), website: tr("Website", "وب‌سایت"),
    service: tr("Service website", "وب‌سایت سرویس"),
    downloads: tr("Downloads", "دانلودها"), friends: tr("Friends", "دوستان"),
  };
  const reasons: Record<string,string> = {
    connect: tr("Connection failed","اتصال ناموفق"),
    timeout: tr("Timed out","پایان مهلت"),
    tls: tr("TLS failed","خطای TLS"),
    interface: tr("No direct interface","رابط مستقیم در دسترس نیست"),
    http: tr("Invalid response","پاسخ نامعتبر"),
    fallback: tr("Direct failed, retried VPN","اتصال مستقیم ناموفق بود، تلاش مجدد با VPN"),
  };
  const policies = {
    blocked: tr("Blocked by your routing rules","مسدود طبق قوانین مسیریابی شما"),
    direct: tr("Already routed directly","مسیر مستقیم از قبل فعال است"),
    rule: tr("Managed by a routing rule","تابع قانون مسیریابی"),
    unavailable: tr("No test connector","مسیر تست در دسترس نیست"),
  };
  const outcome = (status: string | null | undefined, ms: number | null) => {
    if (status && reasons[status]) return reasons[status];
    const code = status ? "HTTP " + status : "";
    return [code, ms == null ? "" : ms + " ms"].filter(Boolean).join(" · ") || tr("No result","بدون نتیجه");
  };
  const advice = (route: DownloadRoute) => {
    if (route.policy) return policies[route.policy];
    if (route.checking) return tr("Comparing…","در حال مقایسه…");
    if (!route.fresh) return "DNS match unavailable";
    if (route.recommended) return tr("Direct responded faster","پاسخ مستقیم سریع‌تر بود");
    if (!route.tested) return tr("Untested","تست نشده");
    if (route.direct_status === "451") return tr("Direct request restricted (451)","درخواست مستقیم محدود شده (۴۵۱)");
    if (route.direct_status === "403") return tr("Direct request denied (403)","درخواست مستقیم رد شده (۴۰۳)");
    if (route.direct_status?.startsWith("2")) return tr("Direct responded successfully","پاسخ مستقیم موفق بود");
    if (route.direct_status === "tls") return "Direct TLS handshake failed";
    if (route.direct_ms == null && route.vpn_status?.startsWith("2")) return "Only VPN returned HTTP headers";
    return tr("Review both results","هر دو نتیجه را بررسی کنید");
  };
  const [comparison, setComparison] = useState<{token:string; container:Element}>();
  const openComparison = (token:string, trigger:HTMLElement) => {
    show(undefined);
    setComparison({token, container:trigger.closest(".i18n-root") ?? document.body});
  };
  const [preview, show] = useState<string>();
  const [view, setView] = useState<"all" | "tested" | "direct" | "pending">("all");
  const title = data.titles.find(t => t.id === selected);
  const domains = data.domain_routes?.filter(r => r.title === selected) ?? [];
  const sharedSite = domains.some(domain => data.domain_routes?.some(other =>
    other.title !== selected && other.host === domain.host));
  const routes = data.active ? (data.downloads ?? []).filter(r => r.title === selected ||
    domains.some(d => d.host === r.host && d.category === r.category)) : [];
  const keys = Array.from(new Set([...(categories[selected] ?? []), ...domains.map(d => d.category)]));
  const games = title?.game && data.active ? [title] : [];
  if (!title || !(keys.length || routes.length || games.length)) return null;
  const domain = domains.find(d => d.token === comparison?.token);
  const addresses = comparison ? routes.filter(r => domain
    ? matchesDomain(domain, r.host) : r.token === comparison.token) : [];
  const closeComparison = () => setComparison(undefined);
  const domainStatus = (rule: DomainRoute) => {
    const matches = routes.filter(r => matchesDomain(rule, r.host));
    if (matches.some(r => r.policy)) return "Check routing rules";
    if (matches.some(r => r.outbound)) return "Address override";
    return "VPN by default";
  };
  const visibleRoutes = routes.filter(r => view === "all" ||
    (view === "tested" && r.tested) || (view === "pending" && !r.tested) ||
    (view === "direct" && (r.domain_direct || r.outbound || r.policy === "direct")));
  const choicesFor = (key: string) => domains.filter(d => {
    if (d.category !== key || view === "tested") return false;
    if (view === "direct") return d.enabled;
    if (view !== "pending") return true;
    return !hasObservedHost(d, routes);
  });
  const visibleKeys = keys.filter(key => {
    if (view === "tested") return false;
    if (view === "direct") return domains.some(d => d.category === key && d.enabled);
    return view === "all" || choicesFor(key).length > 0 || !routes.some(r => (r.category ?? "downloads") === key);
  });
  return <Panel title={tr("Service routes", "مسیر سرویس‌ها")}>
    <strong dir="auto">{title.name}</strong>
    <small>{data.active ? tr("Starting a direct test exposes your public IP to the host. A failed test alone cannot prove filtering. An address rule applies to the observed host and IP for this session.",
      "مقایسه IP عمومی شما را به میزبان نشان می‌دهد. خطای تست به‌تنهایی فیلترینگ را ثابت نمی‌کند. مسیر مستقیمِ نشانی مشاهده‌شده فقط برای همین میزبان و نشانی در این نشست است.") :
      tr("Queue domains for the next TUN session. Restarting the daemon clears pending choices.",
        "دامنه‌ها را برای نشست بعدی تونل انتخاب کنید. با راه‌اندازی دوبارهٔ سرویس، انتخاب‌های در انتظار پاک می‌شوند.")}</small>
    <small>{tr("Direct routes expose your public IP and affect new TCP 443 connections from any app with a unique DNS match.",
      "مسیر مستقیم IP عمومی شما را نشان می‌دهد و بر اتصال‌های جدید TCP 443 همهٔ برنامه‌ها با تطبیق یکتای DNS اثر دارد.")}</small>
    {selected === "discord" && domains.some(d => d.category === "voice") &&
      <small>{tr("Discord can change regional voice hosts. This rule covers TCP 443 signaling only. UDP voice traffic and other ports keep their existing routes.",
        "میزبان منطقه‌ای تماس ممکن است تغییر کند. این قانون فقط ارتباط کنترلی روی TCP 443 را پوشش می‌دهد. صدای UDP و پورت‌های دیگر مسیر قبلی را حفظ می‌کنند.")}</small>}
    {sharedSite && <small>{tr("Titles using this shared website share its address comparisons and direct rules. Live game connections are separate.",
      "نتیجهٔ مقایسهٔ نشانی و قوانین مستقیم این وب‌سایت بین عنوان‌هایی که از آن استفاده می‌کنند مشترک است. اتصال‌های زندهٔ هر بازی جدا هستند.")}</small>}
    {failed && <p role="alert">{tr("Route unavailable. Check the latest results and retry.","مسیر در دسترس نیست. نتایج جدید را بررسی و دوباره تلاش کنید.")}</p>}
    {(routes.length > 1 || domains.length > 1 || view !== "all") &&
      <div className="games-running" role="group" aria-label={tr("Filter service routes","فیلتر مسیر سرویس‌ها")}>
        {([["all",tr("All routes","همهٔ مسیرها")],["tested",tr("Tested","تست‌شده")],
          ["pending",tr("Untested","تست‌نشده")],["direct",tr("Direct rules","قوانین مستقیم")]] as const).map(([id,label]) =>
          <Button size="sm" key={id} variant={view === id ? "primary" : "secondary"}
            aria-pressed={view === id} onClick={() => { show(undefined); setView(id); }}>{label}</Button>)}
      </div>}
    {!visibleRoutes.length && !visibleKeys.length && view !== "all" &&
      <small role="status">{tr("No routes match this filter.","مسیری مطابق این فیلتر نیست.")}</small>}
    {comparison && createPortal(
      <Dialog open title="VPN vs direct" onClose={closeComparison} className="game-compare"
        footer={<DialogActions dismiss={<Button onClick={closeComparison}>Close</Button>} actions={null}/>}>
        <div className="game-line">
          <strong>{title.name} · {labels[domain?.category ?? addresses[0]?.category ?? "service"]}</strong>
          {domain && <code>{domain.host}{domain.subdomains && " + *." + domain.host}</code>}
        </div>
        <small>Starting a test exposes your public IP to this host. It requests HTTPS headers
          on both paths without changing your route.</small>
        {failed && <span role="alert">The route changed or the test was unavailable. Check the latest address and retry.</span>}
        {!addresses.length && <div className="game-flow" role="status">
          <strong>{!data.active ? "Connect TUN to compare" : domain ? "Waiting for a matching address" : "Address no longer available"}</strong>
          <span>{!data.active ? "After connecting, open the service to see its TCP 443 addresses." :
            "Use the service normally. A recent, unique DNS match and a new TCP 443 connection are required. Shared addresses and private DNS can prevent detection."}</span>
        </div>}
        {addresses.map(route => {
          const canTest = route.fresh && !route.policy && !route.checking && !route.cooldown;
          const statuses = [route.vpn_status, route.direct_status];
          return <div key={route.token} className="game-flow">
            <code>{route.host} · {route.address}</code>
            <div className="game-timing" aria-live="polite">
              <span>VPN <b>{route.checking ? "Testing…" : outcome(route.vpn_status, route.vpn_ms)}</b></span>
              <span>Direct <b>{route.checking ? "Testing…" : outcome(route.direct_status, route.direct_ms)}</b></span>
            </div>
            {!route.checking && statuses.some(code => code === "403" || code === "404") &&
              <small>The server answered the root request. HTTP 403 means access was denied. HTTP 404 means the page was unavailable. Files and voice can still work.</small>}
            {!route.checking && statuses.includes("tls") &&
              <small>The TLS handshake failed before an HTTP response. This alone cannot confirm filtering.</small>}
            {!route.fresh && !route.policy && <small>DNS expired, changed or is shared. Any results above are from an earlier test. Existing connections keep their path. Use the service again to refresh detection.</small>}
            <div className="game-line">
              <span role="status">{route.cooldown && route.fresh && !route.checking && !route.policy
                ? "Wait a few seconds before retesting" : advice(route)}</span>
              <Button size="sm" variant="primary" disabled={saving || !canTest}
                onClick={() => change(route.token,"compare")}>
                {route.checking ? "Comparing…" : route.tested ? "Compare again" : "Start comparison"}
              </Button>
            </div>
          </div>;
        })}
        {(domain?.category === "voice" || addresses.some(r => r.category === "voice")) &&
          <small>Voice uses separate UDP traffic. These timings do not measure call quality or voice ping.</small>}
      </Dialog>, comparison.container)}
    {visibleRoutes.map(route => <div className="game-flow" key={route.token}>
      <div className="game-line">
        <strong><bdi>{title.name}</bdi> · {labels[route.category ?? "downloads"] ?? route.category}</strong>
        <code dir="ltr">{route.host} · {route.address}</code>
      </div>
      {route.tested && !route.checking && <div className="game-timing">
        <span>VPN <bdi>{outcome(route.vpn_status, route.vpn_ms)}</bdi></span>
        <span>Direct <bdi>{outcome(route.direct_status, route.direct_ms)}</bdi></span>
      </div>}
      <div className="game-line">
        <div className="games-running">
          {!route.policy && <Badge tone={(route.outbound || route.domain_direct) && route.fresh ? "success" : "neutral"}><bdi>{route.outbound ?? (route.domain_direct ? tr("Direct by domain","مستقیم با دامنه") : "VPN")}</bdi></Badge>}
          <span role="status">{advice(route)}</span>
        </div>
        <div className="games-running">
          <Button size="sm" aria-haspopup="dialog" onClick={e => openComparison(route.token, e.currentTarget)}>
            {route.policy ? "Route details" : route.checking ? "Comparing…" : route.tested
              ? (route.fresh ? "View results" : "Previous results") : route.fresh ? "Test address" : "DNS details"}
          </Button>
          {!route.policy && (route.outbound ? <Button size="sm" disabled={saving} onClick={() => change(route.token,"remove")}>{tr("Remove direct route","حذف مسیر مستقیم")}</Button> :
            !route.domain_direct && route.fresh && !route.checking && (route.category || route.recommended) &&
            <Button size="sm" variant={route.recommended ? "primary" : undefined} disabled={saving}
              onClick={() => change(route.token,"direct")}>{tr("Use direct","استفاده از مسیر مستقیم")}</Button>)}
        </div>
      </div>
    </div>)}
    {visibleKeys.map(key => {
      const choices = choicesFor(key);
      const missing = view === "pending" || !routes.some(r => (r.category ?? "downloads") === key);
      if (!missing && !choices.length) return null;
      return <div className="game-flow" key={key}>
        <div className="game-line">
          <strong>{labels[key] ?? key}</strong>
          {missing && <small>{tr("No eligible address observed","هنوز نشانی مناسب دیده نشده")}</small>}
        </div>
        {choices.map(rule => <div key={rule.token}>
          <div className="game-line">
            <code dir="ltr">{rule.host}{rule.subdomains && " + *." + rule.host}</code>
            <div className="games-running">
              {!rule.enabled && <Badge>{domainStatus(rule)}</Badge>}
              <Button size="sm" aria-haspopup="dialog" onClick={e => openComparison(rule.token, e.currentTarget)}>
                Compare with direct
              </Button>
              {rule.enabled ? <>
              <Badge tone="success">{data.active ? tr("Direct by domain","مستقیم با دامنه") : tr("Queued","در انتظار")}</Badge>
              <Button size="sm" disabled={saving} onClick={() => change(rule.token,"domain_remove")}>
                {tr("Remove domain rule","حذف قانون دامنه")}</Button></> :
              <Button size="sm" disabled={saving} onClick={() => show(preview === rule.token ? undefined : rule.token)}>
                {preview === rule.token ? tr("Cancel","لغو") : tr("Add by domain","افزودن با دامنه")}</Button>}
            </div>
          </div>
          {preview === rule.token && !rule.enabled && <div className="game-flow">
            <code dir="ltr">{rule.host}{rule.subdomains && " + *." + rule.host} · TCP 443 → Direct</code>
            <small>{rule.subdomains ? tr("Includes all subdomains.","شامل همهٔ زیردامنه‌ها.") : tr("Exact host only.","فقط همین میزبان.")}
              {" "}{tr("No fixed IP, GeoIP or GeoSite list. Explicit routing rules take precedence.",
                "هیچ IP ثابت یا فهرست GeoIP یا GeoSite اضافه نمی‌شود. قوانین صریح مسیریابی مقدم‌اند.")}</small>
            <small>{tr("Any app can expose your public IP to this destination. Existing connections stay open.",
              "اتصال هر برنامه به این مقصد می‌تواند IP عمومی شما را نشان دهد. اتصال‌های فعلی باز می‌مانند.")}</small>
            <Button size="sm" variant="primary" disabled={saving} onClick={() => { show(undefined); change(rule.token,"domain_direct"); }}>
              {data.active ? tr("Confirm direct for this session","تأیید مسیر مستقیم برای این نشست") :
                tr("Confirm for next TUN session","تأیید برای نشست بعدی تونل")}</Button>
          </div>}
        </div>)}
      </div>;
    })}
    {games.map(game => {
      const flows = data.flows.filter(f => f.title === game.id);
      return <div key={game.id} className="game-line">
        <strong><bdi>{game.name}</bdi> · {tr("Game connections","اتصال‌های بازی")}</strong>
        <small>{flows.length ? <>{flows.length} · <bdi>{Array.from(new Set(flows.map(f=>f.outbound))).join(", ")}</bdi></> :
          tr("No identified connections","اتصالی شناسایی نشده")}</small>
      </div>;
    })}
    {!!games.length && <small>{tr("Game sockets are shown separately. HTTPS tests cannot measure match availability or UDP ping.",
      "سوکت‌های بازی جدا نمایش داده می‌شوند. تست HTTPS دسترسی به مسابقه یا پینگ UDP را اندازه نمی‌گیرد.")}</small>}
  </Panel>;
}
