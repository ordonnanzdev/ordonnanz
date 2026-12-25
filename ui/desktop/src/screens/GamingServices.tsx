import { useState } from "react";
import { createPortal } from "react-dom";
import { DialogPresence, Badge, Button, Dialog, DialogActions, Panel } from "../components/ui";
import type { DomainRoute, DownloadAction, DownloadRoute, GamingStatus } from "../daemonApi";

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
  const labels: Record<string,string> = {
    store: "Store", login: "Sign-in",
    api: "Online API", community: "Community",
    invites: "Invites", gateway: "Gateway",
    voice: "Voice signaling",
    attachments: "Attachments", media: selected === "discord" ? "Media proxy" : "Media assets",
    updates: "Updates", status: "Service status",
    support: "Support", website: "Website",
    service: "Service website",
    downloads: "Downloads", friends: "Friends",
  };
  const reasons: Record<string,string> = {
    connect: "Connection failed",
    timeout: "Timed out",
    tls: "TLS failed",
    interface: "No direct interface",
    http: "Invalid response",
    fallback: "Direct failed, retried VPN",
  };
  const policies = {
    blocked: "Blocked by your routing rules",
    direct: "Already routed directly",
    rule: "Managed by a routing rule",
    unavailable: "No test connector",
  };
  const outcome = (status: string | null | undefined, ms: number | null) => {
    if (status && reasons[status]) return reasons[status];
    const code = status ? "HTTP " + status : "";
    return [code, ms == null ? "" : ms + " ms"].filter(Boolean).join(" · ") || "No result";
  };
  const advice = (route: DownloadRoute) => {
    if (route.policy) return policies[route.policy];
    if (route.checking) return "Comparing…";
    if (!route.fresh) return "DNS match unavailable";
    if (route.recommended) return "Direct responded faster";
    if (!route.tested) return "Untested";
    if (route.direct_status === "451") return "Direct request restricted (451)";
    if (route.direct_status === "403") return "Direct request denied (403)";
    if (route.direct_status?.startsWith("2")) return "Direct responded successfully";
    if (route.direct_status === "tls") return "Direct TLS handshake failed";
    if (route.direct_ms == null && route.vpn_status?.startsWith("2")) return "Only VPN returned HTTP headers";
    return "Review both results";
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
  return <Panel title={"Service routes"}>
    <strong dir="auto">{title.name}</strong>
    <small>{data.active ? "Starting a direct test exposes your public IP to the host. A failed test alone cannot prove filtering. An address rule applies to the observed host and IP for this session." :
      "Direct domain rules are saved on this device and apply the next time TUN connects."}</small>
    <small>{"Direct routes expose your public IP and affect new TCP connections from any app when the service host is identified. Saved domain rules keep working when the DNS hint is older or shared; address comparisons use TCP 80 and 443."}</small>
    {!!data.optimizer_direct_domains?.length && <small role="note">{"Optimizer controls the saved direct domains. Removing a domain rule here returns it to normal routing; deleting its routing rule elsewhere is restored automatically."}</small>}
    {selected === "discord" && domains.some(d => d.category === "voice") &&
      <small>{"Discord can change regional voice hosts. This rule covers TCP 443 signaling only. UDP voice traffic and other ports keep their existing routes."}</small>}
    {sharedSite && <small>{"Titles using this shared website share its address comparisons and direct rules. Live game connections are separate."}</small>}
    {failed && <p role="alert">{"Route unavailable. Check the latest results and retry."}</p>}
    {(routes.length > 1 || domains.length > 1 || view !== "all") &&
      <div className="games-running ui-segmented" role="group" aria-label={"Filter service routes"}>
        {([["all","All routes"],["tested","Tested"],
          ["pending","Untested"],["direct","Direct rules"]] as const).map(([id,label]) =>
          <Button size="sm" key={id}
            aria-pressed={view === id} onClick={() => { show(undefined); setView(id); }}>{label}</Button>)}
      </div>}
    {!visibleRoutes.length && !visibleKeys.length && view !== "all" &&
      <small role="status">{"No routes match this filter."}</small>}
    <DialogPresence present={Boolean(comparison)}>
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
            <span>{!data.active ? "After connecting, open the service to see its TCP 80 and 443 addresses." :
              "Use the service normally. A recent, unique DNS match and a new TCP 80 or 443 connection are required for address tests. A saved domain rule applies by name on new TCP connections."}</span>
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
    </DialogPresence>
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
          {!route.policy && <Badge tone={(route.outbound || route.domain_direct) && route.fresh ? "success" : "neutral"}><bdi>{route.outbound ?? (route.domain_direct ? "Direct by domain" : "VPN")}</bdi></Badge>}
          <span role="status">{advice(route)}</span>
        </div>
        <div className="games-running">
          <Button size="sm" aria-haspopup="dialog" onClick={e => openComparison(route.token, e.currentTarget)}>
            {route.policy ? "Route details" : route.checking ? "Comparing…" : route.tested
              ? (route.fresh ? "View results" : "Previous results") : route.fresh ? "Test address" : "DNS details"}
          </Button>
          {!route.policy && (route.outbound ? <Button size="sm" disabled={saving} onClick={() => change(route.token,"remove")}>{"Remove direct route"}</Button> :
            !route.domain_direct && route.fresh && !route.checking && (route.category || route.recommended) &&
            <Button size="sm" variant={route.recommended ? "primary" : undefined} disabled={saving}
              onClick={() => change(route.token,"direct")}>{"Use direct"}</Button>)}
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
          {missing && <small>{"No eligible address observed"}</small>}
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
              <Badge tone="success">{data.active ? "Direct by domain" : "Queued"}</Badge>
              <Button size="sm" disabled={saving} onClick={() => change(rule.token,"domain_remove")}>
                {"Remove domain rule"}</Button></> :
              <Button size="sm" disabled={saving} onClick={() => show(preview === rule.token ? undefined : rule.token)}>
                {preview === rule.token ? "Cancel" : "Add by domain"}</Button>}
            </div>
          </div>
          {preview === rule.token && !rule.enabled && <div className="game-flow">
            <code dir="ltr">{rule.host}{rule.subdomains && " + *." + rule.host} · New TCP → Direct</code>
            <small>{rule.subdomains ? "Includes all subdomains." : "Exact host only."}
              {" "}{"No fixed IP, GeoIP or GeoSite list. Explicit routing rules take precedence."}</small>
            <small>{"Any app can expose your public IP to this destination. Existing connections stay open. This choice is saved across sessions and restarts."}</small>
            <Button size="sm" variant="primary" disabled={saving} onClick={() => { show(undefined); change(rule.token,"domain_direct"); }}>
              {data.active ? "Confirm direct now" : "Save direct domain"}</Button>
          </div>}
        </div>)}
      </div>;
    })}
    {games.map(game => {
      const flows = data.flows.filter(f => f.title === game.id);
      return <div key={game.id} className="game-line">
        <strong><bdi>{game.name}</bdi> · {"Game connections"}</strong>
        <small>{flows.length ? <>{flows.length} · <bdi>{Array.from(new Set(flows.map(f=>f.outbound))).join(", ")}</bdi></> :
          "No identified connections"}</small>
      </div>;
    })}
    {!!games.length && <small>{"Game sockets are shown separately. HTTPS tests cannot measure match availability or UDP ping."}</small>}
  </Panel>;
}
