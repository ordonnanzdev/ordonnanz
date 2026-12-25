import { useLayoutEffect, useRef, useState } from "react";
import type { GameFlow } from "../daemonApi";
import { ContextHelp, Badge, Button, Panel, SelectField, TextField } from "../components/ui";
import { useI18n } from "../i18n";

export function visibleFlows(flows: GameFlow[], protocol:string, query:string, order:string, source = "") {
  const match = query.trim().toLowerCase();
  const shown = flows.filter(f => (!source || f.source === source) && (!protocol || f.transport.toLowerCase() === protocol) &&
    (!match || [f.destination,f.outbound,f.region_hint].some(v=>v?.toLowerCase().includes(match))));
  if (order === "reply") shown.sort((a,b) => (a.first_reply_ms ?? Infinity) - (b.first_reply_ms ?? Infinity));
  if (order === "down") shown.sort((a,b) => b.bytes_down - a.bytes_down);
  if (order === "up") shown.sort((a,b) => b.bytes_up - a.bytes_up);
  if (order === "priority") shown.sort((a,b) => Number(b.priority) - Number(a.priority));
  return shown;
}

export function GamingConnections({flows}: {flows:GameFlow[]}) {
  const {formatBytes} = useI18n();
  const ms = (n:number | null) => n == null ? "—" : n + " ms";
  const [query, search] = useState("");
  const [source, setSource] = useState("");
  const [protocol, setProtocol] = useState("");
  const [order, sort] = useState("");
  const viewport = useRef<HTMLDivElement>(null);
  const shown = visibleFlows(flows,protocol,query,order,source);
  const filtered = !!(protocol || query || order || source);
  const scrollable = shown.length > 3;
  // A single observer accounts for classic horizontal scrollbars and font scaling.
  useLayoutEffect(() => {
    const box = viewport.current;
    const table = box?.querySelector("table");
    if (!box || !table || !scrollable) return;
    const resize = () => {
      const firstHidden = table.rows[4];
      if (!firstHidden) return;
      const height = firstHidden.getBoundingClientRect().top - table.getBoundingClientRect().top;
      box.style.maxHeight = Math.ceil(height + box.offsetHeight - box.clientHeight) + "px";
    };
    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(box);
    observer.observe(table);
    return () => {
      observer.disconnect();
      box.style.removeProperty("max-height");
    };
  }, [scrollable]);
  useLayoutEffect(() => {
    viewport.current?.scrollTo(0, 0);
  }, [query, protocol, order, source]);
  return <Panel className="game-live" title={"Live connections"} actions={<Badge>
    {shown.length === flows.length ? flows.length : <bdi>{shown.length} / {flows.length}</bdi>}
  </Badge>}>
    {!flows.length && <span>{"No verified connection for this title. Socket ownership can be unavailable."}</span>}
    {(flows.length > 0 || filtered) && <>
      <div className="game-line">
        <small dir="ltr">↑ {formatBytes(shown.reduce((n,f)=>n+f.bytes_up,0))} · ↓ {formatBytes(shown.reduce((n,f)=>n+f.bytes_down,0))}</small>
        {scrollable && <small>Scroll to view all {shown.length} connections</small>}
        {filtered && <Button size="sm" variant="ghost" onClick={()=>{ search(""); setProtocol(""); setSource(""); sort(""); }}>
          {"Reset view"}</Button>}
      </div>
      <details className="game-more">
        <summary>{"Advanced connection view"}</summary>
        <div className="game-filter-options">
          <TextField type="search" label={"Destination, exit or region"} value={query}
            onChange={e=>{search(e.target.value);}}/>
          {(source || flows.some(f => f.source)) && <SelectField label="Source" value={source}
            onChange={e => setSource(e.target.value)}>
            <option value="">All sources</option>
            <option value="app">App</option>
            <option value="web">Web</option>
          </SelectField>}
          <SelectField label={"Protocol"} value={protocol}
            onChange={e=>{setProtocol(e.target.value);}}>
            <option value="">{"All protocols"}</option>
            <option value="udp">UDP</option><option value="tcp">TCP</option>
          </SelectField>
          <SelectField label={"Sort by"} value={order} onChange={e=>sort(e.target.value)}>
            <option value="">{"Default order"}</option>
            <option value="reply">{"Fastest first reply"}</option>
            <option value="priority">{"Priority first"}</option>
            <option value="down">{"Most downloaded"}</option>
            <option value="up">{"Most uploaded"}</option>
          </SelectField>
          <small>{"Totals include all matching live connections. Sorting does not change traffic priority."}</small>
        </div>
      </details>
      {!shown.length && <small role="status">{"No matching connections."}</small>}
    </>}
    {!!shown.length && <div ref={viewport} className="game-flow-scroll" role="region"
      aria-label="Connection list" tabIndex={0}>
      <table aria-label="Live connections" className="ui-table">
        <thead><tr>
          <th scope="col">Destination</th>
          <th scope="col">Exit</th>
          <th scope="col">First reply</th>
          <th scope="col">Sent</th>
          <th scope="col">Received</th>
        </tr></thead>
        <tbody>
          {shown.map(f => {
            const destination = f.transport.toUpperCase() + " " + f.destination;
            const source = [
              f.source && (f.source === "web" ? "Web" : "App"),
              f.geo_match && (f.geo_match === "geoip" ? "GeoIP estimate" : "GeoSite"),
              f.region_hint && "DNS region hint · " + f.region_hint,
            ].filter(Boolean).join(" · ");
            const status = [
              f.priority && "Priority",
              f.interactive && "Interactive UDP",
              f.focus === "responsive" && "Short replies",
              f.focus === "media" && "Media startup",
              f.stage === "measured" && "Measured route",
              f.stage === "gaming" && "Gaming route",
            ].filter(Boolean).join(" · ");
            return <tr key={f.id}>
              <td>
                <code dir="ltr" title={destination}>{destination}</code>
                {source && <small title={source}>{source}</small>}
              </td>
              <td>
                <bdi title={f.outbound}>{f.outbound || "—"}</bdi>
                {status && <small className={f.priority ? "game-flow-priority" : undefined}
                  title={status}>{status}</small>}
              </td>
              <td><b dir="ltr">{ms(f.first_reply_ms)}</b></td>
              <td>{formatBytes(f.bytes_up)}</td>
              <td>{formatBytes(f.bytes_down)}</td>
            </tr>;
          })}
        </tbody>
      </table>
    </div>}
    {flows.some(f => f.source === "web") && <ContextHelp label="About web traffic identification"><small>Web matches a browser connection to a service. GeoIP estimates can include unrelated sites on shared addresses. It may be a background request. Only identified apps use reserved slots.</small></ContextHelp>}
    {!!shown.length && <small>{"First reply includes application delay. A DNS region can refer to an edge server."}</small>}
  </Panel>;
}
