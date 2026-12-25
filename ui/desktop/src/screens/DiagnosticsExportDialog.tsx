import { useState } from "react";
import { desktopBuild, desktopVersion } from "../buildInfo";
import { saveLogExport } from "../bridge/client";
import { ContextHelp, Button, Dialog, DialogActions, ErrorBanner, TextAreaField } from "../components/ui";
import { networkApi, settingsApi, statusApi } from "../daemonApi";
import { notify } from "../notifications";
import { currentPlatform } from "../platform";
import { logSourceLabels, serializeDiagnostics } from "./logExport";
import { describeFailure } from "./SettingsScreen";
import { useDesktopLayout } from "../desktopLayout";

const sections = {
  ...logSourceLabels,
  details: "Connection and network details",
};

type Section = keyof typeof sections;

export function DiagnosticsExportDialog({ onClose }: { onClose: () => void }) {
  const { layout } = useDesktopLayout();
  const compact = layout === "compact";
  const [include, setInclude] = useState<Record<Section, boolean>>({
    logs: true, routing: true, events: true, details: true,
  });
  const [content, setContent] = useState("");
  const [unavailable, setUnavailable] = useState<string[]>([]);
  const [operation, setOperation] = useState<"preview" | "save" | null>(null);
  const [error, setError] = useState("");

  const prepare = async () => {
    setOperation("preview");
    setError("");
    try {
      const missing: string[] = [];
      const read = async <T,>(selected: boolean, name: string, fetch: () => Promise<T>) => {
        if (!selected) return undefined;
        try {
          return await fetch();
        } catch {
          missing.push(name);
          return undefined;
        }
      };
      const [logs, routing, events, status, settings, dns, network] = await Promise.all([
        read(include.logs, sections.logs, () => networkApi.logs(0)),
        read(include.routing, sections.routing, () => networkApi.routingLogs(0)),
        read(include.events, sections.events, () => networkApi.events()),
        read(include.details, "Connection status", statusApi.status),
        read(include.details, "Connection settings", settingsApi.get),
        read(include.details, "DNS status", networkApi.dnsStatus),
        read(include.details, "System network", networkApi.systemMap),
      ]);
      if ([logs, routing, events, status, settings, dns, network].every((source) => source === undefined)) {
        setError("The core did not provide any selected sources. Check that the core is running and try again.");
        return;
      }

      const connection = settings?.settings.connection;
      const details = include.details ? {
        app_version: desktopVersion,
        app_build: desktopBuild(),
        platform: currentPlatform(),
        connection: status && {
          state: status.state,
          profile: status.profile,
          since: status.since,
          generation: status.generation,
          startup_stage: status.startup_stage,
          reconnect_pending: status.reconnect_pending,
          profile_switch_guard: status.profile_switch_guard,
          last_exit_reason: status.last_exit_reason,
          startup_dns_warning: status.startup_dns_warning,
          key_exchange: status.post_quantum?.key_exchange,
          authentication: status.post_quantum?.authentication,
        },
        settings: connection && {
          mode: connection.mode,
          mtu: connection.mtu,
          ipv6_policy: connection.ipv6_policy,
          strict_route: connection.strict_route,
          kill_switch: connection.kill_switch,
          automatic_reconnect: settings?.settings.connection.reconnect_on_network_change,
        },
        dns: dns && {
          mode: dns.mode,
          generation: dns.generation,
          cache_entries: dns.cache_entries,
          local_server: dns.local_server,
          remote_server: dns.remote_server,
          final_server: dns.final_server,
          udp_dns_available: dns.udp_dns_available,
          encrypted_dns_fallback: dns.encrypted_dns_fallback,
          servers: dns.servers.map(({ tag, path }) => ({ tag, path })),
        },
        system_network: network && {
          default_routes: network.default_routes.map(({ family, destination, interface: device, gateway, flags }) =>
            ({ family, destination, interface: device, gateway, flags })),
          interfaces: network.interfaces.map(({ name, kind, up, mtu, addresses }) =>
            ({ name, kind, up, mtu, address_families: [...new Set(addresses.map(({ family }) => family))] })),
          dns: { source: network.dns.source, servers: network.dns.servers },
          conflicts: network.conflicts.map(({ code, severity }) => ({ code, severity })),
          proxy: {
            source: network.proxy.source,
            http: Boolean(network.proxy.http_proxy),
            https: Boolean(network.proxy.https_proxy),
            socks: Boolean(network.proxy.socks_proxy),
            auto_config: Boolean(network.proxy.auto_config_url),
          },
        },
      } : {};
      setUnavailable(missing.sort());
      setContent(serializeDiagnostics({ logs: logs ?? [], routing: routing ?? [], events: events ?? [] }, details, missing));
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setOperation(null);
    }
  };

  const save = async () => {
    setOperation("save");
    setError("");
    try {
      const filename = await saveLogExport("diagnostics", "json", content);
      notify(`Saved ${filename} in Downloads.`);
      onClose();
    } catch (failure) {
      setError(describeFailure(failure));
    } finally {
      setOperation(null);
    }
  };

  const close = () => { if (!operation) onClose(); };
  return (
    <Dialog open size="wide" title="Export diagnostics report" onClose={close}
      footer={<DialogActions dismiss={<Button onClick={close} disabled={Boolean(operation)}>Cancel</Button>}
        actions={content
          ? <Button variant="primary" loading={operation === "save"} onClick={() => void save()}>Save report</Button>
          : <Button variant="primary" loading={operation === "preview"} disabled={!Object.values(include).some(Boolean)}
            onClick={() => void prepare()}>Preview report</Button>} />}>
      {!compact && <p>Choose what to include and review the exact JSON before saving a local copy in Downloads.</p>}
      <fieldset className="diagnostics-export__sections" disabled={Boolean(operation)}>
        <legend><span className="ui-help-row">
          Include in report
          <ContextHelp label="Include in report">
            <p>Preview the JSON before saving a local copy. Logs may contain profile names, timestamps, domains and IP addresses. Network details may include interface names, gateways and DNS addresses.</p>
          </ContextHelp>
        </span></legend>
        {(Object.keys(sections) as Section[]).map((section) => (
          <label key={section}>
            <input type="checkbox" checked={include[section]} onChange={(event) => {
              setInclude({ ...include, [section]: event.target.checked });
              setContent("");
              setUnavailable([]);
              setError("");
            }} />
            {sections[section]}
          </label>
        ))}
      </fieldset>
      {compact ? <p className="ui-field__hint">Review the report for private data before sharing.</p> : <p className="ui-field__hint">
        Logs can contain profile names, timestamps, domains and IP addresses. Network details add
        connection and DNS status, interface names, default gateways and DNS server addresses.
        Review the report before sharing. Saving writes only to this computer.
      </p>}
      {error && <ErrorBanner message={error} />}
      {unavailable.length > 0 && <p role="status">Unavailable sources: {unavailable.join(", ")}.</p>}
      {content && <TextAreaField label="Report preview" ltr readOnly value={content}
        rows={12} className="diagnostics-export__preview" />}
    </Dialog>
  );
}
