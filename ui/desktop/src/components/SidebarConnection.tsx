import { useEffect, useRef, useState } from "react";
import type { StatusResponse } from "../bridge/types";
import {
  TRAFFIC_RATE_STALE_MS,
  expireTrafficRates,
  readTrafficCounters,
  sampleTrafficRates,
  trafficRatesEqual,
  trafficRatesMoving,
  type TrafficRates,
  type TrafficSampler,
} from "../connectionTraffic";
import { useCoreStatusSnapshot } from "../coreStatus";
import { formatBytes } from "../i18n";
import {
  quickConnectionActionView,
  useConnectionActions,
  type QuickConnectionActionView,
} from "../connectionActions";
import { useProfilesDirectory } from "../profilesDirectory";
import { Icon } from "./Icon";
import { DIALOG_EXIT_MS, reducedMotionActive } from "./motion";
import { Button, StatusBadge, type Tone } from "./ui";

const openConnectionFallback = (): QuickConnectionActionView => ({
  kind: "open",
  label: "Open Connection",
  variant: "secondary",
  disabled: false,
  loading: false,
  title: "Open Connection",
});

const quickActionFor = (
  snapshot: ReturnType<typeof useCoreStatusSnapshot>,
  profiles: ReturnType<typeof useProfilesDirectory>,
  actions: ReturnType<typeof useConnectionActions>,
): QuickConnectionActionView => {
  if (!actions) return openConnectionFallback();
  return quickConnectionActionView({
    status: snapshot.status,
    unavailable: snapshot.unavailable,
    profiles: profiles?.profiles ?? [],
    profilesLoaded: profiles?.loaded ?? false,
    busyAction: actions.busyAction,
    confirming: actions.confirmingDisconnect,
    blocked: Boolean(actions.blockedReason),
  });
};

export type SidebarConnectionState =
  | "unknown"
  | "unavailable"
  | "disconnected"
  | "starting"
  | "stopping"
  | "reconnecting"
  | "error"
  | "connected";

export interface SidebarConnectionSummary {
  state: SidebarConnectionState;
  label: string;
  tone: Tone;
  profile: string | null;
}

/** Map the app shell's current status snapshot to an honest, distinct quick-access state. */
export const sidebarConnectionSummary = (
  status: StatusResponse | null,
  unavailable: boolean,
): SidebarConnectionSummary => {
  if (unavailable) {
    return { state: "unavailable", label: "Core unavailable", tone: "danger", profile: null };
  }
  if (!status) {
    return { state: "unknown", label: "Status unknown", tone: "warning", profile: null };
  }
  const profile = typeof status.profile === "string" && status.profile.trim()
    ? status.profile
    : null;
  switch (status.state) {
    case "active":
      return { state: "connected", label: "Connected", tone: "success", profile };
    case "starting":
      return { state: "starting", label: "Connecting", tone: "warning", profile };
    case "stopping":
      return { state: "stopping", label: "Disconnecting", tone: "warning", profile };
    case "error":
      return status.reconnect_pending === true
        ? { state: "reconnecting", label: "Reconnecting", tone: "warning", profile }
        : { state: "error", label: "Connection error", tone: "danger", profile };
    case "idle":
      return { state: "disconnected", label: "Disconnected", tone: "neutral", profile: null };
    default:
      return { state: "unknown", label: "Status unknown", tone: "warning", profile: null };
  }
};

const useSidebarTrafficRates = (
  status: StatusResponse | null,
  active: boolean,
): TrafficRates | null => {
  const [rates, setRates] = useState<TrafficRates | null>(null);
  const samplerRef = useRef<TrafficSampler | null>(null);
  const expiryRef = useRef<number | null>(null);
  useEffect(() => {
    const clearExpiry = () => {
      if (expiryRef.current !== null && typeof window !== "undefined") {
        window.clearTimeout(expiryRef.current);
        expiryRef.current = null;
      }
    };
    const countersValid = status !== null
      && Number.isFinite(status.bytes_up)
      && Number.isFinite(status.bytes_down);
    if (!active || !status || !countersValid) {
      clearExpiry();
      samplerRef.current = null;
      setRates(null);
      return clearExpiry;
    }
    const sample = sampleTrafficRates(
      samplerRef.current,
      readTrafficCounters(status),
      { since: status.since, generation: status.generation },
      Date.now(),
    );
    samplerRef.current = sample.sampler;
    setRates((previous) => sample.reset
      ? null
      : trafficRatesEqual(previous, sample.rates) ? previous : sample.rates);
    clearExpiry();
    if (trafficRatesMoving(sample.rates) && typeof window !== "undefined") {
      expiryRef.current = window.setTimeout(() => {
        expiryRef.current = null;
        samplerRef.current = null;
        setRates((previous) => previous ? expireTrafficRates(previous) : previous);
      }, TRAFFIC_RATE_STALE_MS);
    }
    return clearExpiry;
  }, [active, status]);
  return rates;
};

const SidebarConnectionContent = ({
  onOpenConnection,
}: {
  onOpenConnection: () => void;
}) => {
  const snapshot = useCoreStatusSnapshot();
  const summary = sidebarConnectionSummary(snapshot.status, snapshot.unavailable);
  const directory = useProfilesDirectory();
  const actions = useConnectionActions();
  const formatBytesValue = (bytes: number) => formatBytes(bytes, "en");
  const connectedStatus = summary.state === "connected" ? snapshot.status : null;
  const rates = useSidebarTrafficRates(snapshot.status, connectedStatus !== null);
  const hasTotals = connectedStatus !== null
    && Number.isFinite(connectedStatus.bytes_down)
    && Number.isFinite(connectedStatus.bytes_up);
  const formatRate = (bytes: number) => `${formatBytesValue(bytes)}/s`;
  const actionView = quickActionFor(snapshot, directory, actions);
  const runAction = () => {
    if (!actions || actionView.kind === "open") {
      onOpenConnection();
      return;
    }
    void actions.toggleConnection();
  };
  return (
    <section
      className="sidebar-connection"
      aria-label="Connection quick access"
      data-state={summary.state}
    >
      <div className="sidebar-connection__header">
        <StatusBadge status={summary.label} tone={summary.tone} />
        {summary.profile && (
          <span
            className="sidebar-connection__profile"
            dir="ltr"
            title={summary.profile}
          >
            {summary.profile}
          </span>
        )}
      </div>
      {connectedStatus && rates && (
        <p className="sidebar-connection__telemetry">
          <span>Down <bdi dir="ltr">{formatRate(rates.total.down)}</bdi></span>
          <span>Up <bdi dir="ltr">{formatRate(rates.total.up)}</bdi></span>
        </p>
      )}
      {connectedStatus && !rates && hasTotals && (
        <p className="sidebar-connection__telemetry">
          <span>Session</span>
          <span>Down <bdi dir="ltr">{formatBytesValue(connectedStatus.bytes_down)}</bdi></span>
          <span>Up <bdi dir="ltr">{formatBytesValue(connectedStatus.bytes_up)}</bdi></span>
        </p>
      )}
      {connectedStatus && !rates && !hasTotals && (
        <p className="sidebar-connection__telemetry">Session telemetry unavailable</p>
      )}
      {actions?.blockedReason && (
        <p className="sidebar-connection__message" role="status">{actions.blockedReason}</p>
      )}
      {actions?.error && (
        <p className="sidebar-connection__message sidebar-connection__message--error" role="alert">{actions.error}</p>
      )}
      <Button
        className="sidebar-connection__action"
        size="sm"
        variant={actionView.variant}
        icon={<Icon name="power" size={14} />}
        loading={actionView.loading}
        disabled={actionView.disabled}
        title={actionView.title}
        onClick={runAction}
      >
        {actionView.label}
      </Button>
    </section>
  );
};

const SidebarConnectionRailButton = ({
  onOpenConnection,
}: {
  onOpenConnection: () => void;
}) => {
  const snapshot = useCoreStatusSnapshot();
  const summary = sidebarConnectionSummary(snapshot.status, snapshot.unavailable);
  const directory = useProfilesDirectory();
  const actions = useConnectionActions();
  const actionView = quickActionFor(snapshot, directory, actions);
  const statusText = summary.profile
    ? `${summary.label}, ${summary.profile}`
    : summary.label;
  const label = `${actionView.label}. Connection status: ${statusText}.`;
  return (
    <button
      type="button"
      className="app-rail-connection"
      aria-label={label}
      title={label}
      data-state={summary.state}
      disabled={actionView.disabled || actionView.loading}
      onClick={() => {
        if (!actions || actionView.kind === "open") {
          onOpenConnection();
          return;
        }
        void actions.toggleConnection();
      }}
    >
      <Icon name="power" size={19} />
      <span
        className={`app-rail-connection__dot ui-tone--${summary.tone}`}
        aria-hidden="true"
      />
    </button>
  );
};

const SidebarConnectionReveal = ({
  present,
  variant,
  onOpenConnection,
}: {
  present: boolean;
  variant: "expanded" | "rail";
  onOpenConnection: () => void;
}) => {
  const [visible, setVisible] = useState(present);
  const closing = !present && visible;
  useEffect(() => {
    if (present) {
      if (!visible) setVisible(true);
      return;
    }
    if (!visible) return;
    const timer = window.setTimeout(
      () => setVisible(false),
      reducedMotionActive() ? 0 : DIALOG_EXIT_MS,
    );
    return () => window.clearTimeout(timer);
  }, [present, visible]);
  if (!present && (!visible || reducedMotionActive())) return null;
  return (
    <div
      className={`sidebar-connection-slot sidebar-connection-slot--${variant}`}
      data-closing={closing ? "true" : undefined}
      aria-hidden={closing ? true : undefined}
      inert={closing ? true : undefined}
    >
      <div className="sidebar-connection-slot__inner">
        {variant === "expanded"
          ? <SidebarConnectionContent onOpenConnection={onOpenConnection} />
          : <SidebarConnectionRailButton onOpenConnection={onOpenConnection} />}
      </div>
    </div>
  );
};

export const SidebarConnectionPanel = ({
  present,
  onOpenConnection,
}: {
  present: boolean;
  onOpenConnection: () => void;
}) => (
  <SidebarConnectionReveal present={present} variant="expanded" onOpenConnection={onOpenConnection} />
);

export const SidebarConnectionRail = ({
  present,
  onOpenConnection,
}: {
  present: boolean;
  onOpenConnection: () => void;
}) => (
  <SidebarConnectionReveal present={present} variant="rail" onOpenConnection={onOpenConnection} />
);
