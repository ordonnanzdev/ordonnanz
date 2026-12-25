import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { useCoreStatusSnapshot } from "../coreStatus";
import { recoveryApi } from "../daemonApi";
import type { RecoveryFinding, RecoveryReport } from "../bridge/types";
import { Button, Dialog, DialogActions, DialogPresence, ErrorBanner } from "./ui";

export const RECOVERY_REVIEW_EVENT = "ordonnanz-recovery-review";
export const RECOVERY_DISMISS_EVENT = "ordonnanz-recovery-dismiss";

let recoverySessionActive = false;
const recoverySessionListeners = new Set<() => void>();

const subscribeRecoverySession = (listener: () => void) => {
  recoverySessionListeners.add(listener);
  return () => { recoverySessionListeners.delete(listener); };
};
const getRecoverySessionSnapshot = () => recoverySessionActive;
const getRecoverySessionServerSnapshot = () => false;

/** Keep the passive confirmation dialog closed while the dedicated recovery modal owns the flow. */
export const setRecoverySessionActive = (active: boolean) => {
  if (recoverySessionActive === active) return;
  recoverySessionActive = active;
  recoverySessionListeners.forEach((listener) => listener());
};

export const useRecoverySessionActive = (): boolean => useSyncExternalStore(
  subscribeRecoverySession,
  getRecoverySessionSnapshot,
  getRecoverySessionServerSnapshot,
);

export interface RecoveryConfirmationDescription {
  title: string;
  confirmLabel: string;
  kindLabel: string;
  ownerName: string;
  facts: Array<{ label: string; value: string }>;
  summary: string;
  willHappen: string;
  windowsDiscovery: string;
  afterDisconnect: string;
  isMicrosoft: boolean;
}

interface ServiceImpact {
  label: string;
  microsoft: boolean;
  impact: string;
  discovery: string;
}

const KNOWN_SERVICES: Record<string, ServiceImpact> = {
  sharedaccess: {
    label: "Internet Connection Sharing (ICS)",
    microsoft: true,
    impact:
      "Stopping Internet Connection Sharing disconnects devices that share this PC's internet connection or use Windows Mobile Hotspot.",
    discovery:
      "Yes, some Windows network discovery and sharing can stop while ICS is stopped, because UPnP and sharing features that depend on ICS become unavailable. Ordonnanz restarts the service after you disconnect.",
  },
  icssvc: {
    label: "Windows Mobile Hotspot Service",
    microsoft: true,
    impact:
      "Stopping the Windows Mobile Hotspot Service turns off the mobile hotspot and disconnects its connected devices.",
    discovery:
      "Windows network discovery itself keeps running, but hotspot devices and clients that rely on Mobile Hotspot disconnect until Ordonnanz restarts the service after you disconnect.",
  },
  dnscache: {
    label: "DNS Client",
    microsoft: true,
    impact:
      "Stopping DNS Client clears Windows name-resolution caching and can make Windows apps fail to resolve names while it is stopped.",
    discovery:
      "Windows network discovery (SSDP Discovery and Function Discovery) keeps running, but local device names may not resolve while DNS Client is stopped. Ordonnanz restarts the service after you disconnect.",
  },
  ssdpsrv: {
    label: "SSDP Discovery",
    microsoft: true,
    impact:
      "Stopping SSDP Discovery turns off UPnP device discovery for Windows and apps that rely on it.",
    discovery:
      "Yes. SSDP Discovery is part of Windows network discovery; device and media discovery on the local network stops while it is stopped. Ordonnanz restarts the service after you disconnect.",
  },
  fdrespub: {
    label: "Function Discovery Resource Publication",
    microsoft: true,
    impact:
      "Stopping Function Discovery Resource Publication removes this PC and shared devices from local-network discovery.",
    discovery:
      "Yes. This service publishes this PC for Windows network discovery; other computers may no longer see it while the service is stopped. Ordonnanz restarts it after you disconnect.",
  },
  fdphost: {
    label: "Function Discovery Provider Host",
    microsoft: true,
    impact:
      "Stopping Function Discovery Provider Host breaks Windows discovery of devices and services on the local network.",
    discovery:
      "Yes. Function Discovery Provider Host is part of Windows network discovery; device search and discovery can stop working until Ordonnanz restarts it after you disconnect.",
  },
  upnphost: {
    label: "UPnP Device Host",
    microsoft: true,
    impact:
      "Stopping UPnP Device Host stops UPnP device and media sharing hosted by this PC.",
    discovery:
      "Yes. UPnP Device Host is part of Windows network discovery and sharing; UPnP devices and shared media may disappear while it is stopped. Ordonnanz restarts it after you disconnect.",
  },
  dns: {
    label: "Microsoft DNS Server",
    microsoft: true,
    impact:
      "Stopping Microsoft DNS Server stops DNS answers for zones hosted on this PC.",
    discovery:
      "Windows network discovery itself keeps running, but computers that use this DNS server for local names cannot resolve them until Ordonnanz restarts the service after you disconnect.",
  },
  "dnscrypt-proxy": {
    label: "DNSCrypt proxy",
    microsoft: false,
    impact:
      "Stopping DNSCrypt proxy temporarily turns off its encrypted DNS forwarding and filtering; DNS lookups use the system resolver while it is stopped.",
    discovery:
      "No. Windows network discovery and its Microsoft services keep running; only the DNSCrypt proxy service is stopped. Ordonnanz restarts the service after you disconnect.",
  },
};

const looksMicrosoft = (label: string): boolean =>
  /^(microsoft|windows)\b/i.test(label.trim()) || /\bwindows\s+(service|component)\b/i.test(label);

const endpointText = (finding: RecoveryFinding): string => {
  const owner = finding.owner;
  if (!owner) return "127.0.0.1:53";
  return `${owner.address} (${owner.transport.toUpperCase()})`;
};

export const describeRecoveryFinding = (
  finding: RecoveryFinding,
  platform: RecoveryReport["platform"] = "windows",
): RecoveryConfirmationDescription => {
  const owner = finding.owner;
  const portConflict =
    finding.scenario === "windows-port53-conflict" ||
    finding.scenario === "macos-port53-conflict" ||
    finding.scenario === "linux-port53-conflict";
  const discoveryName =
    platform === "windows"
      ? "Windows network discovery"
      : platform === "macos"
        ? "macOS network discovery (Bonjour)"
        : "Linux network discovery (Avahi)";
  if (!portConflict || !owner) {
    return {
      title: "Allow Auto Recovery to continue?",
      confirmLabel: "Apply repair and continue",
      kindLabel: "Recovery finding",
      ownerName: finding.evidence,
      facts: [
        { label: "Finding", value: finding.scenario },
        { label: "Action", value: finding.action },
      ],
      summary: finding.evidence,
      willHappen:
        "Ordonnanz will apply the suggested repair, verify it, and retry the connection.",
      windowsDiscovery: `This repair does not stop ${discoveryName} services.`,
      afterDisconnect: "Review the result in Diagnostics if the connection still does not start.",
      isMicrosoft: false,
    };
  }
  const serviceName = owner.service_name?.trim() || null;
  const serviceKey = serviceName?.toLowerCase() ?? "";
  const known = platform === "windows" && serviceKey ? KNOWN_SERVICES[serviceKey] : undefined;
  const fallbackLabel = owner.app_label?.trim() || serviceName || owner.process_name;
  const displayName = known?.label || fallbackLabel;
  const processIsServiceHost = /^(svchost|services|system)$/i.test(owner.process_name.trim());
  const microsoft =
    platform === "windows" &&
    Boolean(
      known?.microsoft ||
        (serviceName && processIsServiceHost) ||
        looksMicrosoft(displayName) ||
        looksMicrosoft(owner.process_name),
    );
  const endpoint = endpointText(finding);
  const facts: Array<{ label: string; value: string }> = [
    { label: serviceName ? "Service" : "Application", value: displayName },
  ];
  if (serviceName) facts.push({ label: "Service name", value: serviceName });
  if (owner.app_label && owner.app_label.trim() && owner.app_label.trim() !== displayName) {
    facts.push({ label: "Description", value: owner.app_label.trim() });
  }
  facts.push(
    { label: "Process", value: owner.process_name },
    { label: "Process ID", value: `PID ${owner.pid}` },
    { label: "Port", value: endpoint },
  );

  if (serviceName) {
    if (platform === "macos") {
      return {
        title: "A macOS service is using the DNS port",
        confirmLabel: "Stop service and continue",
        kindLabel: "macOS service",
        ownerName: displayName,
        facts,
        summary: `${displayName} is holding ${owner.address}, the local DNS port Ordonnanz needs for TUN mode.`,
        willHappen: `Ordonnanz will temporarily stop the macOS service "${serviceName}" (${displayName}), check that port 53 is released, and retry the connection. Other services that depend on it are unavailable while it is stopped.`,
        windowsDiscovery: `No. Ordonnanz only stops ${displayName} (${serviceName}); macOS system DNS and network discovery (Bonjour) keep running unless they depend on this service.`,
        afterDisconnect: `Ordonnanz restarts ${displayName} automatically after you disconnect from the VPN.`,
        isMicrosoft: false,
      };
    }
    if (platform === "linux") {
      return {
        title: "A service is using the DNS port",
        confirmLabel: "Stop service and continue",
        kindLabel: "Linux service",
        ownerName: displayName,
        facts,
        summary: `${displayName} is holding ${owner.address}, the local DNS port Ordonnanz needs for TUN mode.`,
        willHappen: `Ordonnanz will temporarily stop the service "${serviceName}" (${displayName}), check that port 53 is released, and retry the connection. Other services that depend on it are unavailable while it is stopped.`,
        windowsDiscovery: `No. Ordonnanz only stops ${displayName} (${serviceName}); Linux system DNS and network discovery (Avahi) keep running unless they depend on this service.`,
        afterDisconnect: `Ordonnanz restarts ${displayName} automatically after you disconnect from the VPN.`,
        isMicrosoft: false,
      };
    }
    const kindLabel = microsoft ? "Microsoft Windows service" : "Windows service";
    return {
      title: "A service is using the DNS port",
      confirmLabel: "Stop service and continue",
      kindLabel,
      ownerName: displayName,
      facts,
      summary: `${displayName} is holding ${owner.address}, the local DNS port Ordonnanz needs for TUN mode.`,
      willHappen:
        known?.impact ||
        `Ordonnanz will temporarily stop the Windows service "${serviceName}" (${displayName}), check that port 53 is released, and retry the connection. Features that depend on this service are unavailable while it is stopped.`,
      windowsDiscovery:
        known?.discovery ||
        (microsoft
          ? `No. This is ${displayName} (service name ${serviceName}), a Microsoft Windows service that is separate from the Windows network discovery services (SSDP Discovery and Function Discovery). Only ${serviceName} is stopped; Windows network discovery keeps running unless it depends on this service.`
          : `No. Windows network discovery and its Microsoft services keep running; Ordonnanz only stops ${displayName} (${serviceName}).`),
      afterDisconnect: `Ordonnanz restarts ${displayName} automatically after you disconnect from the VPN.`,
      isMicrosoft: microsoft,
    };
  }

  if (platform === "macos") {
    return {
      title: "An application is using the DNS port",
      confirmLabel: "Close app and continue",
      kindLabel: "Application",
      ownerName: displayName,
      facts,
      summary: `${displayName} is holding ${endpoint}, the local DNS port Ordonnanz needs for TUN mode.`,
      willHappen: `Ordonnanz will close ${displayName} (${owner.process_name}, PID ${owner.pid}), check that port 53 is released, and retry the connection. Unsaved work or active transfers in this application will be interrupted.`,
      windowsDiscovery:
        "No. macOS system DNS and network discovery (Bonjour) keep running; only this application is closed.",
      afterDisconnect:
        "The application will not be reopened automatically. Start it again when you need it.",
      isMicrosoft: false,
    };
  }
  if (platform === "linux") {
    return {
      title: "An application is using the DNS port",
      confirmLabel: "Close app and continue",
      kindLabel: "Application",
      ownerName: displayName,
      facts,
      summary: `${displayName} is holding ${endpoint}, the local DNS port Ordonnanz needs for TUN mode.`,
      willHappen: `Ordonnanz will close ${displayName} (${owner.process_name}, PID ${owner.pid}), check that port 53 is released, and retry the connection. Unsaved work or active transfers in this application will be interrupted.`,
      windowsDiscovery:
        "No. Linux system DNS and network discovery (Avahi) keep running; only this application is closed.",
      afterDisconnect:
        "The application will not be reopened automatically. Start it again when you need it.",
      isMicrosoft: false,
    };
  }
  const kindLabel = microsoft ? "Microsoft application" : "Application";
  return {
    title: microsoft ? "A Microsoft process is using the DNS port" : "An application is using the DNS port",
    confirmLabel: "Close app and continue",
    kindLabel,
    ownerName: displayName,
    facts,
    summary: `${displayName} is holding ${endpoint}, the local DNS port Ordonnanz needs for TUN mode.`,
    willHappen: `Ordonnanz will close ${displayName} (${owner.process_name}, PID ${owner.pid}), check that port 53 is released, and retry the connection. Unsaved work or active transfers in this application will be interrupted.`,
    windowsDiscovery: microsoft
      ? `No. ${displayName} is a Microsoft process, but it is not the Windows network discovery services (SSDP Discovery or Function Discovery). Windows network discovery keeps running; only this process is closed.`
      : "No. Windows network discovery and its Microsoft services keep running; only this application is closed.",
    afterDisconnect: "The application will not be reopened automatically. Start it again when you need it.",
    isMicrosoft: microsoft,
  };
};

export function RecoveryFindingDetails({
  description,
  platform = "windows",
}: {
  description: RecoveryConfirmationDescription;
  platform?: RecoveryReport["platform"];
}) {
  const discoveryHeading =
    platform === "windows"
      ? "Windows network discovery"
      : platform === "macos"
        ? "macOS network discovery"
        : "Linux network discovery";
  return (
    <>
      <div className="recovery-confirm__owner">
        <p className="recovery-confirm__kind">{description.kindLabel}</p>
        <p>{description.summary}</p>
      </div>
      <dl className="recovery-confirm__facts">
        {description.facts.map((fact) => (
          <div key={fact.label} className="recovery-confirm__fact">
            <dt>{fact.label}</dt>
            <dd dir="ltr">{fact.value}</dd>
          </div>
        ))}
      </dl>
      <section className="recovery-confirm__impact" aria-label="What this confirmation will do">
        <div>
          <h3>What happens if you continue</h3>
          <p>{description.willHappen}</p>
        </div>
        <div>
          <h3>{discoveryHeading}</h3>
          <p>{description.windowsDiscovery}</p>
        </div>
        <div>
          <h3>After you disconnect</h3>
          <p>{description.afterDisconnect}</p>
        </div>
      </section>
    </>
  );
}

export function RecoveryConfirmDialog({
  finding,
  platform = "windows",
  busy,
  error,
  onCancel,
  onConfirm,
}: {
  finding: RecoveryFinding | null;
  platform?: RecoveryReport["platform"];
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm?: (() => void) | null;
}) {
  const [shown, setShown] = useState<RecoveryFinding | null>(finding);
  if (finding && finding !== shown) setShown(finding);
  const visible = finding ?? shown;
  if (!visible) return null;
  const open = Boolean(finding);
  const description = describeRecoveryFinding(visible, platform);
  return (
    <DialogPresence present={open}>
      <Dialog
        open={open}
        size="wide"
        title={description.title}
        onClose={onCancel}
        footer={
          <DialogActions
            dismiss={
              <Button disabled={busy} onClick={onCancel}>
                Cancel
              </Button>
            }
            actions={
              onConfirm ? (
                <Button
                  variant={description.isMicrosoft ? "danger" : "primary"}
                  loading={busy}
                  onClick={onConfirm}
                >
                  {description.confirmLabel}
                </Button>
              ) : undefined
            }
          />
        }
      >
        <div className="recovery-confirm">
          <RecoveryFindingDetails description={description} platform={platform} />
          {error && <ErrorBanner message={error} />}
        </div>
      </Dialog>
    </DialogPresence>
  );
}

export function RecoveryConfirmGate() {
  const sessionActive = useRecoverySessionActive();
  const snapshot = useCoreStatusSnapshot();
  const pendingCount = snapshot.status?.recovery?.pending_confirmations ?? 0;
  const reportId = snapshot.status?.recovery?.report_id;
  const [report, setReport] = useState<RecoveryReport | null>(null);
  const [dismissed, setDismissed] = useState<Set<string>>(() => new Set());
  const [failed, setFailed] = useState<RecoveryFinding | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const fetching = useRef(false);

  const finding =
    report?.pending_confirmations?.find(
      (candidate) =>
        candidate.confirmation_token && !dismissed.has(candidate.confirmation_token),
    ) ?? failed;

  const loadReport = async (force: boolean) => {
    if (fetching.current) return;
    fetching.current = true;
    try {
      const response = await recoveryApi.status();
      const next = response.report ?? null;
      if (force) {
        const firstToken = next?.pending_confirmations?.[0]?.confirmation_token;
        if (firstToken) {
          setDismissed((previous) => {
            if (!previous.has(firstToken)) return previous;
            const updated = new Set(previous);
            updated.delete(firstToken);
            return updated;
          });
        }
      }
      setReport(next);
      setFailed(null);
      setError("");
    } catch {
      // The next status poll retries; leave any visible dialog open.
    } finally {
      fetching.current = false;
    }
  };

  useEffect(() => {
    if (pendingCount <= 0) {
      if (!failed) setReport(null);
      setError((current) => (failed ? current : ""));
      return;
    }
    if (report && report.id === reportId) return;
    void loadReport(false);
    // Only refetch when a new pending report appears; manual review uses the event below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingCount, reportId, report]);

  useEffect(() => {
    const onReview = () => {
      setDismissed(new Set());
      void loadReport(true);
    };
    const onDismiss = (event: Event) => {
      const token = (event as CustomEvent<{ token?: string }>).detail?.token;
      if (token) {
        setDismissed((previous) => new Set(previous).add(token));
      }
    };
    window.addEventListener(RECOVERY_REVIEW_EVENT, onReview);
    window.addEventListener(RECOVERY_DISMISS_EVENT, onDismiss);
    return () => {
      window.removeEventListener(RECOVERY_REVIEW_EVENT, onReview);
      window.removeEventListener(RECOVERY_DISMISS_EVENT, onDismiss);
    };
    // loadReport only touches stable refs/setters.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const dismiss = () => {
    const token = finding?.confirmation_token;
    if (token) {
      setDismissed((previous) => new Set(previous).add(token));
    }
    setFailed(null);
    setError("");
  };

  const confirm = async () => {
    const token = finding?.confirmation_token;
    if (!finding || !token) return;
    setBusy(true);
    setError("");
    try {
      const result = await recoveryApi.confirm(token, finding.scenario);
      setReport(result);
      if (result.outcome === "failed") {
        const detail =
          [...(result.actions ?? [])]
            .reverse()
            .find((action) => action.status === "failed")?.detail ?? result.summary;
        const description = describeRecoveryFinding(finding, result.platform);
        setFailed({ ...finding, confirmation_token: null });
        setError(
          `Ordonnanz could not finish stopping ${description.ownerName}. ${detail} Check the helper service and try again.`,
        );
      }
    } catch (failure) {
      const description = describeRecoveryFinding(finding, report?.platform);
      setError(
        `Ordonnanz could not stop ${description.ownerName}. ${
          failure instanceof Error ? failure.message : "Check the helper service and try again."
        }`,
      );
    } finally {
      setBusy(false);
    }
  };

  if (sessionActive || !finding) return null;
  return (
    <RecoveryConfirmDialog
      finding={finding}
      platform={report?.platform ?? "windows"}
      busy={busy}
      error={error}
      onCancel={dismiss}
      onConfirm={finding.confirmation_token ? () => void confirm() : null}
    />
  );
}
