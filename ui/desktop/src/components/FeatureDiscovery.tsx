import { useEffect, useState } from "react";
import { useDesktopLayout } from "../desktopLayout";
import type { ScreenId } from "../navigation";
import {
  FEATURE_DISCOVERY_TIPS,
  TIPS_CHANGED_EVENT,
  dismissTip,
  dismissTipForSession,
  readDismissedTips,
  readSessionDismissedTips,
} from "../tips";
import { Icon, type IconName } from "./Icon";
import { Button } from "./ui";
import "./discovery.css";

const TIP_BY_SCREEN: Partial<Record<ScreenId, string>> = {
  connection: "connection:session-details",
  profiles: "profiles:import-profile",
  gaming: "optimizer:priority",
  connections: "network-testing:overview",
  settings: "settings:view-preferences",
};

const ICON_BY_SCREEN: Partial<Record<ScreenId, IconName>> = {
  connection: "eye",
  profiles: "plus",
  gaming: "gauge",
  connections: "activity",
  settings: "settings",
};

const readAllDismissed = (): string[] => [
  ...readDismissedTips(),
  ...readSessionDismissedTips(),
];

export interface FeatureDiscoveryProps {
  screen: ScreenId;
  /** Hide the optional Connection tip while a critical connection state is visible. */
  connectionReady?: boolean;
  onNavigate: (screen: ScreenId, options?: { settingsSection?: string }) => void;
  onOpenProfilesImport?: () => void;
}

/**
 * One lightweight optional feature tip for the active page.
 *
 * Critical mode, permission, error and recovery warnings are rendered by their owning
 * screens and never read this dismissal state.
 */
export const FeatureDiscovery = ({
  screen,
  connectionReady = false,
  onNavigate,
  onOpenProfilesImport,
}: FeatureDiscoveryProps) => {
  const { connectionDetailsOpen, setConnectionDetailsOpen } = useDesktopLayout();
  const [dismissed, setDismissed] = useState(readAllDismissed);
  const [expanded, setExpanded] = useState(false);

  useEffect(() => {
    const sync = () => setDismissed(readAllDismissed());
    window.addEventListener(TIPS_CHANGED_EVENT, sync);
    return () => window.removeEventListener(TIPS_CHANGED_EVENT, sync);
  }, []);

  useEffect(() => {
    setExpanded(false);
  }, [screen]);

  const tipId = TIP_BY_SCREEN[screen];
  const tip = tipId ? FEATURE_DISCOVERY_TIPS[tipId] : undefined;
  if (!tip || dismissed.includes(tip.id) || (screen === "connection" && !connectionReady)) {
    return null;
  }

  const action = screen === "connection"
    ? (!connectionDetailsOpen
      ? {
        label: "Open Session details",
        run: () => {
          setConnectionDetailsOpen(true);
          document.getElementById("connection-session-details")?.scrollIntoView({ block: "nearest" });
        },
      }
      : null)
    : screen === "profiles" && onOpenProfilesImport
      ? { label: "Import profile", run: onOpenProfilesImport }
      : screen === "connections"
        ? { label: "Open Network Testing", run: () => onNavigate("route-tester") }
        : screen === "settings"
          ? {
            label: "Open Appearance",
            run: () => onNavigate("settings", { settingsSection: "settings-appearance" }),
          }
          : null;

  const hideForSession = () => {
    dismissTipForSession(tip.id);
    setDismissed(readAllDismissed());
  };
  const hideForever = () => {
    dismissTip(readDismissedTips(), tip.id);
    setDismissed(readAllDismissed());
  };

  return (
    <aside className="discovery-tip" role="note" aria-label="Feature discovery tip">
      <span className="discovery-tip__icon" aria-hidden="true">
        <Icon name={ICON_BY_SCREEN[screen] ?? "info"} size={18} />
      </span>
      <div className="discovery-tip__body">
        <div className="discovery-tip__heading">
          <strong>{tip.title}</strong>
          <span className="discovery-tip__kind">Optional tip</span>
        </div>
        <p>{tip.compactBody}</p>
        {expanded && <p className="discovery-tip__detail">{tip.body}</p>}
        <div className="discovery-tip__actions">
          {action && (
            <Button size="sm" variant="secondary" onClick={action.run}>{action.label}</Button>
          )}
          <Button
            size="sm"
            variant="ghost"
            aria-expanded={expanded}
            onClick={() => setExpanded((current) => !current)}
          >
            {expanded ? "Show less" : "Learn more"}
          </Button>
          <span className="discovery-tip__spacer" />
          <Button size="sm" variant="ghost" onClick={hideForSession}>Not now</Button>
          <Button size="sm" variant="ghost" onClick={hideForever}>Don't show again</Button>
        </div>
      </div>
    </aside>
  );
};
