import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

export type DesktopLayout = "compact" | "detailed";
export type SwitchLabelPlacement = "hidden" | "left" | "right";

const storageKey = "ordonnanz.desktop.layout";
const switchLabelsKey = "ordonnanz.desktop.switchLabels";
const connectionDetailsKey = "ordonnanz.desktop.connectionDetails";
const connectionDetailsPinnedKey = "ordonnanz.desktop.connectionDetailsPinned";
const sidebarCollapsedKey = "ordonnanz.desktop.sidebarCollapsed";
const sidebarConnectionPanelKey = "ordonnanz.desktop.sidebarConnectionPanel";

const readLayout = (): DesktopLayout => {
  try {
    return typeof window !== "undefined" && window.localStorage.getItem(storageKey) === "detailed"
      ? "detailed"
      : "compact";
  } catch {
    return "compact";
  }
};

const readSwitchLabels = (): SwitchLabelPlacement => {
  try {
    const value = typeof window !== "undefined" ? window.localStorage.getItem(switchLabelsKey) : null;
    return value === "left" || value === "right" ? value : "hidden";
  } catch {
    return "hidden";
  }
};

const readConnectionDetailsOpen = (defaultOpen: boolean): boolean => {
  try {
    if (typeof window === "undefined") return defaultOpen;
    const stored = window.localStorage.getItem(connectionDetailsKey);
    if (stored === "open") return true;
    if (stored === "closed") return false;
    return defaultOpen;
  } catch {
    return defaultOpen;
  }
};

const readConnectionDetailsPinned = (): boolean => {
  try {
    return typeof window === "undefined" || window.localStorage.getItem(connectionDetailsPinnedKey) !== "false";
  } catch {
    return true;
  }
};

const readSidebarCollapsed = (): boolean => {
  try {
    return typeof window !== "undefined" && window.localStorage.getItem(sidebarCollapsedKey) === "true";
  } catch {
    return false;
  }
};

const readSidebarConnectionPanel = (): boolean => {
  try {
    return typeof window === "undefined" || window.localStorage.getItem(sidebarConnectionPanelKey) !== "false";
  } catch {
    return true;
  }
};

const DesktopLayoutContext = createContext<{
  layout: DesktopLayout;
  setLayout: (layout: DesktopLayout) => void;
  switchLabels: SwitchLabelPlacement;
  setSwitchLabels: (placement: SwitchLabelPlacement) => void;
  connectionDetailsOpen: boolean;
  setConnectionDetailsOpen: (open: boolean) => void;
  connectionDetailsPinned: boolean;
  setConnectionDetailsPinned: (pinned: boolean) => void;
  sidebarCollapsed: boolean;
  setSidebarCollapsed: (collapsed: boolean) => void;
  sidebarConnectionPanel: boolean;
  setSidebarConnectionPanel: (visible: boolean) => void;
}>({
  layout: "compact",
  setLayout: () => {},
  switchLabels: "hidden",
  setSwitchLabels: () => {},
  connectionDetailsOpen: true,
  setConnectionDetailsOpen: () => {},
  connectionDetailsPinned: true,
  setConnectionDetailsPinned: () => {},
  sidebarCollapsed: false,
  setSidebarCollapsed: () => {},
  sidebarConnectionPanel: true,
  setSidebarConnectionPanel: () => {},
});

export const DesktopLayoutProvider = ({
  children,
  initialLayout,
  initialSidebarCollapsed,
  initialSidebarConnectionPanel,
}: {
  children: ReactNode;
  initialLayout?: DesktopLayout;
  initialSidebarCollapsed?: boolean;
  initialSidebarConnectionPanel?: boolean;
}) => {
  const [layout, setLayout] = useState(() => initialLayout ?? readLayout());
  const [switchLabels, setSwitchLabels] = useState(readSwitchLabels);
  const [connectionDetailsOpen, setConnectionDetailsOpen] = useState(() => readConnectionDetailsOpen(true));
  const [connectionDetailsPinned, setConnectionDetailsPinned] = useState(readConnectionDetailsPinned);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() =>
    initialSidebarCollapsed ?? readSidebarCollapsed());
  const [sidebarConnectionPanel, setSidebarConnectionPanel] = useState(() =>
    initialSidebarConnectionPanel ?? readSidebarConnectionPanel());

  useEffect(() => {
    try {
      window.localStorage.setItem(storageKey, layout);
    } catch {
      // The layout still applies for this session when storage is unavailable.
    }
  }, [layout]);

  useEffect(() => {
    try {
      window.localStorage.setItem(switchLabelsKey, switchLabels);
    } catch {
      // The preference still applies for this session when storage is unavailable.
    }
  }, [switchLabels]);

  useEffect(() => {
    try {
      window.localStorage.setItem(connectionDetailsKey, connectionDetailsOpen ? "open" : "closed");
    } catch {
      // The inspector still collapses for this session when storage is unavailable.
    }
  }, [connectionDetailsOpen]);

  useEffect(() => {
    try {
      window.localStorage.setItem(connectionDetailsPinnedKey, connectionDetailsPinned ? "true" : "false");
    } catch {
      // The pin preference still applies for this session when storage is unavailable.
    }
  }, [connectionDetailsPinned]);

  useEffect(() => {
    try {
      window.localStorage.setItem(sidebarCollapsedKey, sidebarCollapsed ? "true" : "false");
    } catch {
      // The sidebar preference still applies for this session when storage is unavailable.
    }
  }, [sidebarCollapsed]);

  useEffect(() => {
    try {
      window.localStorage.setItem(sidebarConnectionPanelKey, sidebarConnectionPanel ? "true" : "false");
    } catch {
      // The quick-access preference still applies for this session when storage is unavailable.
    }
  }, [sidebarConnectionPanel]);

  return (
    <DesktopLayoutContext.Provider value={{
      layout,
      setLayout,
      switchLabels,
      setSwitchLabels,
      connectionDetailsOpen,
      setConnectionDetailsOpen,
      connectionDetailsPinned,
      setConnectionDetailsPinned,
      sidebarCollapsed,
      setSidebarCollapsed,
      sidebarConnectionPanel,
      setSidebarConnectionPanel,
    }}>
      {children}
    </DesktopLayoutContext.Provider>
  );
};

export const useDesktopLayout = () => useContext(DesktopLayoutContext);
