import type { IconName } from "./components/Icon";

export const SCREEN_IDS = [
  "connection",
  "profiles",
  "connections",
  "gaming",
  "routing",
  "routing-system",
  "route-tester",
  "core",
  "logs",
  "monitoring",
  "settings",
  "onboarding",
  "diagnostics",
] as const;

export type ScreenId = (typeof SCREEN_IDS)[number];

export interface ScreenDefinition {
  id: ScreenId;
  title: string;
  summary: string;
  icon: IconName;
  routingTab?: RoutingTab;
}

export interface NavGroup {
  id: string;
  label: string;
  screens: ScreenDefinition[];
}

const def = (id: ScreenId, title: string, summary: string, icon: IconName): ScreenDefinition => ({
  id,
  title,
  summary,
  icon,
});

export const NAV_GROUPS: NavGroup[] = [
  {
    id: "connection",
    label: "Connection",
    screens: [
      def("connection", "Connection", "Connect or disconnect, inspect live status and egress", "power"),
      def("profiles", "Profiles", "Profiles, subscriptions, groups, import and export", "layers"),
    ],
  },
  {
    id: "traffic",
    label: "Traffic",
    screens: [
      def("connections", "Connections", "Live flows and traffic samples", "waypoints"),
    ],
  },
  {
    id: "network",
    label: "Network",
    screens: [
      def("routing", "Routing Core", "Routing rules, outbounds, bypass lists and DNS", "route"),
      def("routing-system", "Routing System", "Live OS interfaces, routes, DNS and proxy map", "network"),
      def("route-tester", "Network Testing", "Run connection tests and trace routing decisions", "activity"),
    ],
  },
  {
    id: "system",
    label: "System",
    screens: [
      def("core", "Core", "Install core, CLI, manual pages and configure daemon runtime", "cpu"),
      def("logs", "Logs & events", "Live logs and state-change events", "list"),
      def("monitoring", "Monitoring", "Storage, configs and component resource usage", "chart"),
      def("gaming", "Optimizer", "App and game priorities, routes and latency", "gauge"),
      def("settings", "Settings", "Appearance, language, window and backups", "settings"),
      def("onboarding", "Permissions", "Helper, TUN and system proxy readiness", "shieldCheck"),
      def("diagnostics", "Diagnostics", "Build, capabilities and support bundle", "stethoscope"),
    ],
  },
];

export const SCREENS: ScreenDefinition[] = NAV_GROUPS.flatMap((group) => group.screens);

export const screenById = (id: ScreenId): ScreenDefinition =>
  SCREENS.find((screen) => screen.id === id) ?? SCREENS[0];

export interface ScreenLocation {
  screen: ScreenId;
  query: string;
  networkTestTab?: NetworkTestTab;
  routingTab?: RoutingTab;
}

export type NetworkTestTab = "connection" | "route";
export type RoutingTab = "rules" | "dns";

export const COMPACT_NAV_GROUPS: NavGroup[] = [
  {
    id: "essentials",
    label: "Essentials",
    screens: [
      screenById("connection"),
      screenById("profiles"),
      screenById("connections"),
      { ...screenById("routing"), routingTab: "rules" },
      { ...def("routing", "DNS", "Choose how the core resolves domain names", "globe"), routingTab: "dns" },
      screenById("gaming"),
      screenById("settings"),
    ],
  },
  {
    id: "tools",
    label: "Tools",
    screens: (["routing-system", "route-tester"] as const).map(screenById),
  },
  {
    id: "system",
    label: "System",
    screens: (["core", "logs", "monitoring", "onboarding", "diagnostics"] as const).map(screenById),
  },
];

export const networkTestHash = (tab: NetworkTestTab): string =>
  tab === "route" ? "#network-testing?tab=route" : "#network-testing";

export const routingHash = (tab: RoutingTab): string =>
  tab === "dns" ? "#routing?tab=dns" : "#routing";

export const screenLocationFromHash = (hash: string): ScreenLocation => {
  const withoutHash = hash.replace(/^#\/?/, "");
  const [pathPart = "", queryPart = ""] = withoutHash.split("?", 2);
  const candidate = pathPart.split("/")[0];
  if (candidate === "routing" || candidate === "dns") {
    const dns = candidate === "dns" || new URLSearchParams(queryPart).get("tab") === "dns";
    return { screen: "routing", query: "", routingTab: dns ? "dns" : "rules" };
  }
  if (candidate === "network-testing" || candidate === "testing" || candidate === "route-tester") {
    const route = candidate === "route-tester" ||
      (candidate === "network-testing" && new URLSearchParams(queryPart).get("tab") === "route");
    return { screen: "route-tester", query: "", networkTestTab: route ? "route" : "connection" };
  }
  let screen: ScreenId;
  if (candidate === "profile-editor" || candidate === "subscriptions") screen = "profiles";
  else {
    screen = (SCREEN_IDS as readonly string[]).includes(candidate)
      ? (candidate as ScreenId)
      : "connection";
  }
  let query = "";
  if (screen === "connections" && queryPart) {
    try {
      query = new URLSearchParams(queryPart).get("q") ?? "";
    } catch {
      query = "";
    }
  }
  return { screen, query };
};

export const screenFromHash = (hash: string): ScreenId => screenLocationFromHash(hash).screen;
