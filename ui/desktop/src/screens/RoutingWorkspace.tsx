import { Tabs } from "../components/ui";
import { useI18n } from "../i18n";
import type { RoutingTab } from "../navigation";
import { DnsScreen } from "./DnsScreen";
import { RoutingScreen } from "./RoutingScreen";

export function RoutingWorkspace({ tab, onChange, onOpenConnection }: {
  tab: RoutingTab;
  onChange: (tab: RoutingTab) => void;
  onOpenConnection: () => void;
}) {
  const { t } = useI18n();
  return (
    <Tabs
      ariaLabel={t("nav.routing")}
      active={tab}
      keepMounted
      onChange={(id) => onChange(id === "dns" ? "dns" : "rules")}
      tabs={[
        { id: "rules", icon: "waypoints", label: t("routing.policyTab"), shortcut: "routing.tab-policy",
          content: <RoutingScreen onOpenConnection={onOpenConnection} onOpenDns={() => onChange("dns")} /> },
        { id: "dns", icon: "globe", label: t("nav.dns"), shortcut: "routing.tab-dns",
          content: <DnsScreen active={tab === "dns"} /> },
      ]}
    />
  );
}
