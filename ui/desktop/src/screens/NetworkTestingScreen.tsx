import { Tabs } from "../components/ui";
import { useI18n } from "../i18n";
import type { NetworkTestTab } from "../navigation";
import { RouteTesterScreen } from "./RouteTesterScreen";
import { TestingScreen } from "./TestingScreen";

export function NetworkTestingScreen({ tab, onChange }: {
  tab: NetworkTestTab;
  onChange: (tab: NetworkTestTab) => void;
}) {
  const { t } = useI18n();
  return (
    <Tabs
      ariaLabel="Network Testing"
      active={tab}
      keepMounted
      onChange={(id) => onChange(id === "route" ? "route" : "connection")}
      tabs={[
        { id: "connection", icon: "activity", label: t("nav.testing"), shortcut: "network-testing.connection", content: <TestingScreen active={tab === "connection"} /> },
        { id: "route", icon: "route", label: t("nav.routeTester"), shortcut: "network-testing.route", content: <RouteTesterScreen /> },
      ]}
    />
  );
}
