import { useEffect, useState } from "react";
import { Badge, Panel, StatusBadge } from "../components/ui";
import { TruncatedText } from "../components/TruncatedText";
import { networkApi, type BalancerHealth, type BalancerStatusResponse } from "../daemonApi";
import { formatNumber, useI18n } from "../i18n";
import { shouldPoll } from "../polling";

const healthTone = (health: BalancerHealth) => {
  switch (health) {
    case "healthy": return "success";
    case "unreachable": return "danger";
    case "stale": return "warning";
    default: return "neutral";
  }
};

export const BalancerHealthPanel = ({
  initialStatus,
}: {
  initialStatus?: BalancerStatusResponse | null;
}) => {
  const { t, language } = useI18n();
  const [status, setStatus] = useState(initialStatus);

  useEffect(() => {
    if (initialStatus !== undefined) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      if (shouldPoll()) {
        try {
          const next = await networkApi.balancerStatus();
          if (active) setStatus(next);
        } catch {
          if (active) setStatus(null);
        }
      }
      if (active) timer = setTimeout(poll, 3000);
    };
    void poll();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [initialStatus]);

  const outbounds = new Map((status?.outbounds ?? []).map((outbound) => [outbound.tag, outbound]));
  return (
    <Panel title={t("balancers.title")} guidance={t("balancers.description")}>
      {status === undefined && <p role="status">{t("balancers.loading")}</p>}
      {status === null && <p role="status">{t("balancers.unavailable")}</p>}
      {status && status.groups.length === 0 && (
        <p className="ui-field__hint">
          {t(status.generation === null ? "balancers.idle" : "balancers.empty")}
        </p>
      )}
      {status && status.groups.length > 0 && (
        <div className="routing-interfaces">
          {status.groups.map((group) => (
            <article key={group.tag} className="routing-interface">
              <header className="routing-interface__header">
                <h3 dir="ltr"><TruncatedText text={group.tag} maxChars={48} dir="ltr" /></h3>
                <Badge>{t(`balancers.${group.strategy}`)}</Badge>
              </header>
              {group.fallback && (
                <p className="ui-field__hint">
                  {t("balancers.backup")}{" "}
                  <span className="ui-code" dir="ltr">
                    <TruncatedText text={group.fallback} maxChars={48} dir="ltr" />
                  </span>
                </p>
              )}
              <p className="ui-field__hint">
                {!group.last_selection
                  ? t("balancers.no_selection")
                  : group.last_selection.outcome === "unavailable"
                    ? t("balancers.last_unavailable")
                    : <>
                        <Badge tone={group.last_selection.outcome === "fallback" ? "warning" : "neutral"}>
                          {t(group.last_selection.outcome === "fallback" ? "balancers.last_fallback" : "balancers.last_member")}
                        </Badge>{" "}
                        <span className="ui-code" dir="ltr">
                          <TruncatedText text={group.last_selection.outbound} maxChars={48} dir="ltr" />
                        </span>
                      </>}
              </p>
              <div className="log-table-wrap">
                <table className="ui-table routing-table" aria-label={group.tag}>
                  <thead>
                    <tr>
                      <th scope="col">{t("balancers.outbound")}</th>
                      <th scope="col">{t("balancers.health")}</th>
                      <th scope="col" data-align="end">{t("balancers.latency")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...group.members, ...(group.fallback && !group.members.includes(group.fallback) ? [group.fallback] : [])].map((tag) => {
                      const outbound = outbounds.get(tag);
                      const health = outbound?.health ?? "unmonitored";
                      return (
                        <tr key={tag}>
                          <th scope="row" dir="ltr"><TruncatedText text={tag} maxChars={48} dir="ltr" /></th>
                          <td><StatusBadge status={t(`balancers.${health}`)} tone={healthTone(health)} /></td>
                          <td data-align="end">{outbound?.latency_ms == null ? "—" : t("balancers.ms", {
                            value: formatNumber(outbound.latency_ms, language),
                          })}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </article>
          ))}
        </div>
      )}
    </Panel>
  );
};
