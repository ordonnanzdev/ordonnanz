import { useEffect, useState } from "react";
import type { PostQuantumClass, PostQuantumStatus } from "./bridge/types";
import { Badge, Button, SelectField } from "./components/ui";
import { settingsApi, type PostQuantumPolicy, type SecuritySettings } from "./daemonApi";
import { useI18n } from "./i18n";
import type { JsonObject } from "./profileConfig";

export const SECURITY_TIPS = [
  { id: "connection.post_quantum_key_exchange", section: "pq.connectionSection", text: "pq.connectionTip" },
  { id: "profiles.post_quantum_key_exchange", section: "pq.profileSection", text: "pq.profileTip" },
  { id: "outbounds.post_quantum_key_exchange", section: "pq.outboundSection", text: "pq.outboundTip" },
] as const;

export const SECURITY_SETTINGS_CHANGED = "ordonnanz.security-settings-changed";

type Tip = (typeof SECURITY_TIPS)[number];

export const isSecurityTipVisible = (security: SecuritySettings | undefined, id: string): boolean =>
  security?.post_quantum_policy !== "require" && !security?.dismissed_tips.includes(id);

const object = (value: unknown): JsonObject | undefined =>
  value && typeof value === "object" && !Array.isArray(value) ? value as JsonObject : undefined;
const list = (value: unknown): unknown[] => Array.isArray(value) ? value : [];
const text = (value: unknown) => typeof value === "string" ? value.trim() : "";

export const profilePolicy = (config: JsonObject): "" | PostQuantumPolicy => {
  const policy = object(config.security)?.post_quantum_policy;
  return policy === "warn" || policy === "require" ? policy : "";
};

export const outboundLacksHybrid = (outbound: JsonObject): boolean => {
  const tls = object(outbound.tls);
  switch (outbound.type) {
    case "wireguard":
    case "vmess":
    case "shadowsocks":
    case "socks":
      return true;
    case "http":
      return !tls;
    case "vless": {
      const value = text(outbound.encryption).toLowerCase();
      return !tls && (value === "" || value === "none");
    }
    default:
      return false;
  }
};

export const profileLacksHybrid = (config: JsonObject): boolean => {
  const outbounds = list(config.outbounds).map(object).filter((value): value is JsonObject => value !== undefined);
  const route = object(config.route);
  const targets = new Set([text(route?.final)]);
  for (const rule of list(route?.rules).map(object)) {
    targets.add(text(rule?.outbound));
  }
  for (const group of list(route?.balancers).map(object)) {
    for (const member of list(group?.members)) targets.add(text(member));
    for (const outbound of outbounds) {
      if (list(group?.selector).some((prefix) => text(prefix) && text(outbound.tag).startsWith(text(prefix)))) {
        targets.add(text(outbound.tag));
      }
    }
    targets.add(text(group?.fallback));
  }
  if (!text(route?.final) && !text(route?.final_balancer) && outbounds.length === 1) {
    targets.add(text(outbounds[0].tag));
  }
  targets.delete("");
  return outbounds.some((outbound) => targets.has(text(outbound.tag)) && outboundLacksHybrid(outbound));
};

export const SecurityPolicyField = ({ value, onChange, inherited = false, disabled = false }: {
  value: "" | PostQuantumPolicy;
  onChange: (value: "" | PostQuantumPolicy) => void;
  inherited?: boolean;
  disabled?: boolean;
}) => {
  const { t } = useI18n();
  return <SelectField
    label={t("pq.policy")}
    hint={t(inherited ? "pq.profileHint" : "pq.policyHint")}
    value={value}
    disabled={disabled}
    onChange={(event) => {
      const next = event.target.value;
      if (next === "warn" || next === "require" || (inherited && next === "")) onChange(next);
    }}
  >
    {inherited && <option value="">{t("pq.inherit")}</option>}
    <option value="warn">{t("pq.warn")}</option>
    <option value="require">{t("pq.require")}</option>
  </SelectField>;
};

export const SecurityTipNote = ({ tip, visible, saving, error, onDismiss }: {
  tip: Tip;
  visible: boolean;
  saving?: boolean;
  error?: boolean;
  onDismiss: () => void;
}) => {
  const { t } = useI18n();
  if (!visible) return null;
  return <div className="connection-tip connection-tip--warning" role="note" aria-label={t(tip.section)}>
    <div className="connection-tip__body">
      <p className="ui-field__hint connection-tip__text">{t(tip.text)}</p>
      {error && <p role="alert">{t("pq.saveError")}</p>}
    </div>
    <Button size="sm" onClick={onDismiss} loading={saving}>{t("pq.dismiss")}</Button>
  </div>;
};

export const SecurityTip = ({ tip, enabled, effectivePolicy }: {
  tip: Tip;
  enabled: boolean;
  effectivePolicy?: PostQuantumPolicy;
}) => {
  const [visible, setVisible] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(false);

  useEffect(() => {
    if (!enabled) return;
    let active = true;
    const refresh = () => {
      void settingsApi.get().then(({ settings, capabilities }) => {
        if (active) {
          const supported = settings.security !== undefined || capabilities.some(
            (capability) => capability.key === "security.post_quantum_kex" && capability.supported,
          );
          const preferences = effectivePolicy ? {
            post_quantum_policy: effectivePolicy,
            dismissed_tips: settings.security?.dismissed_tips ?? [],
          } : settings.security;
          setVisible(supported && isSecurityTipVisible(preferences, tip.id));
        }
      }, () => {
        if (active) setVisible(false);
      });
    };
    refresh();
    window.addEventListener(SECURITY_SETTINGS_CHANGED, refresh);
    return () => {
      active = false;
      window.removeEventListener(SECURITY_SETTINGS_CHANGED, refresh);
    };
  }, [effectivePolicy, enabled, tip.id]);

  const dismiss = async () => {
    setSaving(true);
    setError(false);
    try {
      await settingsApi.updateSecurityTip(tip.id, true);
      setVisible(false);
      window.dispatchEvent(new Event(SECURITY_SETTINGS_CHANGED));
    } catch {
      setError(true);
    } finally {
      setSaving(false);
    }
  };
  return <SecurityTipNote tip={tip} visible={enabled && visible} saving={saving} error={error} onDismiss={() => void dismiss()} />;
};

const statusLabel = {
  hybrid: "pq.hybrid",
  post_quantum: "pq.postQuantum",
  classical: "pq.classical",
  symmetric_psk: "pq.symmetric",
  none: "pq.none",
  unknown: "pq.unknown",
} as const satisfies Record<PostQuantumClass, string>;

export const PostQuantumConnection = ({ status }: { status?: PostQuantumStatus | null }) => {
  const { t } = useI18n();
  const knownNonHybrid = status?.policy === "warn"
    && (status.key_exchange === "classical" || status.key_exchange === "symmetric_psk" || status.key_exchange === "none");
  return <section aria-label={t("pq.title")}>
    <dl className="connection-security">
      <div>
        <dt>{t("pq.keyExchange")}</dt>
        <dd><Badge tone={status?.key_exchange === "hybrid" ? "success" : "neutral"}>
          {t(statusLabel[status?.key_exchange ?? "unknown"])}
        </Badge></dd>
      </div>
      <div>
        <dt>{t("pq.authentication")}</dt>
        <dd><Badge tone={status?.authentication === "post_quantum" ? "success" : "neutral"}>
          {t(statusLabel[status?.authentication ?? "unknown"])}
        </Badge></dd>
      </div>
    </dl>
    {status?.downgraded && <p className="ui-field__hint">{t("pq.fallback")}</p>}
    <SecurityTip tip={SECURITY_TIPS[0]} enabled={knownNonHybrid} effectivePolicy={status?.policy} />
  </section>;
};
