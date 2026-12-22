import { useId, useState } from "react";
import {
  asObject,
  cloneProfileConfig,
  primaryOutboundIndex,
  profileFormGroups,
  readNumber,
  readString,
  setOptionalNumber,
  setOptionalString,
  setOutboundKind,
  setTlsMode,
  setTransportKind,
  tlsModeOf,
  transportKindOf,
  withCurrentOption,
  type JsonObject,
  type ProfileFieldMeta,
  type TlsMode,
  type TransportSelection,
} from "../profileConfig";
import { Button, ErrorBanner, SelectField } from "../components/ui";
import {
  addRoutingOutbound,
  renameRoutingOutbound,
  routingBalancers,
  routingFinalTarget,
  routingOutbounds,
  setRoutingFinal,
  setRoutingFinalBalancer,
  validateRoutingOutboundTag,
} from "../routingConfig";
import { RoutingBalancerEditor } from "./RoutingBalancerEditor";
import { ProfileBalancerSetup } from "./ProfileBalancerSetup";

export interface ProfileConfigFormProps {
  config: JsonObject;
  onChange: (next: JsonObject) => void;
  onOpenAdvanced: () => void;
  profileName?: string | null;
  disabled?: boolean;
}

const EyeIcon = ({ off }: { off: boolean }) => (
  <svg
    viewBox="0 0 24 24"
    width="18"
    height="18"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    {off ? (
      <>
        <path d="M3 3l18 18" />
        <path d="M10.6 10.6A2 2 0 0 0 13.4 13.4" />
        <path d="M9.9 5.2A10.4 10.4 0 0 1 12 5c5 0 8.4 3.1 9.7 7-.4 1.3-1.1 2.4-2.1 3.4" />
        <path d="M6.3 6.5A11.5 11.5 0 0 0 2.3 12c1.3 3.9 4.7 7 9.7 7 1.5 0 2.9-.3 4.1-.8" />
      </>
    ) : (
      <>
        <path d="M2.3 12C3.6 8.1 7 5 12 5s8.4 3.1 9.7 7c-1.3 3.9-4.7 7-9.7 7S3.6 15.9 2.3 12Z" />
        <circle cx="12" cy="12" r="3" />
      </>
    )}
  </svg>
);

const SecretInput = ({
  id,
  label,
  value,
  onChange,
  dir,
  placeholder,
  describedBy,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  dir?: "ltr" | "rtl" | "auto";
  placeholder?: string;
  describedBy?: string;
}) => {
  const [visible, setVisible] = useState(false);
  const action = (visible ? "Hide " : "Show ") + label;
  return (
    <div className="profile-secret-input">
      <input
        id={id}
        className="ui-input"
        type={visible ? "text" : "password"}
        dir={dir}
        placeholder={placeholder}
        value={value}
        aria-describedby={describedBy}
        onChange={(event) => onChange(event.target.value)}
      />
      <button
        type="button"
        className="ui-icon-button profile-secret-toggle"
        aria-label={action}
        aria-pressed={visible}
        aria-controls={id}
        title={action}
        onClick={() => setVisible((current) => !current)}
      >
        <EyeIcon off={visible} />
      </button>
    </div>
  );
};

const tlsFieldParent = (outbound: JsonObject, key: string): { target: JsonObject; key: string } | null => {
  if (!outbound.tls) return null;
  const tls = asObject(outbound.tls);
  if (!tls) return null;
  if (["public_key", "short_id", "spider_x", "pqv"].includes(key)) {
    if (tlsModeOf(outbound) !== "reality") return null;
    const reality = asObject(tls.reality) ?? {};
    tls.reality = reality;
    return { target: reality, key };
  }
  return { target: tls, key };
};

const readOutboundFieldValue = (outbound: JsonObject, key: string): string => {
  if (key === "server_port") {
    const port = readNumber(outbound.server_port);
    return port === null ? "" : String(port);
  }
  if (key === "security") return tlsModeOf(outbound);
  if (key === "transport_type") return transportKindOf(outbound);
  if (["server_name", "fingerprint", "public_key", "short_id", "spider_x", "pqv"].includes(key)) {
    const tls = asObject(outbound.tls);
    if (!tls) return "";
    const reality = asObject(tls.reality);
    return readString(key in tls ? tls[key] : reality?.[key]);
  }
  if (["path", "host", "mode", "x_padding_bytes"].includes(key)) {
    return readString(asObject(outbound.transport)?.[key]);
  }
  return readString(outbound[key]);
};

const updateOutboundField = (
  config: JsonObject,
  field: ProfileFieldMeta,
  value: string,
  index: number,
): JsonObject => {
  const next = cloneProfileConfig(config);
  const outbound = routingOutbounds(next)[index];
  if (!outbound) return next;
  if (field.key === "type") {
    setOutboundKind(outbound, value);
    return next;
  }
  if (field.key === "security") {
    setTlsMode(outbound, value as TlsMode);
    return next;
  }
  if (field.key === "transport_type") {
    setTransportKind(outbound, value as TransportSelection);
    return next;
  }
  if (field.key === "server_port") {
    setOptionalNumber(outbound, "server_port", value);
    return next;
  }
  if (["server_name", "fingerprint", "public_key", "short_id", "spider_x", "pqv"].includes(field.key)) {
    const parent = tlsFieldParent(outbound, field.key);
    if (parent) setOptionalString(parent.target, parent.key, value);
    return next;
  }
  if (["path", "host", "mode", "x_padding_bytes"].includes(field.key)) {
    const transport = asObject(outbound.transport);
    if (transport) setOptionalString(transport, field.key, value);
    return next;
  }
  setOptionalString(outbound, field.key, value);
  return next;
};

const readConfigFieldValue = (config: JsonObject, key: string): string => {
  if (key === "route_final") return routingFinalTarget(config);
  if (key === "log_level") return readString(asObject(config.log)?.level) || "info";
  return "";
};

const updateConfigField = (config: JsonObject, key: string, value: string): JsonObject => {
  const next = cloneProfileConfig(config);
  if (key === "route_final") {
    return routingBalancers(config).some((group) => readString(group.tag) === value)
      ? setRoutingFinalBalancer(config, value)
      : setRoutingFinal(config, value);
  }
  if (key === "log_level") {
    const log = asObject(next.log) ?? {};
    log.level = value || "info";
    next.log = log;
  }
  return next;
};

const CONFIG_KEYS = new Set(["route_final", "log_level"]);

export const ProfileConfigForm = ({ config, onChange, onOpenAdvanced, profileName, disabled = false }: ProfileConfigFormProps) => {
  const baseId = useId();
  const [pickedIndex, setPickedIndex] = useState<number | null>(null);
  const [tagError, setTagError] = useState<string | null>(null);
  const outbounds = routingOutbounds(config);
  const index = pickedIndex !== null && outbounds[pickedIndex] ? pickedIndex : primaryOutboundIndex(config);
  const outbound = outbounds[index];
  const addOutbound = () => {
    setPickedIndex(outbounds.length);
    onChange(addRoutingOutbound(config));
  };
  const setup = <ProfileBalancerSetup config={config} profileName={profileName} onChange={onChange} disabled={disabled} />;
  if (!outbound) {
    return (
      <div className="profile-form-empty">
        <p className="ui-field__hint">
          Add an outbound or build a group from saved profiles.
        </p>
        <Button disabled={disabled} onClick={addOutbound}>Add outbound</Button>
        {setup}
        <Button onClick={onOpenAdvanced}>Open Advanced JSON</Button>
      </div>
    );
  }
  const groups = profileFormGroups(config, outbound);
  return (
    <div className="profile-form">
      <p className="ui-field__hint">
        Normal mode edits the common fields with plain-language explanations. Use Advanced JSON when
        you need comments, routing rules, DNS, inbounds or any other field.
      </p>
      <SelectField label="Editing outbound" value={String(index)} disabled={disabled}
        onChange={(event) => { setPickedIndex(Number(event.target.value)); setTagError(null); }}>
        {outbounds.map((entry, position) => (
          <option key={position} value={String(position)}>
            {readString(entry.tag) || "Outbound " + (position + 1)}
          </option>
        ))}
      </SelectField>
      <div className="routing-query-actions">
        <Button size="sm" disabled={disabled} onClick={addOutbound}>Add outbound</Button>
        {setup}
      </div>
      {tagError && <ErrorBanner message={tagError} />}
      {groups.map((group, groupIndex) => (
        <fieldset key={group.title} className="profile-form-group">
          <legend>{group.title}</legend>
          {group.description && <p className="ui-field__hint">{group.description}</p>}
          <div className="profile-form-grid">
            {group.fields.map((field) => {
              const inputId = baseId + "-" + groupIndex + "-" + field.key;
              const descriptionId = inputId + "-description";
              const value = field.key.startsWith("route_") || field.key === "log_level"
                ? readConfigFieldValue(config, field.key)
                : readOutboundFieldValue(outbound, field.key);
              const update = (nextValue: string) => {
                onChange(
                  CONFIG_KEYS.has(field.key)
                    ? updateConfigField(config, field.key, nextValue)
                    : updateOutboundField(config, field, nextValue, index),
                );
              };
              if (field.kind === "select") {
                const balanceOptions = field.key === "route_final"
                  ? routingBalancers(config).map((group) => ({
                      value: readString(group.tag), label: readString(group.tag) + " (group)",
                      description: "Distribute unmatched connections among the group's outbounds.",
                    }))
                  : [];
                const options = withCurrentOption([...(field.options ?? []), ...balanceOptions], value);
                const selected = options.find((option) => option.value === value);
                return (
                  <div className="ui-field profile-form-field" key={field.key}>
                    <label className="ui-field__label" htmlFor={inputId}>
                      {field.label}
                    </label>
                    <select
                      id={inputId}
                      className="ui-input ui-select"
                      value={value}
                      aria-describedby={descriptionId}
                      onChange={(event) => update(event.target.value)}
                    >
                      {options.map((option) => (
                        <option key={option.value} value={option.value}>
                          {option.label}
                        </option>
                      ))}
                    </select>
                    <p id={descriptionId} className="ui-field__hint">
                      {field.description}
                    </p>
                    {selected?.description && (
                      <p className="ui-field__hint profile-form-option-hint">
                        Selected: {selected.label} — {selected.description}
                      </p>
                    )}
                  </div>
                );
              }
              if (field.key === "tag") {
                return (
                  <div className="ui-field profile-form-field" key={field.key}>
                    <label className="ui-field__label" htmlFor={inputId}>{field.label}</label>
                    <input key={index + ":" + value} id={inputId} className="ui-input" dir="ltr"
                      defaultValue={value} disabled={disabled} aria-describedby={descriptionId}
                      onBlur={(event) => {
                        const tag = event.target.value.trim();
                        if (tag === value) return;
                        const error = validateRoutingOutboundTag(config, { tag }, index);
                        setTagError(error);
                        if (!error) onChange(renameRoutingOutbound(config, index, tag));
                        else event.target.value = value;
                      }} />
                    <p id={descriptionId} className="ui-field__hint">{field.description}</p>
                  </div>
                );
              }
              return (
                <div className="ui-field profile-form-field" key={field.key}>
                  <label className="ui-field__label" htmlFor={inputId}>
                    {field.label}
                  </label>
                  {field.kind === "password" ? (
                    <SecretInput
                      id={inputId}
                      label={field.label}
                      value={value}
                      onChange={update}
                      dir={field.ltr ? "ltr" : undefined}
                      placeholder={field.placeholder}
                      describedBy={descriptionId}
                    />
                  ) : (
                    <input
                      id={inputId}
                      className="ui-input"
                      type={field.kind === "number" ? "number" : "text"}
                      dir={field.ltr ? "ltr" : undefined}
                      min={field.kind === "number" ? 0 : undefined}
                      max={field.kind === "number" ? 65535 : undefined}
                      placeholder={field.placeholder}
                      value={value}
                      aria-describedby={descriptionId}
                      onChange={(event) => update(event.target.value)}
                    />
                  )}
                  <p id={descriptionId} className="ui-field__hint">
                    {field.description}
                  </p>
                </div>
              );
            })}
          </div>
        </fieldset>
      ))}
      <RoutingBalancerEditor config={config} disabled={disabled} onChange={onChange} />
    </div>
  );
};
