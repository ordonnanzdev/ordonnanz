import { useEffect, useId, useMemo, useState } from "react";
import { Icon } from "../components/Icon";
import type { JsonObject } from "../profileConfig";
import {
  ROUTING_PROTOCOL_SUGGESTIONS,
  existingRoutingFieldValues,
  suggestRoutingFieldValues,
  validateRoutingFieldToken,
  validateRoutingProtocolToken,
} from "../routingFieldHints";
import type { RoutingRuleListField } from "../routingConfig";

export const RULE_FIELD_COPY: Record<RoutingRuleListField, { label: string; hint: string }> = {
  domain: { label: "Hostnames", hint: "Exact hostnames, for example example.com. Separate entries with commas or new lines; applied when you leave the field." },
  domain_suffix: { label: "Domain suffixes", hint: "Match every subdomain of a suffix, for example .ir or .local. Separate entries with commas or new lines; applied when you leave the field." },
  domain_keyword: { label: "Domain keywords", hint: "Substrings that must appear in the hostname. Separate entries with commas or new lines; applied when you leave the field." },
  domain_regex: { label: "Domain regex", hint: "Regular expressions over the hostname; validation rejects unsupported expressions. Separate entries with commas or new lines." },
  ip_cidr: { label: "IP addresses / CIDRs", hint: "Destination IPv4 or IPv6 addresses and prefixes, for example 10.0.0.0/8. Separate entries with commas or new lines." },
  geoip: { label: "GeoIP codes", hint: "Country or service IP codes such as ir, geoip-microsoft or private. Suggestions appear as you type; separate entries with commas or new lines." },
  geosite: { label: "Geosite codes", hint: "Domain categories such as category-ads-all, geosite-microsoft or geosite-microsoft@cn. Suggestions appear as you type; separate entries with commas or new lines." },
  process_name: { label: "Process names", hint: "Best-effort application process names matched by Windows/Linux/macOS attribution; separate entries with commas." },
};

const routingRuleTokens = (rule: JsonObject, field: RoutingRuleListField): string[] => {
  const raw = rule[field];
  if (Array.isArray(raw)) return raw.filter((entry): entry is string => typeof entry === "string" && entry.length > 0);
  return typeof raw === "string" && raw.length > 0 ? [raw] : [];
};

export const RoutingTokenField = ({
  idBase,
  field,
  label,
  hint,
  config,
  rule,
  disabled,
  onCommit,
}: {
  idBase: string;
  field: RoutingRuleListField;
  label: string;
  hint: string;
  config: JsonObject;
  rule: JsonObject;
  disabled: boolean;
  onCommit: (values: string[]) => void;
}) => {
  const tokens = routingRuleTokens(rule, field);
  const existing = useMemo(() => existingRoutingFieldValues(config, field), [config, field]);
  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);
  const inputId = idBase + "-input";
  const listId = idBase + "-suggestions";
  const hintId = idBase + "-hint";
  const errorId = idBase + "-error";
  const suggestions = useMemo(
    () => suggestRoutingFieldValues(field, query, existing, tokens),
    [field, query, existing, tokens],
  );
  const showSuggestions = open && suggestions.length > 0;
  const add = (raw: string) => {
    const candidate = raw.trim();
    if (!candidate) return;
    const problem = validateRoutingFieldToken(field, candidate);
    if (problem) {
      setError(problem);
      return;
    }
    if (!tokens.includes(candidate)) onCommit([...tokens, candidate]);
    setQuery("");
    setError(null);
    setOpen(false);
    setActiveIndex(0);
  };
  const remove = (token: string) => onCommit(tokens.filter((value) => value !== token));
  return (
    <div
      className="ui-field routing-core-field routing-token-field"
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setOpen(false);
      }}
    >
      <label className="ui-field__label" htmlFor={inputId}>{label}</label>
      <div className="routing-token-box">
        {tokens.length > 0 && (
          <ul className="routing-token-list" aria-label={label + " values"}>
            {tokens.map((token) => (
              <li key={token} className="routing-token">
                <span dir="ltr">{token}</span>
                <button
                  type="button"
                  className="routing-token__remove"
                  aria-label={"Remove " + token + " from " + label}
                  disabled={disabled}
                  onClick={() => remove(token)}
                ><Icon name="x" size={14} /></button>
              </li>
            ))}
          </ul>
        )}
        <div className="routing-combobox">
          <input
            id={inputId}
            className="ui-input"
            role="combobox"
            aria-expanded={showSuggestions}
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={showSuggestions ? listId + "-" + String(activeIndex) : undefined}
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? errorId : hintId}
            dir="ltr"
            value={query}
            disabled={disabled}
            placeholder={"Type to suggest and add " + label.toLowerCase()}
            onFocus={() => setOpen(true)}
            onChange={(event) => {
              const next = event.target.value;
              setQuery(next);
              setError(next.trim() ? validateRoutingFieldToken(field, next) : null);
              setOpen(true);
              setActiveIndex(0);
            }}
            onKeyDown={(event) => {
              if (event.key === "ArrowDown") {
                event.preventDefault();
                setOpen(true);
                setActiveIndex((current) => (suggestions.length === 0 ? 0 : (current + 1) % suggestions.length));
              } else if (event.key === "ArrowUp") {
                event.preventDefault();
                setActiveIndex((current) => (suggestions.length === 0 ? 0 : (current - 1 + suggestions.length) % suggestions.length));
              } else if (event.key === "Enter") {
                event.preventDefault();
                add(showSuggestions ? suggestions[activeIndex] ?? query : query);
              } else if (event.key === ",") {
                event.preventDefault();
                add(query);
              } else if (event.key === "Escape") {
                setOpen(false);
              } else if (event.key === "Backspace" && query === "" && tokens.length > 0) {
                event.preventDefault();
                remove(tokens[tokens.length - 1]);
              }
            }}
          />
          {showSuggestions && (
            <ul id={listId} role="listbox" className="routing-suggestion-list" aria-label={label + " suggestions"}>
              {suggestions.map((suggestion, index) => (
                <li
                  key={suggestion}
                  id={listId + "-" + String(index)}
                  role="option"
                  aria-selected={index === activeIndex}
                  className={"routing-suggestion" + (index === activeIndex ? " routing-suggestion--active" : "")}
                  onMouseEnter={() => setActiveIndex(index)}
                  onMouseDown={(event) => {
                    event.preventDefault();
                    add(suggestion);
                  }}
                >
                  {suggestion}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
      {error ? (
        <p id={errorId} className="routing-field-error" role="alert">{error}</p>
      ) : (
        <p id={hintId} className="ui-field__hint">{hint}</p>
      )}
    </div>
  );
};

export const RoutingProtocolField = ({
  value,
  disabled,
  onCommit,
}: {
  value: string;
  disabled: boolean;
  onCommit: (value: string) => void;
}) => {
  const id = useId();
  const inputId = id + "-protocol";
  const listId = id + "-protocol-suggestions";
  const [draft, setDraft] = useState(value);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setDraft(value);
  }, [value]);
  const suggestions = useMemo(() => {
    const needle = draft.trim().toLowerCase();
    return ROUTING_PROTOCOL_SUGGESTIONS.filter(
      (candidate) => candidate !== needle && (!needle || candidate.toLowerCase().includes(needle)),
    );
  }, [draft]);
  const commit = () => {
    const next = draft.trim();
    if (!next) {
      onCommit("");
      setError(null);
      return;
    }
    const problem = validateRoutingProtocolToken(next);
    if (problem) {
      setError(problem);
      return;
    }
    setError(null);
    if (next !== value) onCommit(next);
  };
  return (
    <div className="ui-field routing-core-field routing-protocol-field">
      <label className="ui-field__label" htmlFor={inputId}>Protocol</label>
      <input
        id={inputId}
        className="ui-input"
        dir="ltr"
        list={listId}
        value={draft}
        disabled={disabled}
        placeholder="tls, quic"
        aria-invalid={error ? true : undefined}
        aria-describedby={inputId + "-hint"}
        onChange={(event) => {
          setDraft(event.target.value);
          setError(event.target.value.trim() ? validateRoutingProtocolToken(event.target.value) : null);
        }}
        onBlur={commit}
        onKeyDown={(event) => {
          if (event.key === "Enter") {
            event.preventDefault();
            commit();
          }
        }}
      />
      <datalist id={listId}>
        {suggestions.map((suggestion) => <option key={suggestion} value={suggestion} />)}
      </datalist>
      {error ? (
        <p id={inputId + "-error"} className="routing-field-error" role="alert">{error}</p>
      ) : (
        <p id={inputId + "-hint"} className="ui-field__hint">
          Sniffed application protocol to match, for example tls or quic. Leave empty to match any protocol; suggestions appear as you type.
        </p>
      )}
    </div>
  );
};
