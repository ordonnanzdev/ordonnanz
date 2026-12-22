import { useEffect, useId, useState } from "react";
import { GamingIcon } from "./GamingIcon";
import { useI18n } from "../i18n";

export interface Choice { id: string; name: string }

const titleOrder = new Intl.Collator("en", { sensitivity: "base", numeric: true });

export function gamingChoices(options: Choice[], input: string, kind: "title" | "region" = "title") {
  const query = input.trim().toLowerCase().replace(/^mortal combat\b/, "mortal kombat");
  const name = query.replace(/^civ\s+([ivx]+)$/, "civilization $1");
  const key = query.replace(/^civilization\s*(?=\d)/, "civ").replace(/\s+/g, "");
  const displayName = (value: string) => kind === "title" ? value.replace(/:\s*/g, " ").trim() : value;
  const search = displayName(name);
  const exact = (o: Choice) => o.id.toLowerCase() === key || o.name.toLowerCase() === name;
  const matches = options.filter(o => !query || displayName(o.name.toLowerCase()).includes(search) ||
    o.id.toLowerCase().startsWith(key));
  if (kind === "title") return matches.sort((a,b) => titleOrder.compare(a.name, b.name));
  return matches.sort((a,b) => Number(exact(b)) - Number(exact(a)));
}

export function GamingCombo({label, value, options, onSelect, shortcut, onEdit, disabled, allowCustom = true}: {
  label: string; value: string; options: Choice[]; onSelect: (option: Choice) => void;
  allowCustom?: boolean; shortcut?: string; onEdit?: (text: string) => void; disabled?: boolean;
}) {
  const id = useId();
  const {language} = useI18n();
  const [query, setQuery] = useState<string | null>(null);
  const [index, setIndex] = useState(-1);
  const isTitle = shortcut === "gaming.search";
  const matches = gamingChoices(options, query ?? "", isTitle ? "title" : "region");
  const text = query?.trim() ?? "";
  const custom = allowCustom && !!text && !matches.some(o => o.name.toLowerCase() === text.toLowerCase());
  if (custom) matches.push({id:"custom:" + text, name:text});
  const open = query !== null && matches.length > 0;
  const close = () => { setQuery(null); setIndex(-1); };
  const pick = (choice: Choice) => { onSelect(choice); close(); };
  useEffect(() => {
    if (index >= matches.length) { setIndex(-1); return; }
    if (open && index >= 0) document.getElementById(id + "-" + index)?.scrollIntoView({block:"nearest"});
  }, [open, index, id, matches.length]);
  return <div className="ui-field game-combo">
    <label htmlFor={id} className="ui-field__label">{label}</label>
    <input id={id} className="ui-input" role="combobox" data-shortcut={shortcut}
      maxLength={60} autoComplete="off" disabled={disabled} dir="auto"
      aria-controls={open ? id + "-list" : undefined} aria-expanded={open} aria-autocomplete="list"
      aria-activedescendant={open && matches[index] ? id + "-" + index : undefined}
      value={query ?? value} placeholder={value || (!allowCustom ? (language === "fa" ? "جست‌وجو در فهرست" : "Search library") : language === "fa" ? "جست‌وجو یا مقدار دلخواه" : "Search or type a value")}
      onFocus={() => setQuery("")} onClick={() => { if (query === null) setQuery(""); }}
      onBlur={close}
      onChange={event => {
        setQuery(event.target.value); setIndex(-1); onEdit?.(event.target.value);
      }}
      onKeyDown={event => {
        if (event.nativeEvent.isComposing) return;
        if (event.key === "Escape") { event.stopPropagation(); close(); }
        if (event.key === "ArrowDown" || event.key === "ArrowUp") {
          event.preventDefault();
          if (!open) setQuery("");
          setIndex(event.key === "ArrowDown" ? (index + 1) % matches.length :
            index <= 0 ? matches.length - 1 : index - 1);
        }
        if (event.key === "Enter" && open) {
          event.preventDefault();
          const exact = matches.find(o => o.id.toLowerCase() === text.toLowerCase()) ??
            options.find(o => o.name.toLowerCase() === text.toLowerCase());
          const choice = matches[index] ?? exact ?? (onEdit && custom ? matches[matches.length - 1] : matches[0]);
          if (choice) pick(choice);
        }
      }} />
    <span aria-hidden="true">▾</span>
    {query !== null && !matches.length && <small role="status">{language === "fa" ?
      "نتیجه‌ای نیست. فیلترها را پاک کنید یا جست‌وجو را تغییر دهید." : "No match. Clear filters or change your search."}</small>}
    {open && <ul id={id + "-list"} role="listbox" aria-label={label}>
      {matches.map((choice, i) => <li key={choice.id} role="option" aria-selected={i === index}
        id={id + "-" + i} onMouseDown={e => e.preventDefault()} onClick={() => pick(choice)}>
        {isTitle && <GamingIcon title={choice}/>}
        {custom && i === matches.length - 1 && (language === "fa" ? "استفاده از مقدار دلخواه · " : "Use custom · ")}
        <bdi>{choice.name}</bdi>
      </li>)}
    </ul>}
  </div>;
}
