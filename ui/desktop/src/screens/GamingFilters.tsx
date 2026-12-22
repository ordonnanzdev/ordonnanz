import type { ActivityGroup, GameTitle } from "../daemonApi";
import { Button, SelectField } from "../components/ui";
import { useI18n } from "../i18n";

export const categories: Record<ActivityGroup,string> = {
  gaming:"Gaming", communication:"Communication", social:"Social", ai:"AI & Agents",
  development:"Development", streaming:"Streaming", downloads:"Downloads",
};

interface Filters {
  group: ActivityGroup | "";
  kind: "all" | "games" | "apps";
  publisher: string;
  running: boolean;
  saved: boolean;
}

export const defaultFilters: Filters = { group:"", kind:"all", publisher:"", running:false, saved:false };

export function filterLibrary(titles: GameTitle[], filters: Filters, active: Set<string>, saved: Set<string>) {
  return titles.filter(t => {
    if (filters.group && (t.group !== filters.group || t.id === "lan")) return false;
    if (filters.kind === "games" && !t.game) return false;
    if (filters.kind === "apps" && (t.game || t.id === "lan" || t.id.startsWith("custom:"))) return false;
    return (!filters.publisher || filters.publisher === t.publisher) &&
      (!filters.running || active.has(t.id)) && (!filters.saved || saved.has(t.id));
  });
}

export function GamingFilters({filters, change, titles, count}: {
  filters: Filters; change: (next: Filters) => void; titles: GameTitle[]; count: number;
}) {
  const {language} = useI18n();
  const tr = (en:string, fa:string) => language === "fa" ? fa : en;
  const publishers = [...new Set(titles.flatMap(t => t.publisher ? [t.publisher] : []))].sort();
  const kinds = [
    ["all",tr("All","همه")],["games",tr("Games","بازی‌ها")],["apps",tr("Applications","برنامه‌ها")],
  ] as const;
  const extra = Number(!!filters.publisher) + Number(filters.running) + Number(filters.saved);
  const groups = (Object.keys(categories) as ActivityGroup[]).filter(key => titles.some(t => t.group === key));
  return <div className="game-filters">
    {!!groups.length && <div className="optimizer-categories" aria-label="Activity category" role="group">
      {(["", ...groups] as const).map(group => <button key={group} type="button"
        aria-pressed={filters.group === group}
        onClick={() => change({...filters, group, kind:"all", publisher:""})}>
        {group ? categories[group] : "Overview"}
      </button>)}
    </div>}
    <div className="game-line">
      <div className="games-running" role="group" aria-label={tr("Library type","نوع عنوان")}>
        {kinds.map(([kind,label]) => <Button key={kind} size="sm" aria-pressed={kind === filters.kind}
          variant={kind === filters.kind ? "primary" : "secondary"}
          onClick={() => change({...filters,kind,group:kind === "games" ? "" : filters.group})}>{label}</Button>)}
      </div>
      <small role="status">{tr("Library","فهرست")} <bdi>{count} / {titles.length}</bdi></small>
    </div>
    <div className="game-line">
      <details className="game-more">
        <summary>{tr("More filters","فیلترهای بیشتر")}{extra > 0 && <bdi> · {extra}</bdi>}</summary>
        <div className="game-filter-options">
          {!!publishers.length && <SelectField label={tr("Publisher group","گروه ناشر")} value={filters.publisher}
            onChange={e => change({...filters,publisher:e.target.value})}>
            <option value="">{tr("All publishers","همهٔ ناشران")}</option>
            {publishers.map(p => <option key={p}>{p}</option>)}
          </SelectField>}
          <div className="games-running">
            {(["running","saved"] as const).map(key => <Button key={key} size="sm"
              variant={filters[key] ? "primary" : "secondary"} aria-pressed={filters[key]}
              onClick={() => change({...filters,[key]:!filters[key]})}>
              {key === "running" ? tr("Running only","فقط در حال اجرا") : tr("Saved only","فقط ذخیره‌شده‌ها")}
            </Button>)}
          </div>
          <small>{tr("Filters change the view only. Saved titles have preferences on this device.",
            "فیلترها فقط نمایش را تغییر می‌دهند. عنوان‌های ذخیره‌شده روی این دستگاه تنظیمات دارند.")}</small>
        </div>
      </details>
      {(extra > 0 || filters.kind !== "all" || !!filters.group) && <Button size="sm" variant="ghost"
        onClick={() => change(defaultFilters)}>{tr("Clear filters","پاک کردن فیلترها")}</Button>}
    </div>
  </div>;
}
