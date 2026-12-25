import type { ActivityGroup, GameTitle } from "../daemonApi";
import { Button, SelectField } from "../components/ui";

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
  prioritized: boolean;
}

export const defaultFilters: Filters = { group:"", kind:"all", publisher:"", running:false, saved:false, prioritized:false };

export function filterLibrary(titles: GameTitle[], filters: Filters, active: Set<string>, saved: Set<string>, prioritized: Set<string> = new Set()) {
  return titles.filter(t => {
    if (filters.group && (t.group !== filters.group || t.id === "lan")) return false;
    if (filters.kind === "games" && !t.game) return false;
    if (filters.kind === "apps" && (t.game || t.id === "lan" || (t.id.startsWith("custom:") && !t.custom))) return false;
    return (!filters.publisher || filters.publisher === t.publisher) &&
      (!filters.running || active.has(t.id)) && (!filters.saved || saved.has(t.id)) &&
      (!filters.prioritized || prioritized.has(t.id));
  });
}

export function GamingFilters({filters, change, titles, count}: {
  filters: Filters; change: (next: Filters) => void; titles: GameTitle[]; count: number;
}) {
  const publishers = [...new Set(titles.flatMap(t => t.publisher ? [t.publisher] : []))].sort();
  const kinds = [
    ["all","All"],["games","Games"],["apps","Applications"],
  ] as const;
  const extra = Number(!!filters.publisher) + Number(filters.running) + Number(filters.saved) + Number(filters.prioritized);
  const groups = Object.keys(categories) as ActivityGroup[];
  const hasCategoryData = titles.some(title => title.group !== undefined);
  return <div className="game-filters">
    <div className="optimizer-categories ui-segmented" aria-label="Activity category" role="group">
      {(["", ...groups] as const).map(group => <button key={group} type="button"
        aria-pressed={filters.group === group}
        disabled={!!group && !hasCategoryData}
        onClick={() => change({...filters, group, kind:"all", publisher:""})}>
        {group ? categories[group] : "Overview"}
      </button>)}
    </div>
    {!hasCategoryData && <small className="ui-field__hint">Category information is not available from the current core.</small>}
    <div className="game-line">
      <div className="games-running ui-segmented" role="group" aria-label={"Library type"}>
        {kinds.map(([kind,label]) => <Button key={kind} size="sm" aria-pressed={kind === filters.kind}
          onClick={() => change({...filters,kind,group:kind === "games" ? "" : filters.group})}>{label}</Button>)}
      </div>
      <small role="status">{"Library"} <bdi>{count} / {titles.length}</bdi></small>
    </div>
    <div className="game-line">
      <details className="game-more">
        <summary>{"More filters"}{extra > 0 && <bdi> · {extra}</bdi>}</summary>
        <div className="game-filter-options">
          {!!publishers.length && <SelectField label={"Publisher group"} value={filters.publisher}
            onChange={e => change({...filters,publisher:e.target.value})}>
            <option value="">{"All publishers"}</option>
            {publishers.map(p => <option key={p}>{p}</option>)}
          </SelectField>}
          <div className="games-running ui-segmented" role="group" aria-label="Additional filters">
            {(["running","saved","prioritized"] as const).map(key => <Button key={key} size="sm"
              aria-pressed={filters[key]}
              onClick={() => change({...filters,[key]:!filters[key]})}>
              {key === "running" ? "Running only" : key === "saved" ? "Saved only" : "Prioritized only"}
            </Button>)}
          </div>
          <small>{"Filters change the view only. Prioritized only shows titles that get priority in the current setup."}</small>
        </div>
      </details>
      {(extra > 0 || filters.kind !== "all" || !!filters.group) && <Button size="sm" variant="ghost"
        onClick={() => change(defaultFilters)}>{"Clear filters"}</Button>}
    </div>
  </div>;
}
