import { useEffect, useState } from "react";
import { ContextHelp, Badge, Panel } from "../components/ui";
import type { ActivityGroup, GamePreference, GameTitle, GamingStatus, OptimizerProfile } from "../daemonApi";
import { categories } from "./GamingFilters";
import { GamingIcon } from "./GamingIcon";

export const optimizerPresets: Record<OptimizerProfile, [string, string]> = {
  auto:["Auto","Favor short replies in chat, social, AI and development apps, plus the start of media playback."],
  balanced:["Balanced","Favor short replies in communication apps. Leave other apps on normal scheduling."],
  gaming:["Gaming","Keep game and voice priority without extra boosts for other apps."],
  developer:["Developer","Favor short replies from coding tools and AI agents. Large transfers keep their normal turn."],
  work:["Work","Favor messaging, meetings and AI assistants."],
  streaming:["Streaming","Favor the start of playback and recurring media segments."],
  custom:["Custom","Choose apps in Title settings and save each selection. Games retain their own priority settings."],
  custom_auto:["Custom Auto","Build your own Auto by choosing categories. Streaming uses media startup; other chosen categories favor short replies. Games keep their own priority switch."],
};

type FocusKind = "responsive" | "media";
export type PriorityReason = "always" | "preset" | "custom" | "game";
export interface TitlePriority {
  title: GameTitle;
  reasons: PriorityReason[];
  kind: FocusKind | "game";
}

const presetGroups: Record<OptimizerProfile, Partial<Record<ActivityGroup, FocusKind>>> = {
  auto: { communication: "responsive", social: "responsive", ai: "responsive", development: "responsive", streaming: "media" },
  balanced: { communication: "responsive" },
  gaming: {},
  developer: { development: "responsive", ai: "responsive" },
  work: { communication: "responsive", ai: "responsive" },
  streaming: { streaming: "media" },
  custom: {},
  custom_auto: {},
};

export function priorityForTitle(
  title: GameTitle,
  profile: OptimizerProfile | undefined,
  preferences: Record<string, GamePreference> = {},
  autoCategories: readonly string[] = [],
): TitlePriority | null {
  if (title.id === "lan" || (title.id.startsWith("custom:") && !title.custom)) return null;
  const preference = preferences[title.id];
  if (title.game) {
    return preference?.priority === false ? null : { title, reasons: ["game"], kind: "game" };
  }
  const reasons: PriorityReason[] = [];
  if (preference?.always_priority) reasons.push("always");
  if (profile === "custom") {
    if (preference?.priority) reasons.push("custom");
  } else if (profile === "custom_auto") {
    if (title.group && autoCategories.includes(title.group)) reasons.push("preset");
  } else if (profile && title.group && presetGroups[profile][title.group]) {
    reasons.push("preset");
  }
  if (!reasons.length) return null;
  return { title, reasons, kind: title.group === "streaming" ? "media" : "responsive" };
}

export function prioritizedTitleIds(
  titles: GameTitle[],
  profile: OptimizerProfile | undefined,
  preferences: Record<string, GamePreference> = {},
  autoCategories: readonly string[] = [],
) {
  return new Set(titles.flatMap(title => priorityForTitle(title, profile, preferences, autoCategories) ? [title.id] : []));
}

const reasonLabel = (reason: PriorityReason, kind: TitlePriority["kind"]) => {
  if (reason === "always") return "Always prioritize";
  if (reason === "game") return "Game priority";
  const focus = kind === "media" ? "Media startup" : "Short replies";
  return reason === "custom" ? "Custom · " + focus : focus;
};

export function GamingPriorityOverview({ status, titles, profile }: {
  status: GamingStatus;
  titles: GameTitle[];
  profile: OptimizerProfile;
}) {
  const preferences = status.preferences ?? {};
  const [preset, setPreset] = useState<OptimizerProfile>(profile);
  const [category, setCategory] = useState<ActivityGroup | "">("");
  useEffect(() => setPreset(profile), [profile]);
  const items = titles.flatMap(title => {
    const priority = priorityForTitle(title, preset, preferences, status.auto_categories);
    return priority && !title.game && title.id !== "lan" ? [priority] : [];
  });
  const gameCount = titles.filter(title =>
    priorityForTitle(title, preset, preferences, status.auto_categories)?.kind === "game").length;
  const customItems = items.filter(item => !item.title.group);
  const groups = (Object.keys(categories) as ActivityGroup[])
    .filter(group => titles.some(title => title.group === group));
  const shownGroups = category ? [category] : groups;
  const [presetLabel, presetDescription] = optimizerPresets[preset];
  const activeLabel = optimizerPresets[profile][0];
  return <Panel className="game-priority" title="Priority overview"
    actions={<Badge tone={preset === profile ? "success" : "neutral"}>
      {preset === profile ? "Current · " + presetLabel : presetLabel}
    </Badge>}>
    <div className="game-priority__intro">
      <ContextHelp label="About traffic presets"><small>{"Choose a traffic preset to see which tools and apps receive priority. Apps with Always prioritize appear in every preset, including Custom. Custom remains a separate preset for its own saved selections."}</small></ContextHelp>
      <small>{presetDescription}{!status.enabled && " Traffic priority is off; turn it on under Running now to apply these settings."}</small>
      {preset !== profile && <small>{`Viewing ${presetLabel}. The active preset is ${activeLabel}.`}</small>}
    </div>
    <div className="optimizer-categories game-priority__filters ui-segmented" role="group" aria-label="Traffic preset filter">
      {(Object.keys(optimizerPresets) as OptimizerProfile[]).map(id => <button key={id} type="button"
        aria-pressed={preset === id} onClick={() => setPreset(id)}>
        {optimizerPresets[id][0]}
      </button>)}
    </div>
    <div className="optimizer-categories game-priority__filters ui-segmented" role="group" aria-label="App category filter">
      <button type="button" aria-pressed={category === ""} onClick={() => setCategory("")}>All categories</button>
      {groups.map(group => <button key={group} type="button" aria-pressed={category === group}
        onClick={() => setCategory(group)}>
        {categories[group]}
      </button>)}
    </div>
    {shownGroups.map(group => {
      const groupItems = items.filter(item => item.title.group === group);
      return <section key={group} className="game-priority-group">
        <h3>{categories[group]} <Badge>{groupItems.length}</Badge></h3>
        {group === "gaming" && <small>{`Games keep their own priority switch. ${gameCount} ${gameCount === 1 ? "game has" : "games have"} game priority on.`}</small>}
        {groupItems.length ? <ul className="game-priority-list">
          {groupItems.map(({ title, reasons, kind }) => <li key={title.id} className="game-priority-item">
            <GamingIcon title={title}/>
            <strong dir="auto">{title.name}</strong>
            <div className="game-priority-item__badges">
              {reasons.map(reason => <Badge key={reason} tone={reason === "always" ? "success" : "neutral"}>
                {reasonLabel(reason, kind)}
              </Badge>)}
            </div>
          </li>)}
        </ul> : <small>{group === "gaming"
          ? "No extra app priority in Gaming for this preset."
          : `No app priority in ${categories[group]} for the ${presetLabel} preset.`}</small>}
      </section>;
    })}
    {!!customItems.length && <section className="game-priority-group">
      <h3>{"Custom apps"} <Badge>{customItems.length}</Badge></h3>
      <ul className="game-priority-list">
        {customItems.map(({ title, reasons, kind }) => <li key={title.id} className="game-priority-item">
          <GamingIcon title={title}/>
          <strong dir="auto">{title.name}</strong>
          <div className="game-priority-item__badges">
            {reasons.map(reason => <Badge key={reason} tone={reason === "always" ? "success" : "neutral"}>
              {reasonLabel(reason, kind)}
            </Badge>)}
          </div>
        </li>)}
      </ul>
    </section>}
    {status.traffic_priority && <section className="game-priority-group">
      <h3>{"Other"} <Badge>{"detected traffic"}</Badge></h3>
      <small>{"Traffic types detected without an app. These controls are under Other in Optimizer and apply with the priority switch."}</small>
      <ul className="game-priority-list">
        {([
          ["Downloads", status.traffic_priority.downloads,
            status.traffic_priority.downloads_over_apps ? "Above apps" : "Priority"],
          ["Video streaming", status.traffic_priority.video, "Media startup"],
          ["Media", status.traffic_priority.media, "Priority"],
        ] as const).map(([label, active, reason]) => <li key={label} className="game-priority-item">
          <strong dir="auto">{label}</strong>
          <div className="game-priority-item__badges">
            {active && <Badge tone="success">{reason}</Badge>}
            {!active && <Badge tone="neutral">{"Ordinary traffic"}</Badge>}
          </div>
        </li>)}
      </ul>
    </section>}
  </Panel>;
}
