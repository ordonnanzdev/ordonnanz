import type { NetworkTestTab, RoutingTab, ScreenId } from "./navigation";
import type { DesktopPlatform } from "./platform";

export type ShortcutScope = "desktop" | "page" | "terminal";
export type ShortcutTab = NetworkTestTab | RoutingTab;

/** How a page shortcut acts on its target element. */
export type ShortcutEffect = "click" | "focus" | "section";

export interface ShortcutActionDefinition {
  id: string;
  scope: ShortcutScope;
  /** Page that owns this shortcut; set for scope `"page"`. */
  screen?: ScreenId;
  /** Workspace tab required to use this action. */
  tab?: ShortcutTab;
  /** Section or area heading used by the shortcut directory. */
  group: string;
  label: string;
  description: string;
  /** Default binding for page actions; global/terminal defaults come from platform maps. */
  defaultBinding?: string;
  /** `data-shortcut` target key for page actions. */
  target?: string;
  /** Effect applied to the target element; defaults to `"click"`. */
  effect?: ShortcutEffect;
  /** Host platforms where the action's target UI exists; omitted means every platform. */
  platforms?: readonly DesktopPlatform[];
}
