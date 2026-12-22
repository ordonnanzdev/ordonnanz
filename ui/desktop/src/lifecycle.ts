import type { WindowSettings } from "./daemonApi";

export interface WindowBehavior {
  dock_visibility?: WindowSettings["dock_visibility"];
  close_to_tray: boolean;
  start_minimized: boolean;
  tray_actions: string[];
}

export const ALLOWED_TRAY_ACTIONS = ["toggle_connection", "show", "profiles", "settings", "quit"] as const;

export const normalizeWindowBehavior = (behavior: WindowBehavior): WindowBehavior => {
  const actions: string[] = [];
  for (const action of behavior.tray_actions) {
    if (
      (ALLOWED_TRAY_ACTIONS as readonly string[]).includes(action) &&
      !actions.includes(action) &&
      actions.length < 8
    ) {
      actions.push(action);
    }
  }
  return {
    ...(behavior.dock_visibility && { dock_visibility: behavior.dock_visibility }),
    close_to_tray: Boolean(behavior.close_to_tray),
    start_minimized: Boolean(behavior.start_minimized),
    tray_actions: actions,
  };
};

export const trayActionLabels: Record<string, string> = {
  toggle_connection: "Connect / disconnect",
  show: "Show window",
  profiles: "Open profiles",
  settings: "Open settings",
  quit: "Quit",
};

const invokeHost = async <T>(command: string, args?: Record<string, unknown>): Promise<T> => {
  const host = typeof window === "undefined" ? undefined : window.__TAURI_INTERNALS__;
  if (!host?.invoke) {
    throw new Error("the desktop host is not connected");
  }
  return host.invoke<T>(command, args);
};

export const setWindowBehavior = (behavior: WindowBehavior): Promise<WindowBehavior> =>
  invokeHost("set_window_behavior", { request: normalizeWindowBehavior(behavior) });

/** Push saved window/tray settings to the desktop host; browser renders are a no-op. */
export const applyWindowBehavior = async (
  behavior: WindowBehavior,
): Promise<boolean> => {
  const host = typeof window === "undefined" ? undefined : window.__TAURI_INTERNALS__;
  if (!host?.invoke) return false;
  try {
    await setWindowBehavior(behavior);
    return true;
  } catch {
    return false;
  }
};

export const hideToTray = (): Promise<void> => invokeHost("hide_to_tray");

export const registerQuitTip = (): Promise<void> => invokeHost("register_quit_tip");
export const confirmQuit = (): Promise<void> => invokeHost("confirm_quit");
