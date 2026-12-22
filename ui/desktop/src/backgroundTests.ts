import { useSyncExternalStore } from "react";
import { describeFailure } from "./screens/SettingsScreen";

interface BackgroundTest<Input, Result> {
  input: Input;
  running: boolean;
  result?: Result;
  error?: string;
}

// Keep submitted inputs and outcomes in the webview session across route changes.
export function createBackgroundTests<Input, Result>(limit: number) {
  let snapshot: ReadonlyMap<string, BackgroundTest<Input, Result>> = new Map();
  const listeners = new Set<() => void>();

  function replace(next: ReadonlyMap<string, BackgroundTest<Input, Result>>) {
    snapshot = next;
    listeners.forEach((listener) => listener());
  }

  function publish(key: string, test: BackgroundTest<Input, Result>) {
    const next = new Map(snapshot);
    next.set(key, test);
    for (const [id, entry] of next) {
      if (next.size <= limit) break;
      if (id !== key && !entry.running) next.delete(id);
    }
    replace(next);
  }

  function getSnapshot() {
    return snapshot;
  }

  function subscribe(listener: () => void) {
    listeners.add(listener);
    return () => { listeners.delete(listener); };
  }

  return {
    useTests() {
      return useSyncExternalStore(
        subscribe,
        getSnapshot,
        getSnapshot,
      );
    },
    clearFinished(key: string, { keepInput = false } = {}) {
      const current = snapshot.get(key);
      if (!current || current.running) return;
      if (keepInput) {
        publish(key, { input: current.input, running: false });
        return;
      }
      const next = new Map(snapshot);
      next.delete(key);
      replace(next);
    },
    async run(key: string, input: Input, work: (report: (result: Result) => void) => Promise<Result>) {
      if (snapshot.get(key)?.running) return;
      publish(key, { input, running: true });
      let partial: Result | undefined;
      try {
        const result = await work((update) => {
          partial = update;
          publish(key, { input, running: true, result: update });
        });
        publish(key, { input, running: false, result });
      } catch (failure) {
        publish(key, { input, running: false, result: partial, error: describeFailure(failure) });
      }
    },
  };
}
