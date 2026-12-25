import {
  createContext,
  useContext,
  useSyncExternalStore,
  type ReactNode,
} from "react";
import type { StatusResponse } from "./bridge/types";

/** Latest status polled by the app shell. Telemetry may update every tick while header fields stay stable. */
export interface CoreStatusSnapshot {
  status: StatusResponse | null;
  unavailable: boolean;
}

export interface CoreStatusStore {
  getSnapshot: () => CoreStatusSnapshot;
  subscribe: (listener: () => void) => () => void;
  setSnapshot: (next: CoreStatusSnapshot) => void;
}

const EMPTY_SNAPSHOT: CoreStatusSnapshot = { status: null, unavailable: false };

/** Create a small external store so isolated readers can update without rerendering the app shell. */
export const createCoreStatusStore = (
  initial: CoreStatusSnapshot = EMPTY_SNAPSHOT,
): CoreStatusStore => {
  let snapshot = initial;
  const listeners = new Set<() => void>();
  return {
    getSnapshot: () => snapshot,
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    setSnapshot: (next) => {
      snapshot = next;
      for (const listener of listeners) listener();
    },
  };
};

const CoreStatusContext = createContext<CoreStatusStore | null>(null);
const noopSubscribe = () => () => {};
const emptySnapshot = () => EMPTY_SNAPSHOT;

export const CoreStatusProvider = ({
  store,
  children,
}: {
  store: CoreStatusStore;
  children: ReactNode;
}) => (
  <CoreStatusContext.Provider value={store}>{children}</CoreStatusContext.Provider>
);

export const useCoreStatusSnapshot = (): CoreStatusSnapshot => {
  const store = useContext(CoreStatusContext);
  return useSyncExternalStore(
    store ? store.subscribe : noopSubscribe,
    store ? store.getSnapshot : emptySnapshot,
    store ? store.getSnapshot : emptySnapshot,
  );
};
