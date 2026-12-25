import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import type { ProfileView } from "./bridge/types";
import { profilesApi, type ProfileGroupView } from "./daemonApi";

export const PROFILES_CHANGED_EVENT = "ordonnanz:profiles-changed";

export interface ProfilesDirectorySnapshot {
  profiles: ProfileView[];
  groups: ProfileGroupView[];
  loaded: boolean;
}

export interface ProfilesDirectoryValue extends ProfilesDirectorySnapshot {
  refresh: () => Promise<ProfilesDirectorySnapshot>;
}

const ProfilesDirectoryContext = createContext<ProfilesDirectoryValue | null>(null);

/** Share one profile directory fetch across the sidebar list and quick connection action. */
export const ProfilesDirectoryProvider = ({
  children,
  refreshKey,
}: {
  children: ReactNode;
  refreshKey?: string;
}) => {
  const [profiles, setProfiles] = useState<ProfileView[]>([]);
  const [groups, setGroups] = useState<ProfileGroupView[]>([]);
  const [loaded, setLoaded] = useState(false);
  const snapshotRef = useRef<ProfilesDirectorySnapshot>({ profiles: [], groups: [], loaded: false });
  const aliveRef = useRef(true);
  const inFlightRef = useRef<Promise<ProfilesDirectorySnapshot> | null>(null);
  const pendingRef = useRef(false);
  const loadRef = useRef<() => Promise<ProfilesDirectorySnapshot>>(async () => snapshotRef.current);

  const load = useCallback(() => {
    if (inFlightRef.current) {
      pendingRef.current = true;
      return inFlightRef.current;
    }
    const request = Promise.all([profilesApi.list(), profilesApi.groups()])
      .then(([nextProfiles, nextGroups]) => {
        const next = { profiles: nextProfiles, groups: nextGroups.groups, loaded: true };
        snapshotRef.current = next;
        if (aliveRef.current) {
          setProfiles(next.profiles);
          setGroups(next.groups);
          setLoaded(true);
        }
        return next;
      })
      .catch(() => {
        const fallback = { ...snapshotRef.current, loaded: true };
        snapshotRef.current = fallback;
        if (aliveRef.current) setLoaded(true);
        return fallback;
      })
      .finally(() => {
        inFlightRef.current = null;
        if (pendingRef.current && aliveRef.current) {
          pendingRef.current = false;
          void loadRef.current();
        }
      });
    inFlightRef.current = request;
    return request;
  }, []);
  loadRef.current = load;

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  useEffect(() => {
    const onChanged = () => {
      void load();
    };
    window.addEventListener(PROFILES_CHANGED_EVENT, onChanged);
    return () => window.removeEventListener(PROFILES_CHANGED_EVENT, onChanged);
  }, [load]);

  const value = useMemo<ProfilesDirectoryValue>(() => ({
    profiles,
    groups,
    loaded,
    refresh: load,
  }), [profiles, groups, loaded, load]);

  return (
    <ProfilesDirectoryContext.Provider value={value}>
      {children}
    </ProfilesDirectoryContext.Provider>
  );
};

export const useProfilesDirectory = () => useContext(ProfilesDirectoryContext);
