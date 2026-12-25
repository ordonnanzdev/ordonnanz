import { useEffect, useId, useMemo, useState } from "react";
import type { ProfileView } from "../bridge/types";
import { profilesApi, type ProfileGroupView } from "../daemonApi";
import { PROFILES_CHANGED_EVENT, useProfilesDirectory } from "../profilesDirectory";
import { Icon } from "./Icon";
import { TruncatedText } from "./TruncatedText";
import { Button } from "./ui";

export { PROFILES_CHANGED_EVENT };

export interface SidebarProfilesProps {
  activeProfile?: string | null;
  refreshKey?: string;
  onSelectProfile?: (profile: ProfileView) => void;
  onOpenProfilesImport?: () => void;
  initialProfiles?: ProfileView[];
  initialGroups?: ProfileGroupView[];
}

export const filterSidebarProfiles = (
  profiles: ProfileView[],
  group: string,
  query: string,
): ProfileView[] => {
  const needle = query.trim().toLowerCase();
  return profiles.filter((profile) =>
    profile.group === group && (!needle || profile.name.toLowerCase().includes(needle)));
};

export const SidebarProfiles = ({
  activeProfile,
  refreshKey,
  onSelectProfile,
  onOpenProfilesImport,
  initialProfiles,
  initialGroups,
}: SidebarProfilesProps) => {
  const groupId = useId();
  const searchId = useId();
  const directory = useProfilesDirectory();
  const sharedDirectory = !initialProfiles && directory ? directory : null;
  const [profiles, setProfiles] = useState<ProfileView[]>(initialProfiles ?? []);
  const [groups, setGroups] = useState<ProfileGroupView[]>(initialGroups ?? []);
  const [chosenGroup, setChosenGroup] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const allProfiles = initialProfiles ?? sharedDirectory?.profiles ?? profiles;
  const allGroups = initialGroups ?? sharedDirectory?.groups ?? groups;

  useEffect(() => {
    if (initialProfiles || sharedDirectory) return;
    let alive = true;
    const load = () => {
      void Promise.all([profilesApi.list(), profilesApi.groups()])
        .then(([nextProfiles, nextGroups]) => {
          if (!alive) return;
          setProfiles(nextProfiles);
          setGroups(nextGroups.groups);
        })
        .catch(() => {
          // The sidebar stays usable without live profile data; the Profiles page reports errors.
        });
    };
    load();
    const onChanged = () => load();
    window.addEventListener(PROFILES_CHANGED_EVENT, onChanged);
    return () => {
      alive = false;
      window.removeEventListener(PROFILES_CHANGED_EVENT, onChanged);
    };
    // The shared directory performs its own refresh when a provider is mounted.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialProfiles, Boolean(sharedDirectory), refreshKey]);

  const groupNames = useMemo(() => {
    const names = new Set<string>(["local"]);
    for (const group of allGroups) names.add(group.name);
    for (const profile of allProfiles) names.add(profile.group);
    return [...names];
  }, [allGroups, allProfiles]);

  const activeGroup = allProfiles.find((profile) => profile.name === activeProfile)?.group;
  const firstPopulatedGroup = groupNames.find((name) => allProfiles.some((profile) => profile.group === name));
  const selectedGroup = chosenGroup && groupNames.includes(chosenGroup)
    ? chosenGroup
    : activeGroup ?? firstPopulatedGroup ?? groupNames[0] ?? "local";
  const groupProfiles = allProfiles.filter((profile) => profile.group === selectedGroup);
  const visibleProfiles = filterSidebarProfiles(allProfiles, selectedGroup, query);
  const showSearch = allProfiles.length > 5 || groupProfiles.length > 8;

  return (
    <section className="app-shell__profiles" aria-label="Profiles quick access">
      <div className="app-shell__profiles-header">
        <p className="app-shell__group-label">Profiles</p>
        {groupProfiles.length > 0 && (
          <span className="app-shell__profiles-count" aria-hidden="true">{groupProfiles.length}</span>
        )}
      </div>
      <label className="ui-visually-hidden" htmlFor={groupId}>Profile group</label>
      <select
        id={groupId}
        className="ui-input app-shell__profile-group"
        value={selectedGroup}
        onChange={(event) => setChosenGroup(event.target.value)}
      >
        {groupNames.map((name) => (
          <option key={name} value={name}>{name}</option>
        ))}
      </select>
      {showSearch && (
        <>
          <label className="ui-visually-hidden" htmlFor={searchId}>Search profiles</label>
          <input
            id={searchId}
            type="search"
            className="ui-input app-shell__profile-search"
            value={query}
            placeholder="Search profiles"
            onChange={(event) => setQuery(event.target.value)}
          />
        </>
      )}
      {visibleProfiles.length > 0 ? (
        <ul className="app-shell__profile-list">
          {visibleProfiles.map((profile) => {
            const active = profile.name === activeProfile || profile.active;
            return (
              <li key={profile.name}>
                <button
                  type="button"
                  className="app-profile-item"
                  data-active={active ? "true" : undefined}
                  disabled={!profile.valid}
                  aria-label={`Select profile ${profile.name}${active ? " (active)" : ""}`}
                  title={profile.valid ? undefined : profile.error ?? "This profile is not valid."}
                  onClick={() => onSelectProfile?.(profile)}
                >
                  <span className={`app-profile-item__dot${active ? " app-profile-item__dot--active" : ""}`} aria-hidden="true" />
                  <span className="app-profile-item__name">
                    <TruncatedText text={profile.name} maxChars={28} focusable={false} />
                  </span>
                  {profile.outbound && <span className="app-profile-item__outbound">{profile.outbound}</span>}
                </button>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="app-shell__profiles-empty">
          {allProfiles.length === 0 ? "No profiles loaded." : query.trim() ? "No matching profiles." : "No profiles in this group."}
        </p>
      )}
      <Button
        size="sm"
        variant="secondary"
        className="app-shell__profile-import"
        icon={<Icon name="plus" size={15} />}
        onClick={() => onOpenProfilesImport?.()}
      >
        Import profile
      </Button>
    </section>
  );
};
