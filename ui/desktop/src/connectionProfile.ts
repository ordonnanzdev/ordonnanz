import type { ProfileView, StatusResponse } from "./bridge/types";

/** Pick the profile Connection uses when connecting or reconnecting. */
export const preferredConnectionProfile = (
  status: StatusResponse,
  profiles: ProfileView[],
): string => {
  const validNames = new Set(profiles.filter((profile) => profile.valid).map((profile) => profile.name));
  if (status.profile && validNames.has(status.profile)) return status.profile;
  const last = status.last_profile ?? null;
  if (last && validNames.has(last)) return last;
  return profiles.find((profile) => profile.valid)?.name ?? "";
};
