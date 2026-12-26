import type { Says } from "../../../parts/useOpened";
import { list } from "../../../parts/words";
import type { Login, ManagementNetwork } from "../data/types";

function sendsByItself({ settings, sendsV2c }: ManagementNetwork, logins: Login[]): string {
  if (!(sendsV2c ?? settings.sendsV2c)) return "No";
  const first = settings.loginIds.map((id) => logins.find((l) => l.id === id)).find((l) => l?.access.version === "v2c");
  return first?.name ?? "Yes";
}

/** A network that switches are managed in, in words, for a notice that somebody else has changed it. */
export const networkSays = (m: ManagementNetwork, logins: Login[]): Says[] => [
  { label: "Network", value: m.settings.cidr },
  { label: "Logins", value: list(m.logins.map((l) => l.name)) || "None" },
  { label: "Community string sent by itself", value: sendsByItself(m, logins) },
  { label: "Read by", value: list(m.eyes.map((e) => e.name)) || "None" },
  { label: "Site", value: m.site.name },
  { label: "Address space", value: m.space.name },
];
