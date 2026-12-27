import type { NetworkUpdate, UpdatePart } from "../../search/data/vulnerabilities";
import { devicesOf } from "../../search/parts/names";

const none = { "not yet": ", no update yet", "no more": ", updates ended for this release" };

/** What to update. The heading of the column says that it's about updates, so each line begins with what it is. */
export function whatToUpdate({ kind, name, atLeast, later, distribution, without, maker, type }: NetworkUpdate): string {
  if (kind === "firmware") return `Firmware of ${[maker, (type && devicesOf(type, 2)) || "devices"].filter(Boolean).join(" ")}`;
  if (kind === "package") return `${name} from ${distribution}${without ? none[without] : ""}`;
  const software = kind === "storage" ? `${name} on storage` : name;
  if (!atLeast) return kind === "storage" ? `${software}, or its firmware` : `${software}, no known fix`;
  return `${software} to ${later ? "a version after " : ""}${atLeast}${kind === "storage" ? ", or its firmware" : ""}`;
}

/** What's there now, and what it goes to if that's another version for each. */
export const whatIsThere = ({ product, version, atLeast, included }: UpdatePart): string =>
  `${product} ${version}`.trim() + (included ? " (included)" : "") + (atLeast ? ` to ${atLeast}` : "");

/** The same for one device, below a list that says what comes with what. */
export const whatItHas = (parts: UpdatePart[]): string => parts.map((p) => whatIsThere({ ...p, included: false })).join(", ");

/** What an update doesn't end. */
export function whatStays({ open, openExploited }: Pick<NetworkUpdate, "open" | "openExploited">): string {
  const exploited = openExploited === 0 ? "" : open === 1 ? ", and it's exploited" : `, ${openExploited === open ? "all" : openExploited.toLocaleString("en")} of them exploited`;
  return `${open.toLocaleString("en")} ${open === 1 ? "stays" : "stay"} open${exploited}.`;
}

/** Those that only have what may be one. */
export const onlyPossible = "vuln.confidence:possible -vuln.confidence:likely";
