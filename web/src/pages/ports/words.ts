// What a port says about itself, in words.

import { dayWords, momentWords } from "../../parts/dates";
import { called, capital, list, speed } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { forHowLong } from "../search/parts/Ago";
import type { Named } from "../search/data/types";
import type { ListedPort, Mismatch, PortChange, PortHost, PortState, Runs, Since } from "./data/types";

export const stateWords: Record<PortState, string> = { up: "Up", down: "Down", switched_off: "Switched off" };

export const changeWords: Record<PortChange["what"], string> = { up: "Came up", down: "Went down", switched_on: "Was switched on", switched_off: "Was switched off" };

const ofEnds: Record<Mismatch, string> = { vlan: "VLANs", speed: "speeds", duplex: "duplex modes" };

/** What doesn't agree at the two ends of a cable: "VLANs and speeds differ". */
export const differWords = (what: Mismatch[]): string => `${capital(list(what.map((m) => ofEnds[m])))} differ`;

type End = Pick<Runs, "untagged" | "tagged"> & { of: Named };

/** Which VLANs are only at one end of a cable, or else what's untagged there. Two long lists look the same otherwise. */
export function vlansApart(a: End, b: End, most = 6): string {
  const some = (ids: number[]) => (ids.length > most ? `${ids.slice(0, most).join(", ")} and ${ids.length - most} more` : list(ids.map(String)));
  const on = ({ of }: End) => visible(called(of, "switch"));
  const all = ({ untagged, tagged }: End) => [...untagged, ...tagged];
  const only = [[a, b], [b, a]].flatMap(([one, other]) => {
    const theirs = all(one!).filter((id) => !all(other!).includes(id)).toSorted((x, y) => x - y);
    return theirs.length > 0 ? [`${some(theirs)} only on ${on(one!)}`] : [];
  });
  if (only.length > 0) return only.join(", ");
  const plain = (end: End) => (end.untagged.length > 0 ? some(end.untagged) : "none");
  return `${plain(a)} untagged on ${on(a)}, ${plain(b)} on ${on(b)}`;
}

/** For how long it has been like this. If nobody knows when it began, or only that it was within some days, it's that long at least. */
export const sinceWords = ({ after, by }: Since, now = Date.now()): string => `for ${after && by.getTime() - after.getTime() < 86_400_000 ? "" : "at least "}${forHowLong(by, now)}`;

/**
 * How long a port has been down, if only the switch says so for all of the time that matters: since then, or since the day that
 * somebody asks about. It can be wrong, and nobody was looking.
 */
export function onlyItsWord({ state, since, watchedSince, asOf }: Pick<ListedPort, "state" | "since" | "watchedSince" | "asOf">, freeDays = 0, now = Date.now()): string | undefined {
  if (state !== "down" || asOf || !since || !watchedSince) return undefined;
  const from = freeDays > 0 ? Math.max(since.by.getTime(), now - freeDays * 86_400_000) : since.by.getTime();
  return watchedSince.getTime() > from ? ` for ${forHowLong(since.by, now)}, says the switch` : undefined;
}

/** How a port was when its switch last said so. How long it had been like that then would only sound like today. */
export const asOfWords = (asOf: Date, now = new Date()): string => `, as of ${dayWords(asOf, now)}`;

/** When exactly that was. A switch is only read now and then, so it can be between two times. */
export function sinceExactly({ after, by }: Since): string {
  if (!after) return `Since ${momentWords(by)}, or longer`;
  return by.getTime() - after.getTime() > 2 * 60_000 ? `Between ${momentWords(after)} and ${momentWords(by)}` : `Since ${momentWords(by)}`;
}

/** How fast it is, and that it's half duplex or full. Empty if it doesn't say. */
export const paceWords = ({ bitsPerSecond, duplex }: Pick<Runs, "bitsPerSecond" | "duplex">): string => [bitsPerSecond > 0 && speed(bitsPerSecond), duplex].filter(Boolean).join(" ");

const mostVlans = 4;

/** Its VLANs, without those that don't fit into a line. */
export function vlanWords({ untagged, tagged }: Pick<Runs, "untagged" | "tagged">, most = mostVlans): { untagged: string; tagged: string } {
  const some = (ids: number[]) => `${ids.slice(0, most).join(", ")}${ids.length > most ? ` +${ids.length - most}` : ""}`;
  return { untagged: some(untagged), tagged: tagged.length > 0 ? `tagged ${some(tagged)}` : "" };
}

/** All of them, for whoever wants to know exactly. */
export function allVlans({ untagged, tagged }: Pick<Runs, "untagged" | "tagged">): string {
  return [untagged.length > 0 && `Untagged: ${list(untagged.map(String))}`, tagged.length > 0 && `Tagged: ${list(tagged.map(String))}`].filter(Boolean).join(". ");
}

export const hostName = ({ device, mac }: PortHost): string => device.name || mac;

/** Tells switches apart. One that isn't in the inventory yet only has a name. */
export const switchKey = ({ switch: of }: Pick<ListedPort, "switch">): string => JSON.stringify([of.id, of.name]);

/** Tells ports apart. */
export const portKey = (port: Pick<ListedPort, "switch" | "name">): string => JSON.stringify([port.switch.id, port.switch.name, port.name]);

/** The pages of a list without the ports that have moved to the next one meanwhile. */
export const withoutDoubles = (ports: ListedPort[]): ListedPort[] => [...new Map(ports.map((p) => [portKey(p), p])).values()];
