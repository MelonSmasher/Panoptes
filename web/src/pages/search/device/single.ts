import { inNetwork } from "../../settings/switches/addresses";
import type { Exclusion, Eye, Network, SingleKind } from "../../settings/data/types";
import type { Binding, Device, Named } from "../data/types";

/** The types of devices that are read one by one. For the rest, somebody has to say what it is. */
const kinds: Record<string, SingleKind> = { printer: "printer", "print server": "printer", "power-device": "ups", "storage-misc": "storage" };
export const kindOf = (type: string): SingleKind | undefined => kinds[type];

/** Computers and boxes that nobody has recognized can be one of the three. A phone or a camera can't. */
export const couldBe = (type: string): boolean => ["", "general purpose", "specialized"].includes(type);

interface About {
  /** In a list to choose from, and in the middle of a sentence. */
  name: string;
  it: string;
  /** Above its readings, before there are any. */
  title: string;
  /** What for. */
  see: string;
  /** What goes once nobody reads it. */
  goes: string;
  /** Minutes between two readings. The eye goes by the same. */
  minutes: number;
  /** What to call a login that all of them take. */
  login: string;
}

export const about: Record<SingleKind, About> = {
  printer: { name: "Printer", it: "the printer", title: "Toner and pages", see: "See here how much is left, and how much it has printed.", goes: "Toner and pages go from this page.", minutes: 15, login: "Printers" },
  ups: { name: "Battery backup", it: "the battery backup", title: "Battery backup", see: "See here whether it runs on battery, and how long that lasts.", goes: "Its charge and the time it lasts go from this page.", minutes: 1, login: "Battery backups" },
  storage: { name: "Storage", it: "the storage box", title: "Disks", see: "See here how full they are.", goes: "How full its disks are goes from this page.", minutes: 5, login: "Storage boxes" },
};

export const isExcluded = ({ ip, space }: Binding, exclusions: Exclusion[]) => exclusions.some((x) => (!x.space || x.space.id === space.id) && inNetwork(ip, x.cidr));

/** An address of the device, and an eye that has it in one of its ranges. */
export interface Place {
  address: string;
  space: Named;
  eye: Named;
  /** The eye's host is in the same network, so it sees who has the address before it sends anything. It only checks that for IPv4. */
  near: boolean;
}

export const samePlace = (a: Place, b: { address: string; space: Named; eye: Named }) => a.address === b.address && a.space.id === b.space.id && a.eye.id === b.eye.id;

/** Where a login could go, the best first: by an eye that sees who has the address, and that's there at the moment. An address that two devices use or that's excluded is none of them, and neither is an eye that nobody has let in or heard from yet. */
export function placesOf({ bindings }: Device, { ranges, exclusions }: Network, eyes: Eye[]): Place[] {
  const places: Place[] = [];
  const gone = eyes.filter((e) => e.state === "revoked" || e.state === "waiting" || e.unapproved).map((e) => e.id);
  for (const { ip, space } of bindings.filter((b) => !b.to && !b.contested && !isExcluded(b, exclusions))) {
    for (const range of ranges) {
      if (range.space.id !== space.id || !inNetwork(ip, range.settings.cidr) || gone.includes(range.eye.id)) continue;
      const near = range.settings.reach.kind === "attached" && !ip.includes(":");
      const known = places.find((p) => samePlace(p, { address: ip, space, eye: range.eye }));
      if (known) known.near ||= near;
      else places.push({ address: ip, space, eye: range.eye, near });
    }
  }
  const silent = ({ eye }: Place) => Number(eyes.find((e) => e.id === eye.id)?.state === "offline");
  return places.sort((a, b) => Number(b.near) - Number(a.near) || silent(a) - silent(b));
}
