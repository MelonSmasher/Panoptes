import { capital } from "../../../parts/words";
import type { Brief } from "../data/network";
import { kindName } from "./names";

/**
 * What a device is and who made it: "Mobile phone, Meridian" or "Computer, probably Northgate". Empty if nobody knows either. Text from the network.
 * That something has a single purpose says less than who made it, so that's only there by itself.
 */
export function whatItIs(about?: Brief): string {
  if (!about) return "";
  const { type, maker, makerProbable } = about;
  return capital([type && !(maker && type === "specialized") && kindName(type), maker && `${makerProbable ? "probably " : ""}${maker}`].filter(Boolean).join(", "));
}

/** Which of its columns a list needs. One that's empty in every line says nothing. */
export const columnsOf = (list: { about?: Brief }[]): { what: boolean; person: boolean } => ({ what: list.some((d) => whatItIs(d.about) !== ""), person: list.some((d) => Boolean(d.about?.person)) });
