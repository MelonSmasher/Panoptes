import { capital } from "../../../parts/words";
import type { Brief } from "../data/network";
import { kindName } from "./names";

/** What a device is and who made it: "Phone, Meridian" or "Computer, probably Northgate". Empty if nobody knows either. Text from the network. */
export function whatItIs(about?: Brief): string {
  if (!about) return "";
  const { type, maker, makerProbable } = about;
  return capital([type && kindName(type), maker && `${makerProbable ? "probably " : ""}${maker}`].filter(Boolean).join(", "));
}

/** Which of its columns a list needs. One that's empty in every line says nothing. */
export const columnsOf = (list: { about?: Brief }[]): { what: boolean; person: boolean } => ({ what: list.some((d) => whatItIs(d.about) !== ""), person: list.some((d) => Boolean(d.about?.person)) });
