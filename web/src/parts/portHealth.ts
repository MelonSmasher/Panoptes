import { timestampDate } from "@bufbuild/protobuf/wkt";
import type { GetSwitchResponse_PowerUnit, PortErrors as ApiErrors, PortPower as ApiPower } from "../gen/panoptes/api/v1/device_pb";
import { counted } from "./words";

/** How many frames went wrong on a port since yesterday, and how many of those arrived damaged. */
export interface PortErrors {
  count: number;
  damaged: number;
  /** For how many hours they've been counted. Not set if that's since yesterday. */
  hours?: number;
}

/** What a port has to do with power over the cable. */
export interface PortPower {
  /** disabled, searching, delivering, fault, test or other_fault. Empty if the switch only says how much it gives. */
  state: string;
  class?: number;
  /** What it gives. Not set if the switch doesn't say. Then it can be known what the device there asks for. */
  milliwatts?: number;
  asks?: number;
}

/** What one switch of a stack has to give, in watts. */
export interface PowerUnit {
  unit: number;
  used: number;
  capacity: number;
}

export function portErrors(from?: ApiErrors): PortErrors | undefined {
  if (!from) return undefined;
  const hours = from.since ? Math.floor((Date.now() - timestampDate(from.since).getTime()) / 3_600_000) : 24;
  return { count: Number(from.count), damaged: Number(from.damaged), hours: hours < 24 ? Math.max(1, hours) : undefined };
}
export const portPower = (from?: ApiPower): PortPower | undefined => from && { state: from.state, class: from.class, milliwatts: from.milliwatts, asks: from.asksMilliwatts };
export const powerUnits = (from: GetSwitchResponse_PowerUnit[]): PowerUnit[] => from.map(({ unit, usedWatts, capacityWatts }) => ({ unit, used: usedWatts, capacity: capacityWatts }));

const watts = (milliwatts: number) => `${(milliwatts / 1000).toLocaleString("en", { maximumFractionDigits: 1 })} W`;

/** Such as "1,240 errors since yesterday, 1,100 from damaged frames". */
export function errorsSaid({ count, damaged, hours }: PortErrors): string {
  const when = hours === undefined ? "since yesterday" : `in ${counted(hours, "hour")}`;
  if (count === 0) return `None ${when}`;
  return `${counted(count, "error")} ${when}${damaged === 0 ? "" : damaged >= count ? ", from damaged frames" : `, ${damaged.toLocaleString("en")} from damaged frames`}`;
}

/** Such as "Gets 6.2 W, class 3". Undefined if nobody there gets any, and nothing is wrong. */
export function powerSaid({ state, class: kind, milliwatts, asks }: PortPower): string | undefined {
  if (state === "fault" || state === "other_fault") return "Gets none, because the port has a fault";
  if (state !== "delivering" && !(state === "" && milliwatts)) return undefined;
  return `Gets ${milliwatts ? watts(milliwatts) : "power"}${kind === undefined ? "" : `, class ${kind}`}${!milliwatts && asks ? `, and asks for ${watts(asks)}` : ""}`;
}

/** Such as "210 of 740 W", for several together. */
export const wattsOf = (units: Pick<PowerUnit, "used" | "capacity">[]): string =>
  `${units.reduce((sum, u) => sum + u.used, 0).toLocaleString("en")} of ${units.reduce((sum, u) => sum + u.capacity, 0).toLocaleString("en")} W`;

/** Such as "Gives 210 of 740 W", for all switches of a stack and then for each. */
export function unitsSaid(units: PowerUnit[]): string {
  const all = `Gives ${wattsOf(units)}`;
  return units.length < 2 ? all : `${all}: ${units.map((u) => `unit ${u.unit} ${wattsOf([u])}`).join(", ")}`;
}
