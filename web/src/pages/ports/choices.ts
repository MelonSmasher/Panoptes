import { useMemo } from "react";
import { useChoices } from "../../parts/useChoices";
import type { Mismatch, PortFilter, PortState } from "./data/types";

const names = ["site", "switch", "text", "vlan", "neighbor", "state", "free", "differ", "errors"] as const;
type Name = (typeof names)[number];

/** What's chosen, by its name in the address. What isn't chosen is empty. */
export type Chosen = Record<Name, string>;

export const states: readonly PortState[] = ["up", "down", "switched_off"];
export const freeDays = [30, 90, 180, 365];
const mismatches: readonly Mismatch[] = ["vlan", "speed", "duplex"];

/** What a port can be asked for one at a time, by the bar on top and the links below it. */
const views = { state: "", free: "", differ: "", errors: "" };

/** Only what makes sense. Anything else in the address counts as not chosen, so that the page never says one thing and shows another. */
export function understood(from: Chosen): Chosen {
  const is = (value: string, all: readonly (string | number)[]) => (all.some((one) => String(one) === value) ? value : "");
  return {
    ...from,
    text: from.text.trim(),
    neighbor: from.neighbor.trim(),
    vlan: isVlan(from.vlan) ? from.vlan : "",
    state: is(from.state, states),
    free: is(from.free, freeDays),
    differ: is(from.differ, ["any", ...mismatches]),
    errors: is(from.errors, ["yes"]),
  };
}

export const isVlan = (text: string): boolean => /^[1-9]\d{0,3}$/.test(text) && Number(text) <= 4094;

export function filterOf({ site, switch: switchId, text, vlan, neighbor, state, free, differ, errors }: Chosen): PortFilter {
  return {
    siteId: site || undefined,
    switchId: switchId || undefined,
    text: text || undefined,
    vlan: vlan ? Number(vlan) : undefined,
    neighbor: neighbor || undefined,
    state: (state as PortState) || undefined,
    freeDays: free ? Number(free) : undefined,
    mismatches: differ ? (differ === "any" ? [...mismatches] : [differ as Mismatch]) : undefined,
    withErrors: errors !== "" || undefined,
  };
}

/** What's chosen on the page, which its address keeps, and what to ask for because of that. */
export function usePortChoices() {
  const [raw, choose] = useChoices(...names);
  const key = JSON.stringify(raw);
  // The same filter as long as nothing else is chosen.
  const { chosen, filter, about } = useMemo(() => {
    const chosen = understood(JSON.parse(key) as Chosen);
    // The counts are of whatever else is chosen, so that they say what a press would lead to.
    return { chosen, filter: filterOf(chosen), about: filterOf({ ...chosen, ...views }) };
  }, [key]);
  /** Asks for one of these instead of any other, or for none of them if it's the one that's chosen. */
  const view = (one: Partial<typeof views>) => {
    const [[name, value]] = Object.entries(one) as [[keyof typeof views, string]];
    choose({ ...views, [name]: chosen[name] === value ? "" : value });
  };
  const clear = () => choose(Object.fromEntries(names.map((name) => [name, ""])));
  return { chosen, filter, about, choose, view, clear };
}
