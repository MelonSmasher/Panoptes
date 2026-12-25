import type { HitFacts } from "../data/types";

/** A part of what's known about a device, in words, and whether people have to hear that it isn't certain. */
export interface Said {
  words: string;
  probably: boolean;
}

/** How many models of a stack are named. The rest is a number, and the signs on the device's page have them all. */
const most = 3;

const said = (fact: HitFacts["model"], words = fact?.value ?? ""): Said | undefined => {
  if (!fact || !words) return undefined;
  return { words, probably: fact.probably };
};

/** All that the units of a stack are: "A-1, B-2, C-3 and 2 more". */
export const allOf = (several: string[]): string => several.slice(0, most).join(", ") + (several.length > most ? ` and ${several.length - most} more` : "");

/**
 * What can be said about a device. Every place that names one of these takes it from here, because each is certain or
 * not on its own: a maker can be a guess while the model isn't, and a product line while the type isn't.
 */
export function saidOf({ maker, model, system }: HitFacts) {
  return {
    maker: said(maker),
    model: said(model, model && (model.value || allOf(model.several))),
    /** The product line, such as UniFi. It goes with the type. */
    line: system?.product ? said(system) : undefined,
    system: system && !system.product ? said(system, system.value && `${system.value} ${system.version}`.trim()) : undefined,
  };
}

/** The words, with "probably" before them if it isn't certain. */
export const maybe = (of: Said): string => (of.probably ? `probably ${of.words}` : of.words);
