import type { Hit } from "../data/types";
import { kindName } from "./names";
import { maybe, saidOf } from "./said";
import { isMachine, isVirtual, virtualWords } from "./virtual";

/** What people call a computer or a phone by what it runs. */
const known: Record<string, string> = { macos: "Mac", ios: "iPhone", ipados: "iPad", "ios-or-ipados": "iPhone or iPad", apple: "one of Apple's", watchos: "Apple Watch", tvos: "Apple TV" };
/** Here, the system says more than the type. */
const general = ["general purpose", "phone", "PDA", undefined];
/** These run on one kind of thing only, so their name says what it is. */
const oneThing = ["tvos", "watchos"];

/** What it's called by what it runs. Apple's phones and tablets give the same signs, and then the type tells which one it is. */
const calledBy = (key: string, type?: string): string | undefined => known[key === "ios-or-ipados" ? ({ phone: "ios", PDA: "ipados" }[type ?? ""] ?? key) : key];

/** A model as Apple's devices give it, such as AppleTV14,1. Nobody calls them that. */
const internal = /^[A-Za-z]+\d+,\d+$/;

const sentence = (words: string) => words && words[0]!.toUpperCase() + words.slice(1);

/** The same next to a symbol, which has the type already. A model is enough: who made it is on the device's page. */
export function shortLineOf(hit: Pick<Hit, "type" | "facts">): string {
  const line = shortOf(hit);
  const { virtual } = hit.facts;
  // Its symbol says that it's a virtual machine. If that's only probable, it takes a word, and first, or it would be cut off.
  if (!isMachine(hit.type, virtual) || !virtual?.probably || line === sentence(virtualWords(virtual))) return line;
  return `Probably virtual, ${line.replace(/^Probably /, "probably ")}`;
}

function shortOf(hit: Pick<Hit, "type" | "facts">): string {
  const { maker, model } = saidOf(hit.facts);
  const { system } = hit.facts;
  // Its symbol says that it's a virtual machine, so that's only in words if there's nothing else to say.
  if (!model) return inWords(hit, true);
  // Whose it is, for sure, says more than a model that may be wrong.
  if (model.probably && maker && !maker.probably && maker.words !== model.words) return sentence(made(maker.words, kindName(hit.type ?? ""), hit.type));
  if (internal.test(model.words)) return (system && !system.probably && calledBy(system.key, hit.type)) || sentence(maybe(model));
  const runs = general.includes(hit.type) ? running(hit) : "";
  return sentence([maybe(model), runs].filter((w) => w).join(", "));
}

/** What it runs, as people say it. Empty for a product line, which goes with the type. */
function running({ type, facts }: Pick<Hit, "type" | "facts">): string {
  const { system } = saidOf(facts);
  return system ? maybe({ ...system, words: calledBy(facts.system!.key, type) ?? system.words }) : "";
}

/** Whose it is, before what it is: "Example camera". */
function made(by: string, kind: string, type?: string): string {
  if (!type || type === "specialized") return `${by} device`;
  return kind.includes(" or ") ? `${by}, ${kind}` : `${by} ${kind}`;
}

/** What a device is, in a few words: "Ubiquiti USW-Example, UniFi switch", "Windows 11", "TV or speaker, Android". Empty if nobody knows. */
export const lineOf = (hit: Pick<Hit, "type" | "facts">, /** What to call its type, if that's known better than by its usual name. */ named?: string): string => inWords(hit, false, named);

function inWords({ type, facts }: Pick<Hit, "type" | "facts">, short: boolean, named = kindName(type ?? "")): string {
  const { maker, model, line } = saidOf(facts);
  // A virtual machine is one in place of a computer. Anything else is one besides.
  const { virtual } = facts;
  const machine = isMachine(type, virtual);
  const kind = machine ? "" : type ? (line && !line.probably ? `${line.words} ${named}` : named) : "";
  const runs = running({ type, facts });
  const says = general.includes(type) && runs;
  const sameName = maker?.words === model?.words; // a board is called like the company
  const words = [];
  if (model?.probably && maker && !maker.probably && !sameName) words.push(machine ? maker.words : made(maker.words, kind, type), maybe(model), says);
  else if (model) {
    // Who made it goes with the model, unless only the model is certain.
    const by = maker && !sameName && maker.probably === model.probably ? `${maker.words} ` : "";
    // A model says more than that it has a single purpose.
    words.push(maybe({ ...model, words: by + model.words }), says || (type === "specialized" ? "" : kind));
  } else if (runs) words.push(says || oneThing.includes(facts.system!.key) ? runs : kind, runs);
  else if (maker && !maker.probably) words.push(machine ? maker.words : made(maker.words, kind, type));
  else words.push(kind, maker && maybe(maker));
  if (type && line?.probably) words.push(maybe(line));
  if (!isVirtual(virtual)) return sentence([...new Set(words.filter((w) => w))].join(", "));
  const others = [...new Set(words.filter((w): w is string => Boolean(w)))];
  if (short && others.length > 0) return sentence((machine ? others : [...others, virtual.probably ? "probably a virtual machine" : "virtual machine"]).join(", "));
  words.push(virtualWords(virtual));
  return sentence([...new Set(words.filter((w) => w))].join(", "));
}
