// Nobody repairs hundreds of vulnerabilities. They install one update, so that's what a list of them goes by.

import { list } from "../../../parts/words";
import type { Update, Vulnerability, VulnerableService } from "../data/vulnerabilities";

/** Some software on a device, with those of its vulnerabilities that are listed there, the worst first. */
export interface Software {
  product: string;
  version: string;
  /** None if it's what the device runs itself. */
  ports: number[];
  /** What the server says about updating it. Not set if it doesn't say anything. */
  update?: Update;
  vulnerabilities: Vulnerability[];
  /** What all of it is, if several pieces come with the firmware and are one thing to update. */
  parts?: string[];
}

const written = ({ product, version }: Pick<Software, "product" | "version">) => `${product || "The software"} ${version}`.trim();

/** Those that only a new firmware updates, unless attackers use one of them: that stays by itself. */
const quiet = ({ update }: Software) => update?.firmware === "yes" && update.exploited === 0;

/**
 * Puts them under the software that has them, on the services that count. One that's in two pieces of software is under both, unless both come
 * with the firmware.
 */
export function bySoftware(found: Vulnerability[], counts: (match: VulnerableService) => boolean, updates: Update[] = []): Software[] {
  const all: Software[] = updates.map((update) => ({ product: update.product, version: update.version, ports: update.ports, update, vulnerabilities: [] }));
  const inFirmware = all.filter(quiet);
  let together: Software | undefined;
  if (inFirmware.length > 1) {
    const ports = [...new Set(inFirmware.flatMap((s) => s.ports))].sort((a, b) => a - b);
    together = { product: "", version: "", ports, update: { ...inFirmware[0]!.update!, ports }, vulnerabilities: [], parts: [...new Set(inFirmware.map(written))] };
  }
  function softwareOf({ system, product, version, port }: VulnerableService): Software {
    const same = all.filter((s) => s.version === version && Boolean(system) === (s.ports.length === 0));
    // A service can write its name in another way than the update has it. The port says that it's the same.
    const here = same.filter((s) => s.update && (system || s.ports.includes(port)));
    const known = here.find((s) => s.product === product) ?? here[0] ?? same.find((s) => s.product === product && !s.update);
    if (known) {
      if (!system && !known.ports.includes(port)) known.ports = [...known.ports, port].sort((a, b) => a - b);
      return known;
    }
    const other: Software = { product, version, ports: system ? [] : [port], vulnerabilities: [] };
    all.push(other);
    return other;
  }
  for (const vulnerability of found) {
    for (const match of vulnerability.matches.filter(counts)) {
      const software = softwareOf(match);
      const { vulnerabilities } = together && quiet(software) ? together : software;
      if (vulnerabilities.at(-1) !== vulnerability) vulnerabilities.push(vulnerability);
    }
  }
  if (!together) return all;
  const has = together.vulnerabilities;
  Object.assign(together.update!, { vulnerabilities: has.length, critical: has.filter((v) => v.severity === "critical").length });
  return all.flatMap((s) => (s === inFirmware[0] ? together : quiet(s) ? [] : s));
}

/** As many of its names as a heading has room for. */
const mostNames = 3;

/** What to do about it, or only what it is if nobody knows. */
export function titleOf({ product, version, update, parts }: Pick<Software, "product" | "version" | "update" | "parts">): string {
  if (parts) {
    const names = parts.length > mostNames ? [...parts.slice(0, mostNames - 1), `${parts.length - mostNames + 1} more`] : parts;
    return `${list(names)} ${parts.length > 1 ? "come" : "comes"} with its firmware`;
  }
  const software = written({ product, version });
  if (!update) return software;
  const { atLeast, from, firmware } = update;
  if (firmware === "yes") return `${software} comes with its firmware`;
  if (firmware === "maybe" && !from) return atLeast ? `Update its firmware, or ${software} to ${update.later ? "a version after " : ""}${atLeast}` : `${software} comes with its firmware, or has its own update`;
  if (from) return atLeast ? `Update ${software} to ${from.name} ${atLeast} from ${from.distribution}` : `Install ${from.distribution}'s updates for ${from.name}`;
  if (!atLeast) return `No version that repairs ${software} is known`;
  return `Update ${software} to ${update.later ? "a version after " : ""}${atLeast}`;
}

const many = (n: number) => (n === 1 ? "one" : n.toLocaleString("en"));

/** How many vulnerabilities the update ends, and how bad they are. several says that it's more than one piece of software. */
export function whatItEnds({ atLeast, vulnerabilities: all, critical, exploited, unrepaired }: Update, listed: Vulnerability[], several = false): string {
  const both = listed.filter((v) => v.exploited && v.severity === "critical").length;
  const kinds: [n: number, what: string][] = critical === exploited && both === critical ? [[critical, "critical and exploited"]] : [[critical, "critical"], [exploited, "exploited"]];
  const bad = kinds.filter(([n]) => n > 0);
  const how =
    all === 1
      ? bad.length > 0 && `, which is ${bad.map(([, what]) => what).join(" and ")}`
      : bad.length > 0 && `, ${bad.map(([n, what], i) => `${n === all ? "all" : many(n)}${i === 0 ? " of them" : ""} ${what}`).join(" and ")}`;
  const number = all.toLocaleString("en");
  if (!atLeast) return `${several ? "They have" : "It has"} ${many(all)}${how || ""}.`;
  if (unrepaired > 0) return `Ends ${(all - unrepaired).toLocaleString("en")} of ${number}${how || ""}. No repair is known for the other ${many(unrepaired)}.`;
  return `Ends ${all === 1 ? "the only one" : number}${how || ""}.`;
}

/** What speaks against every one of them, to say it once. */
export function caveatsOfAll(vulnerabilities: Vulnerability[], counts: (match: VulnerableService) => boolean): string[] {
  const each = vulnerabilities.map((v) => new Set(v.matches.filter(counts).flatMap((m) => m.caveats)));
  return [...(each[0] ?? [])].filter((caveat) => each.every((all) => all.has(caveat)));
}
