import { addTerm, termFor } from "../search/query/build";
import type { LinkEnd, MapLink, MapNode } from "./data/types";

/** Nobody announced themselves over it. It's only where the switches have each other's addresses. */
export const workedOut = (link: MapLink): boolean => !link.sources.some((s) => s !== "forwarding");

/** What a line looks like, which has to say how sure it is. */
export function look(link: MapLink): "both" | "one" | "guess" | "old" {
  if (!link.current) return "old";
  if (workedOut(link)) return "guess";
  return link.bothEnds ? "both" : "one";
}

/** Tells links apart, also after the map was loaded again. */
export const linkKey = ({ a, b }: MapLink): string => JSON.stringify([a.node, a.port, b.node, b.port]);

/** How many devices of a VLAN are on a switch. Not set if nobody can tell, because its list was cut off. */
export function inVlan({ vlans, moreVlans }: MapNode, vlan: number): number | undefined {
  return vlans.find((v) => v.id === vlan)?.devices ?? (moreVlans > 0 ? undefined : 0);
}

/** Finds what's on one end of a link. Empty if nobody reads that machine, or the port isn't known. */
export function endQuery(end: LinkEnd, node?: MapNode): string {
  if (!node?.polled || !end.port) return "";
  const known = node.ports.find((p) => p.name === end.port)?.query;
  if (known) return known;
  // At another site, the server only says which device it is.
  const whole = node.query || (node.device ? termFor("switch", node.device.id) : "");
  return whole && addTerm(whole, termFor("switch.port", end.port));
}
