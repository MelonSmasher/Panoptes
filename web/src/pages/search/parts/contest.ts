import { called, list } from "../../../parts/words";
import type { Named } from "../data/types";

/** An address that several routers share, so that one can stand in for another. No device has it. */
export interface VirtualGateway {
  /** vrrp, hsrp or glbp. */
  protocol: string;
  group: number;
  mac: string;
}

/** Who else uses an address that somebody has already. */
export interface Contest {
  /** Devices. The router can be one of them. */
  others: Named[];
  gateways: VirtualGateway[];
  /** The switch or router that Panoptes reads, if it's that one's own address. */
  polled?: Named;
  /** Other addresses that the same two devices share. */
  also?: string[];
}

export const gatewayName = ({ protocol, group }: VirtualGateway): string => `${protocol.toUpperCase()} group ${group}`;

/**
 * Whether it's the address of a network's way out. That's the worst that can happen to an address:
 * whoever has it gets what everybody there sends.
 */
export const isRouters = ({ gateways, polled }: Contest): boolean => gateways.length > 0 || polled !== undefined;

export const interception = "If that's no mistake, somebody may be reading everybody's traffic";

/** What it mostly means if two devices share several addresses, and what else it can mean. */
export const twoCards = "That's mostly one machine with two network cards, but somebody who answers for both looks the same";

/** Some addresses, as a phrase. */
export const few = (ips: string[]): string => list(ips.length > 3 ? [...ips.slice(0, 2), `${ips.length - 2} more`] : ips);

/** A sentence about an address, in pieces, so that a page can make links of the devices in it. */
export type Piece = string | Named;

const between = (all: Named[]): Piece[] => all.flatMap((one, i) => (i === 0 ? [one] : [i === all.length - 1 ? " and " : ", ", one]));

/** What goes on at the address, with the address as who it's about. */
export function contestOf(about: Named | undefined, contest: Contest): Piece[] {
  const { others, gateways, polled, also = [] } = contest;
  const users = [...(about ? [about] : []), ...others].filter((one, i, all) => one.id !== polled?.id && all.findIndex((o) => o.id === one.id) === i);
  if (!isRouters(contest)) {
    const cards = also.length > 0 ? [`. They share ${few(also)} too. ${twoCards}`] : [];
    return [`Is used by ${users.length === 2 ? "two" : users.length} devices: `, ...between(users), ...cards];
  }
  const names = list(gateways.map(gatewayName));
  const virtual = gateways.length > 1 ? `${gateways.length === 2 ? "two" : gateways.length} virtual gateways, ${names}` : `a virtual gateway, ${names}`;
  const whose: Piece[] = polled ? ["Is the address of ", polled, ", a switch or router", ...(gateways.length > 0 ? [`, and of ${virtual}`] : [])] : [`Is the address of ${virtual}`];
  const taken: Piece[] = users.length > 0 ? [", and ", ...between(users), users.length > 1 ? " use it too" : " uses it too"] : [];
  return [...whose, ...taken, `. ${interception}`];
}

/** The same as plain text. */
export const contestWords = (about: Named | undefined, contest: Contest): string => contestOf(about, contest).map((p) => (typeof p === "string" ? p : called(p))).join("");
