// What's at the other ends of a switch's cables, whether or not anybody reads it.

import type { Neighbor, SwitchPort } from "../data/network";

export interface OtherEnd {
  /** What it calls itself, or what's known of it. Text from the network. */
  name: string;
  /** Its port at its end. Empty if nobody says. */
  port: string;
  /** The device that it is in the inventory. */
  id?: string;
  /** An eye reads it, so its own page has its ports. */
  read: boolean;
}

/** Phones and access points say that they're switches too. Whoever is behind those is somewhere else. */
const leadsOn = ({ device, capabilities, med }: Neighbor): boolean =>
  device !== undefined || (["bridge", "router"].some((c) => capabilities.includes(c)) && !["telephone", "wlan_access_point"].some((c) => capabilities.includes(c)) && !med?.phone);

/** One can announce itself over several protocols, and not say the same in each. */
const isSame = (a: Neighbor, b: Neighbor): boolean => {
  if (a.device && b.device) return a.device.device.id === b.device.device.id;
  if (a.mac && b.mac) return a.mac === b.mac;
  // An address isn't a name with a domain.
  const [x, y] = [a, b].map(({ name }) => (/^[\d.]+$/.test(name) ? name : name.toLowerCase().split(".")[0]));
  return x !== "" && x === y;
};

/** The switches and routers that a port leads to. */
export function otherEnds({ neighbors, leadsTo }: Pick<SwitchPort, "neighbors" | "leadsTo">): OtherEnd[] {
  const groups: Neighbor[][] = [];
  for (const n of neighbors.filter(leadsOn)) {
    const known = groups.find((g) => g.some((o) => isSame(o, n)));
    if (known) known.push(n);
    else groups.push([n]);
  }
  const heard = groups.map((all): OtherEnd => {
    const [device, known] = [all.find((n) => n.device)?.device, all.find((n) => n.known)?.known];
    const said = all.find((n) => n.name)?.name;
    return { name: device?.device.name || said || known?.name || all[0]!.mac, port: device?.port || all.find((n) => n.port)?.port || "", id: device?.device.id ?? known?.id, read: device !== undefined };
  });
  // A switch can say that it's there without being heard.
  return leadsTo && !heard.some((e) => e.read) ? [{ name: leadsTo.name, port: "", id: leadsTo.id, read: true }, ...heard] : heard;
}
