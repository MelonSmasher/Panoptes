import {
  WhatIfPulledResponse_Device_Fate as Fate,
  WhatIfPulledResponse_Device_Service as Service,
  WhatIfPulledResponse_Need_From as From,
  WhatIfPulledResponse_Need_Shared as Shared,
  WhatIfPulledResponse_Nobody as Nobody,
  type WhatIfPulledResponse_Device as Device,
  type WhatIfPulledResponse_Machine as Machine,
  type WhatIfPulledResponse_Machines as Machines,
  type WhatIfPulledResponse_VlanOff as VlanOff,
} from "../../../gen/panoptes/api/v1/topology_pb";
import type * as t from "./types";

// What the server says if only a VLAN is gone. What it says that this page doesn't know yet is left out.

const named = (from?: { id: string; name: string }): t.Named => ({ id: from?.id ?? "", name: from?.name ?? "" });

const fates: Partial<Record<Fate, t.InVlan["fate"]>> = { [Fate.CUT_OFF]: "cut_off", [Fate.LOSES]: "loses", [Fate.LOSES_REST_UNKNOWN]: "rest_unknown", [Fate.MAY_LOSE]: "may" };
const services: Partial<Record<Service, t.InVlan["services"][number]>> = {
  [Service.DHCP]: "dhcp", [Service.DNS]: "dns", [Service.DIRECTORY]: "directory", [Service.SIGN_IN]: "sign_in", [Service.FILES]: "files", [Service.DATABASE]: "database", [Service.WEB]: "web",
};
const sources: Partial<Record<From, t.Need["from"]>> = { [From.SCOPES]: "scopes", [From.HEARD]: "heard", [From.SIGN_INS]: "sign_ins", [From.DNS]: "dns" };
const shares: Partial<Record<Shared, NonNullable<t.Need["shared"]>>> = { [Shared.ONLY_ONE]: "only_one", [Shared.ONE_OF_TWO]: "one_of_two", [Shared.BOTH_LOST]: "both_lost", [Shared.PARTNER_UNKNOWN]: "partner_unknown" };
const nobodies: Partial<Record<Nobody, NonNullable<t.VlanOff["nobody"]>>> = { [Nobody.PROVEN]: "proven", [Nobody.SEEN]: "seen", [Nobody.KNOWS]: "unknown" };

/** A device of the answer. Without a VLAN, nothing is said of one. */
export const device = (d: Device): t.PulledDevice => {
  const fate = fates[d.fate];
  return {
    device: named(d.device), critical: d.critical, known: d.known, port: d.port, type: d.type, vlans: d.vlans,
    ...(fate && { inVlan: { fate, keeps: d.keeps, tagged: d.tagged, address: d.address, services: d.services.flatMap((s) => services[s] ?? []) } }),
  };
};

/** machine reads one of those, as for a pull. */
export function vlanOff(off: VlanOff, machine: (m: Machine) => t.PulledMachine): t.VlanOff {
  const machines = (m?: Machines): t.Machines => ({ switches: m?.switches ?? 0, accessPoints: m?.accessPoints ?? 0, list: m?.list.map(machine) ?? [] });
  return {
    vlan: off.vlan, lose: off.lose, loseRestUnknown: off.loseRestUnknown, mayLose: off.mayLose, nobody: nobodies[off.nobody], othersUnknown: off.othersUnknown, serversWithoutPlace: off.serversWithoutPlace,
    untagged: off.untagged, twoParts: off.twoParts, mayGoOnTo: off.mayGoOnTo, sites: off.sites.map(named), managed: machines(off.managed),
    servers: off.servers.flatMap(({ device: d, on, onDeviceId, needs }) =>
      d ? [{
        device: device(d), on: { id: onDeviceId, name: on },
        needs: needs.flatMap(({ from, probably, number, networks, shared }) => {
          const source = sources[from];
          return source ? [{ from: source, probably, number, networks: networks.map((n) => ({ cidr: n.cidr, number: n.number })), shared: shares[shared] }] : [];
        }),
      }] : [],
    ),
    routers: off.routers.flatMap((r) => (r.machine ? [{ machine: machine(r.machine), defaultRoute: r.defaultRoute }] : [])),
    wifi: off.wifi.map((w) => ({ name: w.name, on: machines(w.on) })),
    scopes: off.scopes.map((s) => ({ network: s.network, givenOut: s.givenOut })),
    quietPorts: { ports: off.quietPorts?.ports ?? 0, list: off.quietPorts?.list.map((q) => ({ switch: named(q.switch), port: q.port, device: named(q.device?.device), type: q.device?.type ?? "" })) ?? [] },
    otherParts: off.otherParts.map((p) => ({ switch: named(p.switch), sites: p.sites.map(named), devices: p.devices })),
  };
}
