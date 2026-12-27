import type { Attached, SwitchPort } from "../../search/data/network";
import type { Device } from "../../search/data/types";
import type { InVlan, Machines, MapNode, Named, Need, Pulled, PulledDevice, PulledGroup, PulledMachine, VlanOff, VlanServer } from "./types";

interface Asked {
  vlan: number;
  /** Set if it's only about this port. */
  port?: { on: string; name: string };
  /** The switches that have it, each with its site and its ports. */
  switches: { node: MapNode; site: Named; ports: SwitchPort[] }[];
  devices: Device[];
}

const nothing: Pulled = {
  devices: 0, atLeast: false, critical: 0, groups: [], gateways: [], behind: [], anotherWay: 0, maybeAnotherWay: 0, ways: [], missingVlans: [], vlansUnknown: 0, quiet: 0, onlyRouterKnows: 0, goesBy: [],
  anotherGateway: 0, alsoOnAnotherSwitch: 0, alsoElsewhere: 0, stillHasRouter: 0, unknown: [], eyes: [], stack: 0, down: false, apart: [],
};
const nobody: Machines = { switches: 0, accessPoints: 0, list: [] };

/** What the made-up servers are to others. */
const needed: Record<string, { services: InVlan["services"]; keeps: number[]; needs: Need[] }> = {
  tank: { services: ["files"], keeps: [20], needs: [{ from: "dns", probably: false, number: 0, networks: [] }] },
  "gw-office": {
    services: [], keeps: [30, 50],
    needs: [
      { from: "scopes", probably: false, number: 6, shared: "only_one", networks: [{ cidr: "198.51.100.0/28", number: 11 }, { cidr: "203.0.113.0/25", number: 64 }] },
      { from: "sign_ins", probably: true, number: 38, networks: [] },
    ],
  },
};

/** Who's in a VLAN of the sample, and what hangs on it. The switches between them are left out: there's one way everywhere. */
export function sampleOff({ vlan, port, switches, devices }: Asked): Pulled {
  const known = new Map(devices.map((d) => [d.id, d]));
  const isIn = (a: Attached) => a.current && a.vlan === vlan;
  const servers: VlanServer[] = [];
  const groups: PulledGroup[] = [];
  const machine = (node: MapNode, more: Partial<PulledMachine> = {}): PulledMachine => ({
    node: node.id, name: node.name, kind: node.kind, read: node.polled, stale: node.stale, devices: node.devices, picked: false, critical: false, device: node.device?.id ?? "", port: "", on: "", onDevice: "", vlans: [], address: node.addresses[0], ...more,
  });
  const points: PulledMachine[] = [];
  for (const { node, ports } of switches) {
    const list: PulledDevice[] = [];
    const its = ports.filter((p) => p.role !== "uplink" && (!port || (port.on === node.id && p.name === port.name)));
    for (const p of its) {
      for (const a of new Map(p.attached.filter(isIn).map((a) => [a.device.id, a])).values()) {
        const device = known.get(a.device.id);
        const extra = needed[a.device.name];
        const one: PulledDevice = {
          device: a.device, critical: device?.edits.tags.includes("critical") ?? false, known: device?.edits.known ?? false, port: p.name, type: device?.kind.type ?? "", vlans: [vlan],
          inVlan: { fate: extra ? "loses" : "cut_off", keeps: extra?.keeps.filter((v) => v !== vlan) ?? [], tagged: !p.untagged.includes(vlan), address: device?.bindings.find((b) => !b.to)?.ip ?? "", services: extra?.services ?? [] },
        };
        if (one.type === "WAP") points.push(machine(node, { node: a.device.id, name: a.device.name, kind: "access_point", read: false, devices: 0, device: a.device.id, port: p.name, on: node.name, onDevice: node.device?.id ?? "", vlans: [vlan, 99], address: one.inVlan!.address }));
        else if (extra) servers.push({ device: one, on: node.device ?? { id: "", name: node.name }, needs: extra.needs });
        else list.push(one);
      }
    }
    if (list.length === 0) continue;
    list.sort((a, b) => Number(b.critical) - Number(a.critical) || a.device.name.localeCompare(b.device.name));
    groups.push({
      node: node.id, name: node.name, through: "", throughNode: "", portsOf: node.device?.id ?? "", devices: list.length, list, more: 0, query: "", ports: its.filter((p) => p.attached.some(isIn)).map((p) => p.name), vlans: [vlan], device: node.device?.id ?? "", may: false, lose: 0,
      kinds: [...Map.groupBy(list, (d) => d.type)].map(([type, of]) => ({ type, devices: of.length })).sort((a, b) => Number(a.type === "") - Number(b.type === "") || b.devices - a.devices),
    });
  }
  const cut = groups.reduce((n, g) => n + g.devices, 0);
  const having = switches.filter(({ ports }) => ports.some((p) => p.untagged.includes(vlan) || p.tagged.includes(vlan) || p.attached.some(isIn)));
  const all = having.length > 0 ? having : switches;
  const link = vlan > 4000;
  const off: VlanOff = {
    vlan, lose: servers.length, loseRestUnknown: 0, mayLose: 0, nobody: cut + servers.length > 0 ? undefined : "seen", servers: servers.sort((a, b) => Number(b.device.critical) - Number(a.device.critical)),
    othersUnknown: cut + servers.length > 0, serversWithoutPlace: servers.length > 0 ? ["dhcp-02"] : [],
    routers: link && !port ? all.map(({ node }, i) => ({ machine: machine(node, { port: "Te1/1/1", on: node.name, onDevice: node.device?.id ?? "", kind: "router" }), defaultRoute: i > 0 })) : [],
    managed: { switches: 0, accessPoints: points.length, list: port ? [] : points }, wifi: points.length > 0 ? [{ name: vlan === 50 ? "Guests" : "Staff", on: { ...nobody, accessPoints: points.length, list: points } }] : [],
    scopes: [], quietPorts: { ports: 0, list: [] }, sites: port ? [] : all.map((s) => s.site), otherParts: [], mayGoOnTo: port || link ? [] : ["sw-lab"], untagged: port !== undefined && switches.some(({ node, ports }) => node.id === port.on && ports.some((p) => p.name === port.name && p.untagged.includes(vlan))), twoParts: false,
  };
  if (port) off.managed = nobody;
  return {
    ...nothing, devices: cut, critical: groups.flatMap((g) => g.list).filter((d) => d.critical).length, groups, off,
    eyes: vlan === 10 && !port ? [{ name: "eye-office", unknown: false, networks: [], switches: ["sw-office"] }] : [],
  };
}
