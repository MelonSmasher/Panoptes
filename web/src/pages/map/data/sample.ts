import type { SwitchPort, SwitchPorts } from "../../search/data/network";
import { branches, sampleDevices } from "../../search/data/sample/devices";
import { plugIn } from "../../search/data/sample/switches";
import { sampleOff } from "./offSample";
import type { MapApi, MapLink, MapNode, MapVlan, Pick, Pulled, PulledGroup, SiteMap } from "./types";

const minute = 60_000;

/** The switches that the sample devices are plugged into, and what they're connected to. */
export function createSampleMap({ now = Date.now(), empty = false, full = false }: { now?: number; empty?: boolean; full?: boolean } = {}): MapApi {
  const devices = empty ? [] : sampleDevices(now, full);
  const plugged = empty ? { ports: new Map<string, SwitchPorts>() } : plugIn(devices, now, full);
  const ago = (ms: number) => new Date(now - ms);
  const node = (id: string, name: string, kind: MapNode["kind"], more: Partial<MapNode> = {}): MapNode => {
    const device = devices.find((d) => d.name === name);
    return {
      id, name, kind, polled: false, device: device && { id: device.id, name }, lastSeen: ago(3 * minute), stale: false, description: "",
      addresses: device ? device.bindings.slice(0, 1).map((b) => b.ip) : [], mac: "", devices: 0, query: "", ports: [], morePorts: 0, vlans: [], moreVlans: 0, ...more,
    };
  };
  const storage = { id: 20, name: "storage" };
  const link = (a: string, aPort: string, b: string, bPort: string, more: Partial<MapLink> = {}): MapLink => ({
    a: { node: a, port: aPort, members: [], bitsPerSecond: 1e9 }, b: { node: b, port: bPort, members: [], bitsPerSecond: 1e9 }, bothEnds: false, sources: ["lldp"], cables: 1, lastSeen: ago(3 * minute), current: true, ...more,
  });
  // The same ports as on the switches' own pages, so that the two never disagree.
  const read = (id: string) => plugged.ports.get(id)?.ports ?? [];
  const portOf = (id: string, name: string) => read(id).find((p) => p.attached[0]?.device.name === name)?.name ?? "";
  function polled(id: string, name: string, more: Partial<MapNode> = {}): MapNode {
    const query = `switch:${name}`;
    const names = new Map(plugged.ports.get(`dev_${id}`)?.vlans.map((v) => [v.id, v.name]));
    /** How many devices there are in each VLAN, each counted once. */
    const byVlan = (ports: SwitchPort[], within: string): MapVlan[] => {
      const all = ports.flatMap((p) => p.attached.filter((a) => a.current).flatMap((a) => (a.device.name === "tank" ? [a.vlan, storage.id] : [a.vlan])));
      return [...Map.groupBy(all, (v) => v)].map(([v, those]) => ({ id: v, name: v === storage.id ? storage.name : (names.get(v ?? 0) ?? ""), devices: those.length, query: `${within} vlan:${v}` })).sort((a, b) => a.id! - b.id!);
    };
    const used = read(`dev_${id}`).filter((p) => p.role !== "uplink" && p.attachedCount > 0);
    return node(id, name, "switch", {
      polled: true,
      device: { id: `dev_${id}`, name },
      description: "Northgate NX-48, version 7.4",
      devices: used.reduce((all, p) => all + p.attachedCount, 0),
      query,
      ports: used.map((p) => {
        const at = `${query} switch.port:${p.name}`;
        return { name: p.name, alias: p.alias, devices: p.attachedCount, query: at, vlans: byVlan([p], at), moreVlans: 0, neighbors: p.attached.filter((a) => a.device.name.startsWith("phone-")).map((a) => a.device.name) };
      }),
      vlans: byVlan(used, query),
      ...more,
    });
  }

  const office = polled("sw_office", "sw-office", { addresses: ["192.0.2.8"] });
  const dock = polled("sw_warehouse", "sw-warehouse", { addresses: ["198.51.100.8"], stale: true, lastSeen: ago(130 * minute) });
  // What a full sample has on top at the office.
  const [floors, stairs] = [12, 4].map((n) => (full ? Array.from({ length: n }, (_, i) => i + 1) : [])) as [number[], number[]];
  const maps: Record<string, SiteMap> = empty
    ? {}
    : {
        site_office: {
          site: { id: "site_office", name: "Office" },
          nodes: [
            office,
            node("sw_warehouse", "sw-warehouse", "switch", { polled: true, device: { id: "dev_sw_warehouse", name: "sw-warehouse" }, stale: true, lastSeen: ago(130 * minute), otherSite: { id: "site_warehouse", name: "Warehouse" } }),
            node("gw", "gw-office", "router"),
            node("ap1", "ap-lobby", "access_point"),
            node("ap2", "ap-east", "access_point"),
            node("ap3", "ap-west", "access_point"),
            node("lab", "sw-lab", "switch", { description: "Northgate NX-24, version 7.4", addresses: ["192.0.2.9"] }),
            node("eye", "eye-office", "eye"),
            ...floors.map((n) => node(`floor${n}`, `ap-floor-${n}`, "access_point")),
            ...stairs.map((n) => node(`stairs${n}`, `sw-stairs-${n}`, "switch", { description: "Northgate NX-24, version 7.4" })),
          ],
          links: [
            link("sw_office", "Te1/1/1", "sw_warehouse", "Te1/1/2", { bothEnds: true, stpState: "forwarding", a: { node: "sw_office", port: "Te1/1/1", members: [], bitsPerSecond: 1e10 } }),
            link("sw_office", "lag1", "gw", "eth1", { cables: 2, sources: ["lldp", "forwarding"], a: { node: "sw_office", port: "lag1", members: ["Gi1/0/43", "Gi1/0/44"], bitsPerSecond: 1e9 } }),
            link("sw_office", portOf("dev_sw_office", "ap-lobby"), "ap1", "eth0"),
            link("sw_office", portOf("dev_sw_office", "ap-east"), "ap2", "eth0"),
            link("lab", "3", "ap3", "eth0", { sources: ["lldp"], current: false, lastSeen: ago(26 * 60 * minute) }),
            link("sw_office", "Gi1/0/46", "lab", "24", { bothEnds: true, stpState: "blocked", blockedBy: "sw_office" }),
            link("sw_office", portOf("dev_sw_office", "ap-west"), "ap3", "", { sources: ["forwarding"], bothEnds: true }),
            link("sw_office", "Gi1/0/47", "eye", "eth0"),
            ...floors.map((n) => link("sw_office", portOf("dev_sw_office", `ap-floor-${n}`), `floor${n}`, "eth0")),
            ...stairs.map((n) => link("sw_office", `Gi2/0/${44 + n}`, `stairs${n}`, "24", { bothEnds: n < 4 })),
          ],
          vlans: office.vlans.map((v) => ({ ...v, query: `site:Office vlan:${v.id}` })),
          moreNodes: 0,
          moreLinks: 0,
          moreVlans: 0,
        },
        site_warehouse: {
          site: { id: "site_warehouse", name: "Warehouse" },
          nodes: [
            dock,
            node("sw_office", "sw-office", "switch", { polled: true, device: { id: "dev_sw_office", name: "sw-office" }, otherSite: { id: "site_office", name: "Office" } }),
            node("ap4", "ap-dock", "access_point"),
            node("ap5", "ap-mezzanine", "access_point"),
          ],
          links: [
            link("sw_warehouse", "Te1/1/2", "sw_office", "Te1/1/1", { bothEnds: true }),
            link("sw_warehouse", portOf("dev_sw_warehouse", "ap-dock"), "ap4", "eth0"),
            link("sw_warehouse", portOf("dev_sw_warehouse", "ap-mezzanine"), "ap5", "eth0"),
          ],
          vlans: dock.vlans.map((v) => ({ ...v, query: `site:Warehouse vlan:${v.id}` })),
          moreNodes: 0,
          moreLinks: 0,
          moreVlans: 0,
        },
      };

  /** Leaves something out, and sees who's still connected with the router. As on the server, that takes the cables of every site. */
  function pull(pick: Pick): Pulled {
    if (pick.vlan !== undefined) return off(pick, pick.vlan);
    const nodes = new Map(Object.values(maps).flatMap((m) => m.nodes).map((n) => [n.id, n]));
    for (const m of Object.values(maps)) for (const n of m.nodes) if (n.polled && !n.otherSite) nodes.set(n.id, n);
    const picked = "deviceId" in pick ? [...nodes.values()].find((n) => n.device?.id === pick.deviceId)?.id : pick.node;
    if (!picked || !nodes.has(picked)) throw new Error("that isn't on the map any more");
    const other = "deviceId" in pick ? undefined : pick.other;
    const links = [...new Map(Object.values(maps).flatMap((m) => m.links).filter((l) => l.current).map((l) => [[l.a.node, l.b.node].sort().join(), l])).values()];
    const ends = (l: MapLink) => [[l.a, l.b], [l.b, l.a]] as const;
    const at = (l: MapLink) => ends(l).find(([a, b]) => a.node === picked && (other ? b.node === other.node : a.port === pick.port || a.members.includes(pick.port ?? "")))?.[0];
    const lag = pick.port ? links.map(at).find((end) => end && end.members.length > 0) : undefined;
    const left = lag && pick.port !== lag.port ? lag.members.length - 1 : 0;
    const whole = !pick.port && !other;
    const pickedLink = !whole ? links.find((l) => at(l)) : undefined;
    const stpBlocked = pickedLink?.stpState === "blocked";
    const reach = (cables: MapLink[], from: string[]) => {
      const found = new Set(from);
      for (const id of found) for (const l of cables) for (const [a, b] of ends(l)) if (a.node === id) found.add(b.node);
      return found;
    };
    const reached = reach(links.filter((l) => (whole ? l.a.node !== picked && l.b.node !== picked : left > 0 || !at(l))), whole && picked === "gw" ? [] : ["gw"]);
    // Whoever is only reached over a cable that spanning tree blocks has another way, which isn't on the map.
    const before = reach(links.filter((l) => l.stpState !== "blocked"), ["gw"]);
    const groups = new Map<string, PulledGroup>();
    for (const sw of [office, dock]) {
      for (const p of read(sw.device!.id).filter((p) => p.role !== "uplink")) {
        const behind = links.flatMap(ends).find(([a]) => a.node === sw.id && a.port === p.name)?.[1].node;
        const own = nodes.get(behind ?? "")?.name;
        const gone = !reached.has(behind ?? sw.id) || (sw.id === picked && p.name === pick.port && !behind);
        const here = new Map(p.attached.filter((a) => a.current && a.device.name !== own && a.device.name !== "gw-office").map((a) => [a.device.id, a.device]));
        // The machine that an eye runs on isn't counted.
        if (!gone || here.size === 0 || nodes.get(behind ?? "")?.kind === "eye") continue;
        const key = `${sw.id} ${own ?? ""}`;
        const group = groups.get(key) ?? { node: sw.id, name: sw.name, through: own ?? "", devices: 0, list: [], more: 0, query: "", ports: [], kinds: [], vlans: [], device: (own ? nodes.get(behind ?? "") : sw)?.device?.id ?? "", throughNode: own ? behind! : "", portsOf: sw.device!.id, may: false };
        group.devices += here.size;
        group.ports.push(p.name);
        for (const device of here.values()) {
          const known = devices.find((d) => d.id === device.id);
          group.list.push({ device, critical: known?.edits.tags.includes("critical") ?? false, known: known?.edits.known ?? false, port: p.name, type: known?.kind.type ?? "", vlans: p.untagged });
        }
        group.list.sort((a, b) => Number(b.critical) - Number(a.critical) || Number(b.known) - Number(a.known) || a.device.name.localeCompare(b.device.name));
        group.kinds = [...Map.groupBy(group.list, (d) => d.type)].map(([type, of]) => ({ type, devices: of.length })).sort((a, b) => Number(a.type === "") - Number(b.type === "") || b.devices - a.devices);
        group.vlans = [...new Set(group.list.flatMap((d) => d.vlans))].sort((a, b) => a - b);
        group.query = group.ports.length === 1 ? `switch:${sw.name} switch.port:${p.name}` : "";
        groups.set(key, group);
      }
    }
    const list = [...groups.values()].sort((a, b) => b.devices - a.devices);
    const lost = list.reduce((n, g) => n + g.devices, 0);
    const cut = [...nodes.values()].filter((n) => n.kind !== "eye" && (!reached.has(n.id) || (whole && n.id === picked)));
    const eyes = [
      { name: "eye-office", on: "eye", networks: ["192.0.2.0/24"], switches: ["sw-office"] },
      { name: "eye-warehouse", on: "sw_warehouse", networks: ["198.51.100.0/24"], switches: ["sw-warehouse"] },
    ];
    // Where something is that nobody reads.
    const socketOf = (n: MapNode) => {
      const [end] = n.polled ? [] : links.flatMap(ends).filter(([a, b]) => b.node === n.id && nodes.get(a.node)?.polled).map(([a]) => a);
      const on = nodes.get(end?.node ?? "");
      return { port: end?.port ?? "", on: on?.name ?? "", onDevice: on?.device?.id ?? "", vlans: read(on?.device?.id ?? "").find((p) => p.name === end?.port)?.untagged ?? [] };
    };
    return {
      devices: lost, groups: list, critical: list.flatMap((g) => g.list).filter((d) => d.critical).length,
      atLeast: cut.some((n) => n.stale || (!n.polled && n.kind === "switch")),
      gateways: [{ name: "gw-office", address: "192.0.2.1", node: "gw", port: "", networks: ["192.0.2.0/24", "198.51.100.0/24"], lostBy: lost, onlyFor: whole && picked === "gw" ? ["192.0.2.0/24", "198.51.100.0/24"] : [], virtual: false, onlySaysSo: false, measured: true, guessedFor: [], pulled: whole && picked === "gw" }],
      behind: cut.map((n) => ({
        node: n.id, name: n.name, kind: n.kind, read: n.polled, stale: n.stale, lastSeen: n.lastSeen, picked: whole && n.id === picked, critical: false, wayUnknown: !(whole && n.id === picked) && !before.has(n.id), device: n.device?.id ?? "", ...socketOf(n),
        devices: list.filter((g) => (g.node === n.id && n.polled) || g.through === n.name).reduce((sum, g) => sum + g.devices, 0),
      })),
      anotherWay: 0, maybeAnotherWay: 0, ways: [], missingVlans: [], vlansUnknown: 0, quiet: 0, onlyRouterKnows: 0, goesBy: [], anotherGateway: 0, alsoOnAnotherSwitch: 0, alsoElsewhere: 0, stillHasRouter: 0, unknown: [], apart: [],
      eyes: eyes.filter((e) => !reached.has(e.on)).map(({ name, networks, switches }) => ({ name, unknown: false, networks, switches })),
      lag: lag && { cables: lag.members.length, up: lag.members.length, left }, stack: full && whole && picked === "sw_office" ? 2 : 0, down: false, stpBlocked,
    };
  }

  /** Only a VLAN is gone, on a port or everywhere. */
  function off(pick: Pick, vlan: number): Pulled {
    const its = [{ node: office, map: maps["site_office"] }, { node: dock, map: maps["site_warehouse"] }];
    const switches = its.flatMap(({ node, map }) => (map ? [{ node, site: map.site, ports: read(node.device!.id) }] : []));
    const on = "deviceId" in pick ? switches.find((s) => s.node.device?.id === pick.deviceId)?.node.id : pick.node;
    return sampleOff({ vlan, port: pick.port && on ? { on, name: pick.port } : undefined, switches, devices });
  }

  return {
    pull: async (pick) => pull(pick),
    sites: async () =>
      empty
        ? []
        : [
            { id: "site_lab", name: "Lab", polled: 0, devices: 0 },
            { id: "site_office", name: "Office", polled: 1, devices: office.devices },
            { id: "site_warehouse", name: "Warehouse", polled: 1, devices: dock.devices },
            ...(full ? branches.map(({ site }) => ({ ...site, polled: 0, devices: 0 })) : []),
          ],
    map: async (id) => structuredClone(maps[id] ?? { site: { id, name: "Lab" }, nodes: [], links: [], vlans: [], moreNodes: 0, moreLinks: 0, moreVlans: 0 }),
  };
}
