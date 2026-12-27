import { sampleSignIns } from "../../../../api/whoseSample";
import type { Brief, Connected, ConnectedDevice, Location, PluggedIn, SwitchPort, SwitchPorts } from "../network";
import type { Named } from "../types";
import { says, type SampleDevice } from "./devices";

const signIns = sampleSignIns();
const minute = 60_000;
const day = 24 * 60 * minute;

const plans = [
  { id: "dev_sw_office", name: "sw-office", site: "Office", ip: "192.0.2.8", ports: 48, vlan: 10, vlanName: "clients", other: 1 },
  { id: "dev_sw_warehouse", name: "sw-warehouse", site: "Warehouse", ip: "198.51.100.8", ports: 24, vlan: 30, vlanName: "warehouse", other: 0 },
];

const uplink = (ports: number) => `Te1/1/${ports > 24 ? 1 : 2}`;

/** Has a device go to another access point and back, a few times today, and once last week. */
function roam(guest: SampleDevice, other: SampleDevice, now: number) {
  const here = guest.locations[0]!;
  const there = other.locations[0]!;
  const [a, b] = [{ id: other.id, name: other.name! }, here.behind!.device];
  const times = [4, 11, 26, 47, 58, 9 * 24 * 60].map((minutes) => guest.lastSeen.getTime() - minutes * minute).filter((at) => at > guest.firstSeen.getTime());
  const moves = times.map((at, i) => ({
    kind: "moved" as const,
    at: new Date(at),
    move: { from: i % 2 ? here.at : there.at, fromVlan: 50, to: i % 2 ? there.at : here.at, toVlan: 50, roamed: true, fromPoint: i % 2 ? b : a, toPoint: i % 2 ? a : b },
  }));
  if (moves.length === 0) return;
  here.from = moves[0]!.at;
  if (now - here.from.getTime() < 7 * day) {
    guest.locations.push({ ...here, at: there.at, from: moves[1]?.at ?? guest.firstSeen, to: here.from, lastSeen: here.from, current: false, behind: undefined, neighbors: [] });
  }
  guest.timeline = [...guest.timeline, ...moves].sort((x, y) => y.at.getTime() - x.at.getTime());
}

/** What a list says about one of them. */
function briefOf({ id, kind, facts, macs }: SampleDevice): Brief {
  const whose = signIns[id]?.whose;
  return { type: kind?.type ?? "", maker: facts.maker?.value || macs[0]?.vendor || "", makerProbable: facts.maker?.probably, person: whose?.person ?? "", personFullName: whose?.personFullName };
}

/** Who's connected through an access point of the sample. */
export function connectedTo(ap: SampleDevice, devices: SampleDevice[], ports: Map<string, SwitchPorts>, now: number): Connected {
  const place = ap.locations.find((l) => !l.to);
  if (!place) return { places: [], now: [], nowCount: 0, lately: [], latelyCount: 0 };
  const seen = (d: SampleDevice, l: Location): ConnectedDevice => ({ device: { id: d.id, name: d.name ?? d.bindings[0]?.ip ?? "" }, about: briefOf(d), mac: l.mac, vlan: l.vlan, vlanName: l.vlanName, at: l.at, onRadio: false, wifiNames: l.wifiNames, learnedWifiNames: l.learnedWifiNames, since: l.from, lastSeen: l.lastSeen });
  const here = devices.flatMap((d) => d.locations.filter((l) => !l.to && l.current && l.behind?.device.id === ap.id).map((l) => seen(d, l))).sort((a, b) => b.since.getTime() - a.since.getTime());
  const left = devices
    .flatMap((d) =>
      d.locations.filter((l) => d !== ap && l.to && l.at.device.id === place.at.device.id && l.at.port === place.at.port).map((l) => {
        const is = d.locations.find((x) => !x.to && x.current);
        return { ...seen(d, l), nowAt: is?.at, nowBehind: is?.behind };
      }),
    )
    .filter((d) => now - d.lastSeen.getTime() < 7 * day)
    .sort((a, b) => b.lastSeen.getTime() - a.lastSeen.getTime());
  return { places: [{ at: place.at, read: ports.get(place.at.device.id)?.hostsRead, own: false, others: [] }], now: here, nowCount: here.length, lately: left, latelyCount: left.length };
}

/** As the server works it out, for a port with one neighbor at most. */
export function pluggedInOf({ neighbors: [n], leadsTo, role, attached, attachedCount }: SwitchPort): PluggedIn | undefined {
  const read = n?.device?.device ?? leadsTo;
  const announced = n?.name && n.capabilities.some((c) => ["bridge", "router", "telephone", "wlan_access_point"].includes(c)) ? { id: "", name: n.name } : undefined;
  const device = read ?? n?.known ?? announced;
  if (!device) return undefined;
  const itself = attached.some((a) => a.current && (a.device.id ? a.device.id === device.id : a.mac === n?.mac));
  return { device, read: read !== undefined, behind: role === "uplink" ? 0 : attachedCount - Number(itself) };
}

/**
 * Plugs the sample devices into two switches. The switches have pages, but no search finds them, so
 * that they don't change what the rest of the sample counts.
 */
export function plugIn(devices: SampleDevice[], now: number, full = false): { switches: SampleDevice[]; ports: Map<string, SwitchPorts> } {
  const ago = (ms: number) => new Date(now - ms);
  const ports = new Map<string, SwitchPorts>();
  const ref = ({ id, name }: Named): Named => ({ id, name });
  // In a full sample, the first one is a stack of two.
  const switches = plans.map((p, i) => ({ ...p, ports: full && i === 0 ? 96 : p.ports })).map((plan): SampleDevice => {
    // The one on the bench hangs off a small switch that nobody reads.
    const hosts = devices.filter((d) => d.site?.name === plan.site && d.name !== "bench-pi" && d.macs[0] && !d.macs[0].randomized && d.lastSeen.getTime() > now - 30 * day);
    const port = (name: string, more: Partial<SwitchPort> = {}): SwitchPort => ({
      name,
      description: "",
      alias: "",
      physical: true,
      lag: "",
      admin: "up",
      status: "down",
      bitsPerSecond: 0,
      pvid: plan.vlan,
      tagged: [],
      untagged: [plan.vlan],
      role: "edge",
      roleReason: "",
      neighbors: [],
      attached: [],
      attachedCount: 0,
      ...more,
    });
    const other = plans[plan.other]!;
    // They only show up behind the first access point, however many there are.
    const guests = devices.filter((d) => d.site?.name === plan.site && d.macs[0]?.randomized && d.status === "active");
    const [lobby, east] = hosts.filter((h) => h.name?.startsWith("ap-"));
    const all = Array.from({ length: plan.ports }, (_, i): SwitchPort => {
      const name = `Gi${1 + Math.floor(i / 48)}/0/${1 + (i % 48)}`;
      // The router has two cables that work as one, further to the right.
      const router = plan.ports > 24 ? hosts.findIndex((h) => h.name?.startsWith("gw-")) : -1;
      const host = i === 42 && router >= 0 ? hosts[router] : i === router ? undefined : hosts[i];
      if (i === 43 && router >= 0) return port(name, { status: "up", bitsPerSecond: 1e9, lag: "lag1" });
      // These two lead to a switch and an eye, as the map says too.
      const cable = plan.ports > 24 ? { 45: ["sw-lab", "bridge", "24"], 46: ["eye-office", "station", "eth0"] }[i] : undefined;
      if (cable) {
        return port(name, {
          status: "up",
          bitsPerSecond: 1e9,
          ...(i === 45 ? { role: "uplink", roleReason: "neighbor", spanningTree: { state: "blocking", since: ago(4 * day), rootPort: false } } : {}),
          neighbors: [{ protocol: "lldp", name: cable[0]!, description: "", capabilities: [cable[1]!], port: cable[2]!, mac: "", ips: [], device: undefined }],
        });
      }
      // A telephone in the hall, in a network that no eye looks at.
      const hall = { maker: "Meridian", model: "M9 Conference", hardware: "2", firmware: "2.1.0", software: "5.9.2", serial: "MRD9-0007-0031", asset: "IT-1907" };
      if (plan.ports > 24 && i === 44) return port(name, { status: "up", bitsPerSecond: 1e8, neighbors: [{ protocol: "lldp", name: "hall", description: "", capabilities: ["telephone"], port: "", mac: "", ips: [], device: undefined, med: hall }] });
      // The last ones of the stack lead to other switches.
      if (!host || i >= 92) return port(name, i % 7 === 6 ? { admin: "down", alias: "not patched" } : {});
      const mac = host.macs[0]!.mac;
      const current = host.status !== "stale" && !host.remembered;
      const at = { device: { id: plan.id, name: plan.name }, port: name };
      const phone = host.name?.startsWith("ap-") ? ["bridge", "wlan_access_point"] : host.name?.startsWith("phone-") ? ["bridge", "telephone"] : undefined;
      // Desk phones also say what they are, and that's how anybody knows their serial numbers.
      const med = host.name?.startsWith("phone-") ? { itsOwn: true, maker: "Meridian", model: "M7", hardware: "3", firmware: "2.1.0", software: "5.9.2", serial: `MRD7-0042-${1187 + i}`, asset: `IT-${2040 + i}` } : undefined;
      const told = (value: string) => ({ value, several: [], probably: false, readAt: host.lastSeen, from: "itself" as const, reasons: [] });
      if (med) Object.assign(host.facts, { maker: told(med.maker), model: told(med.model), firmware: told(med.software), serial: told(med.serial), asset: told(med.asset) });
      // This laptop is on a dock, which has the address that the switch sees.
      const dock = { itsOwn: false, maker: "Corvid", model: "Dock 14", hardware: "", firmware: "1.0.4", software: "", serial: "CD14-0098-2210", asset: "" };
      const onDock = host.name === "ws-larch" ? [{ protocol: "lldp", name: "", description: "", capabilities: [], port: "", mac, ips: [], device: undefined, known: { id: host.id, name: host.name }, med: dock }] : [];
      const neighbors = phone ? [{ protocol: "lldp", name: host.name!, description: "", capabilities: phone, port: "eth0", mac, ips: [], device: undefined, known: { id: host.id, name: host.name! }, med }] : onDock;
      // The scale in the hall is so old that it only takes turns with the switch, and the telephones are on 100 Mbit/s.
      const runs = i === 4 ? ({ bitsPerSecond: 1e7, duplex: "half" } as const) : host.name?.startsWith("phone-") ? ({ bitsPerSecond: 1e8, duplex: "full" } as const) : ({ bitsPerSecond: 1e9, duplex: "full" } as const);
      const written = host.name === "tank" ? "storage rack" : i % 3 === 1 ? `Room ${1 + (i % 4)}.${10 + i}, jack ${i % 2 ? "A" : "B"}` : "";
      // Access points and telephones get their power from the switch.
      const power = phone && current ? { state: "delivering", class: med ? 2 : 4, milliwatts: med ? 3100 + i * 100 : 11_400 } : undefined;
      const here: Location = { ...(current ? runs : {}), written: written || undefined, at, vlan: plan.vlan, vlanName: plan.vlanName, mac, from: host.name === "tank" ? ago(20 * day) : host.firstSeen, lastSeen: host.remembered ?? host.lastSeen, current, neighbors, power };
      host.locations.push(here);
      if (host.name === "tank") {
        host.portErrors = 8310;
        const before = { ...at, port: "Gi1/0/40" };
        host.locations.push({ ...here, at: before, power: undefined, from: host.firstSeen, to: ago(20 * day), lastSeen: ago(20 * day), current: false, bitsPerSecond: undefined, duplex: undefined, written: undefined });
        const entry = { kind: "moved" as const, at: ago(20 * day), move: { from: before, fromVlan: plan.vlan, to: at, toVlan: plan.vlan, roamed: false } };
        host.timeline.splice(host.timeline.findIndex((e) => e.at < entry.at), 0, entry);
      }
      const behind = host === lobby ? guests : [];
      if (phone?.includes("wlan_access_point")) Object.assign(host, { accessPoint: true, wifiNames: ["Guests", "Northgate"] });
      // The one that isn't a visitor has signed in itself. Of visitors, nobody is told that.
      const signedIn = behind.find((d) => !d.visitorSince);
      if (signedIn) signedIn.ownWifi = { name: "Guests", since: signedIn.firstSeen, last: ago(20 * 60_000), still: true, vlan: 50, vlanName: "guests", mac: signedIn.macs[0]!.mac, askedBy: { name: host.name!, address: host.bindings[0]?.ip ?? "", device: { id: host.id, name: host.name! }, accessPoint: true } };
      for (const guest of behind) guest.locations.push({ ...here, power: undefined, bitsPerSecond: undefined, duplex: undefined, written: undefined, vlan: 50, vlanName: "guests", learnedWifiNames: ["Guests"], mac: guest.macs[0]!.mac, from: guest.firstSeen, lastSeen: guest.lastSeen, neighbors, behind: { device: { id: host.id, name: host.name! }, type: "WAP", silent: false, accessPoint: true, others: [] } });
      const attached = [host, ...behind].map((d) => ({ device: { id: d.id, name: d.name ?? d.bindings[0]?.ip ?? "" }, about: briefOf(d), mac: d.macs[0]!.mac, vlan: d === host ? plan.vlan : 50, current: d !== host || current, lastSeen: d.lastSeen }));
      return port(name, {
        status: current ? "up" : "down",
        ...runs,
        lag: host.name?.startsWith("gw-") ? "lag1" : "",
        // Its Wi-Fi for guests is in another one.
        tagged: phone?.includes("wlan_access_point") ? [50] : [],
        alias: written,
        neighbors,
        attached,
        attachedCount: attached.filter((a) => a.current).length,
        errors: host.name === "tank" ? { count: 1240, damaged: 1100 } : { count: 0, damaged: 0 }, // that cable is worn
        power: power ?? { state: "searching" },
      });
    });
    if (east) for (const guest of guests.filter((_, i) => i % 4 === 1)) roam(guest, east, now);
    const far = { device: { id: other.id, name: other.name }, port: uplink(other.ports) };
    const link = port(uplink(plan.ports), {
      status: "up",
      bitsPerSecond: 1e10,
      tagged: [plan.vlan === 10 ? 30 : 10],
      role: "uplink",
      roleReason: "neighbor",
      leadsTo: ref(far.device),
      spanningTree: { state: "forwarding", since: ago(30 * day), rootPort: plan.site !== "Office" },
      neighbors: [{ protocol: "lldp", name: other.name, description: "Northgate NX-48, version 7.4", capabilities: ["bridge"], port: far.port, mac: "", ips: [other.ip], device: far }],
    });
    ports.set(plan.id, {
      name: plan.name,
      description: "Northgate NX-48, version 7.4",
      location: plan.site === "Office" ? "Server room, rack 2" : "Above dock 1",
      contact: "",
      portsRead: ago(9 * minute),
      hostsRead: ago(3 * minute),
      started: ago((plan.other === 1 ? 812 : 9) * day),
      spanningTree: {
        root: { id: "dev_sw_office", name: "sw-office" },
        isRoot: plan.site === "Office",
        rootMac: "00:00:5e:00:53:f1",
        rootPriority: 4096,
        rootPort: plan.site === "Office" ? "" : uplink(plan.ports),
        topologyChanged: ago(4 * day),
        multipleTrees: false,
      },
      vlans: [
        { id: 10, name: "clients", addresses: plan.site === "Office" ? [{ address: "192.0.2.1/24", down: false }] : [] },
        { id: 30, name: "warehouse", addresses: plan.site === "Office" ? [] : [{ address: "198.51.100.1/28", down: false }] },
        { id: 50, name: "guests", addresses: plan.site === "Office" ? [{ address: "203.0.113.1/25", down: true }] : [] },
        // Each has a cable of its own to somebody else, and the same number for it.
        plan.site === "Office" ? { id: 4001, name: "xlink", addresses: [{ address: "198.51.100.18/29", down: false }] } : { id: 4001, name: "dock-link", addresses: [{ address: "203.0.113.250/30", down: false }] },
      ],
      powerUnits: Array.from({ length: Math.ceil(plan.ports / 48) }, (_, i) => ({ unit: i + 1, used: 210 - i * 130, capacity: 740 })),
      ports: [...all, link, port(uplink(plan.ports).replace(/.$/, (n) => (n === "1" ? "2" : "1"))), port(`Vlan${plan.vlan}`, { physical: false, status: "up", role: undefined })].map((p) => ({ ...p, pluggedIn: pluggedInOf(p) })),
    });
    const [first] = devices.filter((d) => d.site?.name === plan.site);
    const eye = first!.bindings[0]!.reports[0]!.eye;
    const report = { method: "arp_sweep", eye, firstSeen: ago(400 * day), lastSeen: ago(minute) };
    return {
      id: plan.id,
      name: plan.name,
      status: "active",
      site: first!.site,
      firstSeen: report.firstSeen,
      lastSeen: report.lastSeen,
      deletable: true,
      edits: { name: "", tags: ["network"], notes: "", known: true, type: "", maker: "", model: "", system: "", virtual: "", reverseProxy: "" },
      ruleTags: [],
      automaticTags: [],
      unwatchedBy: [],
      disputes: [],
      speaksForOthers: [],
      kind: {
        type: "switch",
        workedOut: "switch",
        confidence: 0.95,
        reasons: [{ rule: "sample", type: "switch", because: ["forwards"], overruled: false, why: "It has a forwarding table with other machines in it." }],
      },
      facts: says(ago(4 * minute), "NG-Stack 48P, 7.2.14, Linux 5.10", plan.other === 1 ? { maker: "Northgate", model: "NG-48P", firmware: "7.2.14", product: "Northgate Edge", on: ["Linux", "5.10"] } : { maker: "Northgate", models: ["NG-24P", "NG-48P"], firmware: "7.2.14", system: "NorthOS" }),
      macs: [{ mac: `00:00:5e:00:53:f${plan.other}`, vendor: "Northgate Networks", randomized: false, reports: [report] }],
      bindings: [{ ip: plan.ip, space: first!.bindings[0]!.space, from: report.firstSeen, contested: false, reports: [report] }],
      hostnames: [{ name: plan.name, primary: true, reports: [] }],
      dhcp: [],
      services: [],
      locations: [],
      polled: true,
      isNew: false,
      timeline: [{ kind: "appeared", at: report.firstSeen }],
    };
  });
  return { switches, ports };
}
