import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient } from "@connectrpc/connect";
import { sampled, sampleIsFull, sampleIsNew } from "../auth/sample";
import { DhcpLeaseService } from "../gen/panoptes/api/v1/dhcp_leases_pb";
import { machineOf, type Machine } from "../parts/RunsOn";
import { defineSource } from "./source";

type Space = { id: string; name: string };

/** A DHCP server that sends its leases itself. */
export type LeaseServer = {
  id: string;
  name: string;
  space: Space;
  /** When its last whole list was here. */
  heard?: Date;
  leases: number;
  /** How many of the leases are of devices that Panoptes knows. */
  known: number;
  /** How many couldn't be used, by reason. */
  refused: Record<string, number>;
  /** The networks that the server couldn't read itself. */
  unread: string[];
  /** The username of whoever added it, if anybody knows. */
  addedBy?: string;
  machine?: Machine;
};

export type Lease = {
  ip: string;
  mac: string;
  space: Space;
  server: string;
  until?: Date;
  /** The address is set aside for it. If it isn't in use, the server hasn't given it out now. */
  reserved: boolean;
  inUse: boolean;
};

/** A network that DHCP gives out addresses in, however many servers do that. */
export type DhcpNetwork = {
  network: string;
  space: Space;
  /** The first and the last address that DHCP gives out. */
  first: string;
  last: string;
  taken: number;
  /** How many addresses there are to give out, taken or not. */
  all: number;
  /** How many are set aside for somebody. */
  reserved: number;
  read: Date;
  servers: string[];
  /** Since when it's been nearly full, if it is. */
  fullSince?: Date;
  rangeId: string;
  /** The most that was taken on each day, in UTC. Days without word are missing. */
  days: { day: string; taken: number; all: number }[];
};

/** device is who has it now, if that's one that's known. */
export type GivenAddress = { ip: string; device?: string };

/** What DHCP gives to the devices in a network. It's there more than once if its servers don't say the same. */
export type DhcpGiven = {
  network: string;
  dns: GivenAddress[];
  gateways: GivenAddress[];
  /** Some devices there are given others. */
  someDiffer: boolean;
  /** Those that say so themselves. If there are none, an eye has heard it. */
  servers: string[];
  heardFrom: string[];
  said: Date;
};

interface Source {
  /** The fullest come first. What they're given is only there for a range. */
  networks(of: { rangeId?: string; days: number }, signal?: AbortSignal): Promise<{ networks: DhcpNetwork[]; total: number; given: DhcpGiven[] }>;
  servers(signal?: AbortSignal): Promise<LeaseServer[]>;
  device(id: string, signal?: AbortSignal): Promise<Lease[]>;
  /** Gives the key, which can't be seen again. */
  add(name: string, space: Space): Promise<string>;
  /** Also takes the names away that only this server has given. */
  remove(id: string): Promise<void>;
}

const givenOf = ({ ip, deviceId }: { ip: string; deviceId: string }): GivenAddress => ({ ip, device: deviceId || undefined });
const named = (n?: Space): Space => ({ id: n?.id ?? "", name: n?.name ?? "" });

export const [useLeases, LeasesSource] = defineSource<Source>((transport) => {
  if (import.meta.env.VITE_SAMPLE === "true") return sampled(createSampleLeases());
  const client = createClient(DhcpLeaseService, transport);
  return {
    async servers(signal) {
      const { servers } = await client.listLeaseServers({}, { signal });
      return servers.map(({ serverId: id, name, addressSpace, heardAt, leases, known, refused, unread, addedBy, ...rest }) => ({
        id, name, space: named(addressSpace), heard: heardAt && timestampDate(heardAt), leases, known, refused, unread, addedBy: addedBy || undefined, machine: machineOf(rest),
      }));
    },
    async device(deviceId, signal) {
      const { leases } = await client.listDeviceLeases({ deviceId }, { signal });
      return leases.map(({ ip, mac, addressSpace, server, until, reserved, inUse }) => ({
        ip, mac, space: named(addressSpace), server: server?.name ?? "", until: until && timestampDate(until), reserved, inUse,
      }));
    },
    async networks({ rangeId, days }, signal) {
      const { networks, total, given } = await client.listDhcpNetworks({ rangeId, days }, { signal });
      return {
        total,
        given: given.map(({ network, dns, gateways, someDiffer, servers, heardFrom, saidAt }) => ({
          network, dns: dns.map(givenOf), gateways: gateways.map(givenOf), someDiffer, servers: servers.map((s) => s.name), heardFrom, said: saidAt ? timestampDate(saidAt) : new Date(0),
        })),
        networks: networks.map(({ network, addressSpace, first, last, inUse, free, reserved, readAt, servers, fullSince, rangeId, days }) => ({
          network, space: named(addressSpace), first, last, taken: inUse, all: inUse + free, reserved, read: readAt ? timestampDate(readAt) : new Date(0), servers: servers.map((s) => s.name),
          fullSince: fullSince && timestampDate(fullSince), rangeId, days: days.map(({ day, inUse, free }) => ({ day, taken: inUse, all: inUse + free })),
        })),
      };
    },
    async add(name, { id }) { return (await client.createLeaseServer({ name, addressSpaceId: id })).secret; },
    async remove(serverId) { await client.deleteLeaseServer({ serverId }); },
  };
});

export function createSampleLeases(): Source {
  const from = (minutes: number) => new Date(Date.now() + minutes * 60_000);
  const main = { id: "aspace_main", name: "main" };
  let servers: LeaseServer[] = sampleIsNew()
    ? []
    : [{ id: "lease_1", name: "DHCP East", space: main, heard: from(-12), leases: 1840, known: 1212, refused: { no_mac: 3, visitors: 210 }, unread: [], addedBy: "ash", machine: { id: "dev_02", name: "tank", probably: true } }];
  if (sampleIsFull()) {
    servers.push({ id: "lease_2", name: "DHCP North", space: main, heard: from(-3 * 1440), leases: 96_400, known: 80_112, refused: { bad_address: 2, twice: 1 }, unread: ["198.51.100.0/25", "203.0.113.0/24"] });
  }
  const network = (network: string, rangeId: string, taken: number, all: number, more: Partial<DhcpNetwork> = {}): DhcpNetwork => ({
    network, rangeId, taken, all, space: main, first: network.replace(/0\/.*$/, "10"), last: network.replace(/0\/.*$/, String(9 + all)), reserved: 6, read: from(-12), servers: ["DHCP East"],
    // It fills up over the weeks, and is emptier on weekends.
    days: Array.from({ length: 90 }, (_, i) => {
      const at = new Date(Date.now() - (89 - i) * 86_400_000);
      return { day: at.toISOString().slice(0, 10), all, taken: i === 89 ? taken : Math.round(taken * (0.7 + (0.3 * i) / 89) * (at.getUTCDay() % 6 === 0 ? 0.6 : 1)) };
    }).filter((_, i) => i !== 71),
    ...more,
  });
  const networks = [
    network("192.0.2.0/24", "range_office", 93, 100, { first: "192.0.2.100", last: "192.0.2.199", fullSince: from(-2 * 1440), servers: ["DHCP East", "DHCP West"] }),
    network("198.51.100.0/24", "range_warehouse", 96, 200),
    network("203.0.113.0/24", "", 3, 241, { reserved: 0 }),
  ];
  const given: Record<string, DhcpGiven[]> = {
    range_office: [{ network: "192.0.2.0/24", dns: [{ ip: "192.0.2.10", device: "dev_02" }, { ip: "192.0.2.11" }], gateways: [{ ip: "192.0.2.1", device: "dev_01" }], someDiffer: false, servers: ["DHCP East", "DHCP West"], heardFrom: [], said: from(-300) }],
    range_warehouse: [{ network: "198.51.100.0/24", dns: [{ ip: "192.0.2.10", device: "dev_02" }], gateways: [{ ip: "198.51.100.1" }], someDiffer: true, servers: ["DHCP East"], heardFrom: [], said: from(-300) }],
  };
  return {
    async servers() { return servers; },
    async networks({ rangeId, days }) {
      const some = servers.length === 0 ? [] : networks.filter((n) => !rangeId || n.rangeId === rangeId).map((n) => ({ ...n, days: n.days.slice(-days) }));
      return { networks: some, total: some.length, given: (servers.length > 0 && rangeId && given[rangeId]) || [] };
    },
    async device(id) {
      if (!servers.some((s) => s.id === "lease_1")) return [];
      const lease = { space: main, server: "DHCP East", reserved: false, inUse: true };
      if (id === "dev_02") return [{ ...lease, ip: "192.0.2.62", mac: "00:00:5e:00:53:02", until: from(5 * 1440) }];
      if (id === "dev_03") return [{ ...lease, ip: "192.0.2.63", mac: "00:00:5e:00:53:03", reserved: true, inUse: false }];
      return [];
    },
    async add(name, space) {
      servers = [...servers, { id: crypto.randomUUID(), name, space, leases: 0, known: 0, refused: {}, unread: [] }];
      return "example-only";
    },
    async remove(id) { servers = servers.filter((s) => s.id !== id); },
  };
}
