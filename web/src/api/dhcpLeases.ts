import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient } from "@connectrpc/connect";
import { sampled, sampleIsFull, sampleIsNew } from "../auth/sample";
import { DhcpLeaseService } from "../gen/panoptes/api/v1/dhcp_leases_pb";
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

interface Source {
  servers(signal?: AbortSignal): Promise<LeaseServer[]>;
  device(id: string, signal?: AbortSignal): Promise<Lease[]>;
  /** Gives the key, which can't be seen again. */
  add(name: string, space: Space): Promise<string>;
  /** Also takes the names away that only this server has given. */
  remove(id: string): Promise<void>;
}

const named = (n?: Space): Space => ({ id: n?.id ?? "", name: n?.name ?? "" });

export const [useLeases, LeasesSource] = defineSource<Source>((transport) => {
  if (import.meta.env.VITE_SAMPLE === "true") return sampled(createSampleLeases());
  const client = createClient(DhcpLeaseService, transport);
  return {
    async servers(signal) {
      const { servers } = await client.listLeaseServers({}, { signal });
      return servers.map(({ serverId: id, name, addressSpace, heardAt, leases, known, refused, unread, addedBy }) => ({
        id, name, space: named(addressSpace), heard: heardAt && timestampDate(heardAt), leases, known, refused, unread, addedBy: addedBy || undefined,
      }));
    },
    async device(deviceId, signal) {
      const { leases } = await client.listDeviceLeases({ deviceId }, { signal });
      return leases.map(({ ip, mac, addressSpace, server, until, reserved, inUse }) => ({
        ip, mac, space: named(addressSpace), server: server?.name ?? "", until: until && timestampDate(until), reserved, inUse,
      }));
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
    : [{ id: "lease_1", name: "DHCP East", space: main, heard: from(-12), leases: 1840, known: 1212, refused: { no_mac: 3, visitors: 210 }, unread: [], addedBy: "ash" }];
  if (sampleIsFull()) {
    servers.push({ id: "lease_2", name: "DHCP North", space: main, heard: from(-3 * 1440), leases: 96_400, known: 80_112, refused: { bad_address: 2, twice: 1 }, unread: ["198.51.100.0/25", "203.0.113.0/24"] });
  }
  return {
    async servers() { return servers; },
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
