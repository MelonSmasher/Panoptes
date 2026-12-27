import { durationMs, timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient } from "@connectrpc/connect";
import { queryOptions } from "@tanstack/react-query";
import { sampled, sampleIsNew } from "../auth/sample";
import { ConnectionService, type Connection as Wire } from "../gen/panoptes/api/v1/connection_pb";
import { sampleConnections } from "./connectionsSample";
import { defineSource } from "./source";

type Named = { id: string; name: string };

/** Where a device was: on a port, connected through an access point, or only known to be at a site. */
export type ConnectedAt = { site: Named; port?: { device: Named; port: string }; accessPoint?: Named; wifi?: string };

/** A time in which a device was connected without a longer break. */
export type Connection = {
  from: Date;
  /** Until when it was heard. Not set if it's still here. Hours go by this. */
  to?: Date;
  /** Until when it was still plugged in after that: the port kept its link. It can be a dock whose laptop is gone. */
  pluggedIn?: Date | "still";
  /** Nobody read the switch then, so it can have been there before, or have stayed. If it was plugged in for longer, orLater is about that. */
  orEarlier: boolean;
  orLater: boolean;
  /** The last place first, and ten at most. */
  places: ConnectedAt[];
  placeCount: number;
  /** Who had signed in to the network. Only administrators get to know. */
  people: { account: string; fullName?: string }[];
  device: Named;
};
export type Connections = {
  list: Connection[];
  more: boolean;
  /** How often the switches are read, in minutes. */
  within: number;
};

export interface ConnectionsSource {
  device(id: string, limit: number, signal?: AbortSignal): Promise<Connections>;
  person(of: { accountId: string; name: string }, limit: number, signal?: AbortSignal): Promise<Connections>;
}

const named = (n?: Named): Named => ({ id: n?.id ?? "", name: n?.name ?? "" });

const read = (c: Wire): Connection => ({
  from: timestampDate(c.from!), to: c.to && timestampDate(c.to), pluggedIn: c.stillPluggedIn ? "still" : c.pluggedInUntil && timestampDate(c.pluggedInUntil), orEarlier: c.orEarlier, orLater: c.orLater, placeCount: c.placeCount, device: named(c.device),
  places: c.places.map((p) => ({ site: named(p.site), port: p.port && { device: named(p.port.device), port: p.port.port }, accessPoint: p.accessPoint && named(p.accessPoint), wifi: p.wifiName || undefined })),
  people: c.people.map((p) => ({ account: p.account, fullName: p.fullName || undefined })),
});

export const [useConnections, ConnectionsSource] = defineSource<ConnectionsSource>((transport) => {
  if (import.meta.env.VITE_SAMPLE === "true") return sampled(sampleConnections(sampleIsNew()));
  const client = createClient(ConnectionService, transport);
  const answer = ({ connections, more, within }: { connections: Wire[]; more: boolean; within?: Parameters<typeof durationMs>[0] }): Connections => ({ list: connections.map(read), more, within: within ? durationMs(within) / 60_000 : 0 });
  return {
    async device(deviceId, limit, signal) { return answer(await client.listDeviceConnections({ deviceId, limit }, { signal })); },
    async person({ accountId, name }, limit, signal) { return answer(await client.listPersonConnections({ accountId, name, limit }, { signal })); },
  };
});

/** How many times are listed at first, and all that there can be. */
export const fewTimes = 20;
export const allTimes = 200;

export const deviceConnectionsQuery = (api: ConnectionsSource, id: string, limit: number) =>
  queryOptions({ queryKey: ["connections", "device", id, limit], queryFn: ({ signal }) => api.device(id, limit, signal), refetchInterval: 60_000 });

export const personConnectionsQuery = (api: ConnectionsSource, of: { accountId: string; name: string }, limit: number) =>
  queryOptions({ queryKey: ["connections", "person", of.accountId, of.name, limit], queryFn: ({ signal }) => api.person(of, limit, signal), refetchInterval: 60_000 });
