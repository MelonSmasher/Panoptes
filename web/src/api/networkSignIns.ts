import { sampled, sampleIsFull, sampleIsNew } from "../auth/sample";
import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient } from "@connectrpc/connect";
import { NetworkSignInService } from "../gen/panoptes/api/v1/network_signin_pb";
import { defineSource } from "./source";
import { sampleSignIns } from "./whoseSample";

export type SignIn = { account: string; kind: string; last: Date; days: number };
export type Gap = { since: Date; until: Date };
export type Server = {
  id: string;
  name: string;
  silent: boolean;
  revoked: boolean;
  limited?: Date;
  clockAhead?: Date;
  heard?: Date;
  oldest?: Date;
  received: bigint;
  stored: bigint;
  refused: bigint;
  waiting: bigint;
  /** On how many devices somebody or something has signed in through it. */
  devices: number;
  /** The username of whoever added it, if anybody knows. */
  addedBy?: string;
  gaps: Gap[];
};

interface Source {
  servers(signal: AbortSignal): Promise<Server[]>;
  device(id: string, signal: AbortSignal): Promise<{ entries: SignIn[]; reportsMissing: boolean; gap?: Gap }>;
  add(name: string): Promise<{ id: string; secret: string }>;
  remove(id: string): Promise<void>;
  revoke(id: string): Promise<void>;
}

export const [useSignIns] = defineSource<Source>((transport) => {
  if (import.meta.env.VITE_SAMPLE === "true") return sampled(sample());
  const client = createClient(NetworkSignInService, transport);
  return {
    async servers(signal) {
      const { servers } = await client.listSignInServers({}, { signal });
      return servers.map((s) => ({
        id: s.serverId, name: s.name, silent: s.silent, revoked: s.revoked, clockAhead: s.clockAheadAt && timestampDate(s.clockAheadAt), limited: s.limitedAt && timestampDate(s.limitedAt), heard: s.heard && timestampDate(s.heard), oldest: s.oldest && timestampDate(s.oldest),
        received: s.received, stored: s.stored, refused: s.refused, waiting: s.waiting, devices: s.devices, addedBy: s.addedBy || undefined,
        gaps: s.gaps.map((g) => ({ since: timestampDate(g.since!), until: timestampDate(g.until!) })),
      }));
    },
    async device(deviceId, signal) {
      const { entries, reportsMissing, gap } = await client.listDeviceSignIns({ deviceId }, { signal });
      return { reportsMissing, gap: gap && { since: timestampDate(gap.since!), until: timestampDate(gap.until!) }, entries: entries.map((e) => ({ account: e.account, kind: e.kind, days: e.days, last: timestampDate(e.last!) })) };
    },
    async add(name) {
      const { serverId, secret } = await client.createSignInServer({ name });
      return { id: serverId, secret };
    },
    async remove(serverId) { await client.deleteSignInServer({ serverId }); },
    async revoke(serverId) { await client.revokeSignInServer({ serverId }); },
  };
});

function sample(): Source {
  const ago = (minutes: number) => new Date(Date.now() - minutes * 60000);
  const empty = { silent: false, revoked: false, received: 0n, stored: 0n, refused: 0n, waiting: 0n, devices: 0, gaps: [] };
  let servers: Server[] = sampleIsNew() ? [] : [{
    id: "example", name: "East", limited: sampleIsFull() ? ago(4) : undefined, silent: false, revoked: false, heard: ago(1), oldest: ago(500), received: 264n, stored: 256n, refused: 6n, waiting: 2n, devices: 9, addedBy: "ash",
    gaps: [{ since: ago(612), until: ago(500) }],
  }];
  if (sampleIsFull()) servers.push({ ...empty, id: "quiet", name: "North", clockAhead: ago(190), heard: ago(185), silent: true });
  const added = new Map<string, number>();
  return {
    async servers() {
      // A new one reports after a moment, as it would once somebody has run the installer.
      servers = servers.map((s) => added.get(s.id)! < Date.now() ? { ...s, heard: s.heard ?? new Date() } : s);
      return servers;
    },
    async device(id) {
      const known = servers.some((s) => s.id === "example");
      const entries = known ? (sampleSignIns()[id]?.entries ?? []) : [];
      return { entries, reportsMissing: servers.some((s) => s.silent), gap: entries.length ? servers.flatMap((s) => s.gaps)[0] : undefined };
    },
    async add(name) {
      const id = crypto.randomUUID();
      servers = [...servers, { ...empty, id, name }];
      added.set(id, Date.now() + 12000);
      return { id, secret: `nps_${"example-".repeat(5)}key` };
    },
    async revoke(id) { servers = servers.map((s) => s.id === id ? { ...s, revoked: true, silent: false } : s); },
    async remove(id) { servers = servers.filter((s) => s.id !== id); },
  };
}
