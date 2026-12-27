import { sampled, sampleIsFull, sampleIsNew } from "../auth/sample";
import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient } from "@connectrpc/connect";
import { NetworkSignInService } from "../gen/panoptes/api/v1/network_signin_pb";
import { machineOf, type Machine } from "../parts/RunsOn";
import { defineSource } from "./source";
import { sampleRefusals, sampleSignIns } from "./whoseSample";

export type SignIn = { account: string; kind: string; last: Date; days: number; /** A person's, if a directory has said it. */ fullName?: string };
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
  machine?: Machine;
  gaps: Gap[];
};

/** Why somebody was refused. It's written like this in searches, too. */
export const reasons = [
  "wrong password", "password expired", "account locked", "account disabled", "no such account", "account not permitted", "no policy fits", "not allowed", "certificate not accepted", "method not accepted", "server couldn't check", "other",
] as const;

/** What was refused for one reason, at one place, on one day. */
export type Refusal = {
  id: string;
  /** unknown is any name that isn't a known person's. Nobody keeps what it was. */
  kind: "person" | "unknown" | "computer";
  /** The person's account, or the name that a computer gave. */
  account: string;
  /** A person's, if a directory has said it. */
  fullName?: string;
  /** The account's permanent ID, for a person. */
  accountId: string;
  /** Not set if no device has the address, or two have it. */
  device?: { id: string; name: string };
  mac: string;
  vendor: string;
  reason: string;
  /** The server's own number, for another reason. 0: it didn't say. */
  code: number;
  /** Empty for all the places that were too many to tell apart. */
  port: string;
  /** What the access point or the switch calls itself, or else its address. */
  at: string;
  wifi: string;
  /** The number that a switch gave for its port, or 0. */
  portNumber: number;
  /** The policy of the sign-in server that it went by, in its administrator's words. */
  policy: string;
  first: Date;
  last: Date;
  times: number;
};
export type RefusalFilter = { deviceId?: string; mac?: string; accountId?: string; /** A part of the name of a person or a device, or of a MAC address. */ who?: string; reason?: string; place?: string; computers?: boolean };
export type RefusalPage = { refusals: Refusal[]; next: string; onlyCounted: number };

interface Source {
  /** Who wasn't let into the network, the newest first. */
  refused(filter: RefusalFilter, cursor: string, signal: AbortSignal): Promise<RefusalPage>;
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
        received: s.received, stored: s.stored, refused: s.refused, waiting: s.waiting, devices: s.devices, addedBy: s.addedBy || undefined, machine: machineOf(s),
        gaps: s.gaps.map((g) => ({ since: timestampDate(g.since!), until: timestampDate(g.until!) })),
      }));
    },
    async device(deviceId, signal) {
      const { entries, reportsMissing, gap } = await client.listDeviceSignIns({ deviceId }, { signal });
      return { reportsMissing, gap: gap && { since: timestampDate(gap.since!), until: timestampDate(gap.until!) }, entries: entries.map((e) => ({ account: e.account, kind: e.kind, days: e.days, last: timestampDate(e.last!), fullName: e.fullName || undefined })) };
    },
    async refused({ reason, ...filter }, cursor, signal) {
      const { refusals, nextCursor, onlyCounted } = await client.listRefusals({ ...filter, reasons: reason ? [reason] : [], cursor }, { signal });
      return {
        refusals: refusals.map((r) => ({
          id: r.id, kind: r.kind as Refusal["kind"], account: r.account, fullName: r.fullName || undefined, accountId: r.accountId, device: r.device && { id: r.device.id, name: r.device.name }, mac: r.mac, vendor: r.vendor, reason: r.reason, code: r.code,
          port: r.port, at: r.nas || r.nasAddress, wifi: r.wifi, portNumber: Number(r.nasPort), policy: r.policy, first: timestampDate(r.first!), last: timestampDate(r.last!), times: Number(r.times),
        })),
        next: nextCursor, onlyCounted: Number(onlyCounted),
      };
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
    id: "example", name: "East", limited: sampleIsFull() ? ago(4) : undefined, silent: false, revoked: false, heard: ago(1), oldest: ago(500), received: 264n, stored: 256n, refused: 6n, waiting: 2n, devices: 9, addedBy: "ash", machine: { id: "dev_02", name: "tank", probably: false },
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
    async refused({ deviceId, mac, accountId, who = "", reason, place = "", computers }) {
      const all = servers.length ? sampleRefusals() : [];
      const fits = (r: Refusal) =>
        (!deviceId || r.device?.id === deviceId) && (!mac || r.mac === mac) && (!accountId || r.accountId === accountId) && (!reason || r.reason === reason) &&
        `${r.at} ${r.wifi}`.toLowerCase().includes(place.toLowerCase()) && `${r.account} ${r.fullName ?? ""} ${r.device?.name ?? ""} ${r.mac}`.toLowerCase().includes(who.toLowerCase()) && (computers || who || r.kind !== "computer");
      return { refusals: all.filter(fits), next: "", onlyCounted: sampleIsFull() ? 41_312 : 0 };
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
