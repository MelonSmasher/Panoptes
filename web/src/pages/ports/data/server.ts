import type { Timestamp } from "@bufbuild/protobuf/wkt";
import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import { GetSwitchResponse_Role as Role, type GetSwitchResponse_Port, type Neighbor, type Since as ApiSince } from "../../../gen/panoptes/api/v1/device_pb";
import { PortChange_What as What, PortMismatch, PortService, PortState, type ListedPort, type PortHost } from "../../../gen/panoptes/api/v1/port_pb";
import type { Named as ApiNamed } from "../../../gen/panoptes/api/v1/search_pb";
import { portErrors } from "../../../parts/portHealth";
import { pluggedIn, portRef } from "../../search/data/networkServer";
import type { Named } from "../../search/data/types";
import type * as t from "./types";

const states: Record<t.PortState, PortState> = { up: PortState.UP, down: PortState.DOWN, switched_off: PortState.SWITCHED_OFF };
const mismatches: Record<t.Mismatch, PortMismatch> = { vlan: PortMismatch.VLAN, speed: PortMismatch.SPEED, duplex: PortMismatch.DUPLEX };
const changes: Partial<Record<What, t.PortChange["what"]>> = { [What.UP]: "up", [What.DOWN]: "down", [What.SWITCHED_ON]: "switched_on", [What.SWITCHED_OFF]: "switched_off" };

/** Our word for a value of an enum. There's none for one from a newer server. */
const wordFor = <Word extends string, Value>(words: Record<Word, Value>, value: Value): Word | undefined => (Object.keys(words) as Word[]).find((word) => words[word] === value);

/** Asks the server. This is the only place that knows the messages it speaks in. */
export function serverApi(transport: Transport): t.PortsApi {
  const api = createClient(PortService, transport);
  return {
    async ports(filter, { cursor = "", size = 0 }, signal) {
      const { siteId, switchId: deviceId, text, state, freeDays, vlan, neighbor, withErrors } = filter;
      const found = await api.listPorts(
        { siteId, deviceId, text, state: state && states[state], freeDays, vlan, neighbor, mismatches: filter.mismatches?.map((m) => mismatches[m]), withErrors, cursor, pageSize: size },
        { signal },
      );
      return { ports: found.ports.map(listed), next: found.nextCursor || undefined, total: found.total, states: { up: found.up, down: found.down, switched_off: found.switchedOff }, unsure: found.unsure, fileLimit: found.exportLimit };
    },
    async hosts({ switchId, port }, cursor = "", signal) {
      const { hosts, nextCursor } = await api.listPortHosts({ deviceId: switchId, port, cursor }, { signal });
      return { hosts: hosts.map(host), next: nextCursor || undefined };
    },
    async changes({ switchId, port }, cursor = "", signal) {
      const found = await api.listPortChanges({ deviceId: switchId, port, cursor }, { signal });
      return {
        changes: found.changes.flatMap(({ what: kind, since: when }) => {
          const [what, at] = [changes[kind], since(when)];
          return what && at ? [{ what, since: at }] : [];
        }),
        next: found.nextCursor || undefined,
        leftOut: found.leftOut,
      };
    },
    async vlans(siteId, signal) {
      const { vlans } = await api.listVlans({ siteId }, { signal });
      return vlans.map(({ id, names, moreNames, wifiNames, moreWifiNames, networks, moreNetworks, untaggedPorts, taggedPorts, switches, devices, query }) => ({
        id, names, moreNames, wifiNames, moreWifiNames, networks: networks.map(({ cidr, name }) => ({ cidr, name })), moreNetworks, untaggedPorts, taggedPorts, switches, devices, query,
      }));
    },
    fileUrl({ siteId, switchId, text, state, freeDays, vlan, neighbor, withErrors, mismatches = [] }) {
      const set = Object.entries({ site_id: siteId, device_id: switchId, text, state, free_days: freeDays, vlan, neighbor, with_errors: withErrors }).flatMap(([name, value]) => (value ? [[name, String(value)]] : []));
      return `/api/v1/export/ports?${new URLSearchParams([...set, ...mismatches.map((m) => ["mismatches", m]), ["format", "csv"]])}`;
    },
  };
}

const date = (at?: Timestamp): Date => (at ? timestampDate(at) : new Date(0));
const maybeDate = (at?: Timestamp): Date | undefined => at && timestampDate(at);
const named = (from?: ApiNamed): Named => ({ id: from?.id ?? "", name: from?.name ?? "" });
const duplex = (from: string): t.Runs["duplex"] => (from === "full" || from === "half" ? from : "");

function since(from?: ApiSince): t.Since | undefined {
  const by = maybeDate(from?.by);
  return by && { after: maybeDate(from?.after), by };
}

/** Many say who they are over LLDP and over CDP, and not quite the same. Two that are called the same have different MAC addresses. */
function onceEach(all: t.PortNeighbor[]): t.PortNeighbor[] {
  const same = (a?: string, b?: string) => Boolean(a) && a!.toLowerCase() === b?.toLowerCase();
  return all.reduce<t.PortNeighbor[]>((found, n) => {
    const at = found.findIndex((f) => same(f.device?.id, n.device?.id) || same(f.mac, n.mac) || (same(f.name, n.name) && !(f.mac && n.mac)));
    if (at < 0) return [...found, n];
    const f = found[at]!;
    return found.with(at, { name: f.name || n.name, mac: f.mac || n.mac, port: f.port || n.port, device: f.device ?? n.device });
  }, []);
}

const neighbor = ({ name, mac, port, device, known }: Neighbor): t.PortNeighbor => {
  const is = device?.device ?? known;
  // Its own word for the port can be a MAC address. For a switch that's read, the port has a name.
  return { name, mac, port: device?.port || port, device: is && named(is) };
};

function listed({ switch: from, site, port, state, query, otherEnd, mismatches: differ, lastHost, watchedSince, asOf }: ListedPort): t.ListedPort {
  const p = port ?? ({} as Partial<GetSwitchResponse_Port>);
  const is = wordFor(states, state);
  return {
    switch: named(from),
    site: named(site),
    name: p.name ?? "",
    alias: p.alias ?? "",
    description: p.description ?? "",
    lag: p.lag ?? "",
    state: is,
    since: since(is === "switched_off" ? p.adminStatusSince : p.linkSince),
    bitsPerSecond: Number(p.speedBps ?? 0),
    duplex: duplex(p.duplex ?? ""),
    // Two ends are compared without the PVID, which a port has even if nothing without a tag gets in.
    untagged: p.untaggedVlans?.length || differ.length > 0 ? (p.untaggedVlans ?? []) : p.pvid ? [p.pvid] : [],
    tagged: p.taggedVlans ?? [],
    uplink: p.role === Role.UPLINK,
    leadsTo: p.leadsTo && named(p.leadsTo),
    neighbors: onceEach(p.neighbors?.map(neighbor) ?? []),
    pluggedIn: pluggedIn(p.pluggedIn),
    query,
    otherEnd: otherEnd && {
      at: portRef(otherEnd.port) ?? { device: named(), port: "" },
      asOf: maybeDate(otherEnd.asOf),
      bitsPerSecond: Number(otherEnd.speedBps),
      duplex: duplex(otherEnd.duplex),
      untagged: otherEnd.untaggedVlans,
      tagged: otherEnd.taggedVlans,
    },
    mismatches: differ.flatMap((m) => wordFor(mismatches, m) ?? []),
    lastHost: lastHost && host(lastHost),
    devices: p.attachedCount ?? 0,
    watchedSince: maybeDate(watchedSince),
    asOf: maybeDate(asOf),
    errors: portErrors(p.errors),
  };
}

const host = ({ device, mac, vlan, from, to, lastSeenAt, current }: PortHost): t.PortHost => ({ device: named(device), mac, vlan, from: date(from), to: maybeDate(to), lastSeen: date(lastSeenAt), current });
