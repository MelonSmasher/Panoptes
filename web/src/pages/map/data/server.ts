import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import {
  TopologyLink_Seen as Seen,
  TopologyLink_StpState as StpState,
  TopologyNode_Kind as Kind,
  TopologyService,
  type TopologyLink,
  type TopologyLink_End,
  type TopologyNode,
  type TopologyVlan,
  type WhatIfPulledResponse,
  type WhatIfPulledResponse_Machine,
  WhatIfPulledResponse_Unknown_Reason as Reason,
} from "../../../gen/panoptes/api/v1/topology_pb";
import { systemName } from "../../search/parts/systems";
import type * as t from "./types";
import { device, vlanOff } from "./vlanOffServer";

/** Asks the server. This is the only place that knows the messages it speaks in. */
export function serverApi(transport: Transport): t.MapApi {
  const api = createClient(TopologyService, transport);
  return {
    sites: async (signal) => (await api.listTopologySites({}, { signal })).sites.map(({ site, polled, devices }) => ({ ...named(site), polled, devices })),
    async map(siteId, signal) {
      const { site, nodes, links, vlans, moreNodes, moreLinks, moreVlans } = await api.getTopology({ siteId }, { signal });
      return { site: named(site), nodes: nodes.map(node), links: links.map(link), vlans: vlans.map(vlan), moreNodes, moreLinks, moreVlans };
    },
    pull: async (pick, signal) =>
      pulled(
        await api.whatIfPulled(
          "deviceId" in pick
            ? { deviceId: pick.deviceId, port: pick.port ?? "", vlan: pick.vlan }
            : { siteId: pick.siteId, nodeId: pick.node, port: pick.port ?? "", otherNodeId: pick.other?.node ?? "", otherPort: pick.other?.port ?? "", vlan: pick.vlan },
          { signal },
        ),
      ),
  };
}

const named = (from?: { id: string; name: string }): t.Named => ({ id: from?.id ?? "", name: from?.name ?? "" });

const kinds: Partial<Record<Kind, t.MapNode["kind"]>> = {
  [Kind.SWITCH]: "switch",
  [Kind.ROUTER]: "router",
  [Kind.ACCESS_POINT]: "access_point",
  [Kind.EYE]: "eye",
};

const vlan = ({ vlan: id, name, devices, query }: TopologyVlan): t.MapVlan => ({ id, name, devices, query });

const node = (from: TopologyNode): t.MapNode => ({
  id: from.nodeId,
  name: from.name,
  kind: kinds[from.kind] ?? "unknown",
  polled: from.polled,
  device: from.device && named(from.device),
  otherSite: from.otherSite && named(from.otherSite),
  lastSeen: from.lastSeenAt && timestampDate(from.lastSeenAt),
  stale: from.stale,
  description: from.description,
  model: from.model || undefined, system: [from.os && systemName(from.os), from.version].filter(Boolean).join(" ") || undefined,
  addresses: from.addresses,
  mac: from.mac,
  devices: from.devices,
  query: from.query,
  ports: from.ports.map(({ port, alias, devices, query, vlans, moreVlans, neighbors }) => ({ name: port, alias, devices, query, vlans: vlans.map(vlan), moreVlans, neighbors })),
  morePorts: from.morePorts,
  vlans: from.vlans.map(vlan),
  moreVlans: from.moreVlans,
});

const end = (from?: TopologyLink_End): t.LinkEnd => ({ node: from?.nodeId ?? "", port: from?.port ?? "", members: from?.members ?? [], bitsPerSecond: Number(from?.speedBps ?? 0) });

const stpStates: Partial<Record<StpState, t.LinkStpState>> = {
  [StpState.FORWARDING]: "forwarding",
  [StpState.BLOCKED]: "blocked",
  [StpState.UNKNOWN]: "unknown",
};

const link = (from: TopologyLink): t.MapLink => ({
  a: end(from.a),
  b: end(from.b),
  bothEnds: from.seen === Seen.BOTH_ENDS,
  sources: from.sources,
  cables: from.cables,
  lastSeen: from.lastSeenAt && timestampDate(from.lastSeenAt),
  current: from.current,
  stpState: stpStates[from.stpState],
  blockedBy: from.blockedBy || undefined,
  stpReadAt: from.stpReadAt && timestampDate(from.stpReadAt),
});

const reasons: Partial<Record<Reason, t.Pulled["unknown"][number]["reason"]>> = {
  [Reason.NO_NETWORK]: "no_network",
  [Reason.NO_GATEWAY]: "no_gateway",
  [Reason.GATEWAY_NOT_PLACED]: "gateway_not_placed",
  [Reason.NO_WAY]: "no_way",
  [Reason.BEHIND_WHICH]: "behind_which",
  [Reason.NO_PLACE]: "no_place",
  [Reason.WHICH_VLAN]: "which_vlan",
  [Reason.OTHER_SWITCH]: "other_switch",
  [Reason.NOT_OURS]: "not_ours",
  [Reason.BETWEEN]: "between",
  [Reason.ANOTHER_ROUTER]: "another_router",
};

const machine = (m: WhatIfPulledResponse_Machine): t.PulledMachine => ({
  node: m.nodeId, name: m.name, kind: kinds[m.kind] ?? "unknown", read: m.read, stale: m.stale, lastSeen: m.lastSeenAt && timestampDate(m.lastSeenAt), devices: m.devices, picked: m.picked, critical: m.critical, wayUnknown: m.wayUnknown, notRead: m.through || undefined,
  device: m.deviceId, port: m.port, on: m.on, onDevice: m.onDeviceId, vlans: m.vlans, address: m.address || undefined,
});

const pulled = ({ devices, atLeast, critical, anotherWay, maybeAnotherWay, anotherGateway, alsoOnAnotherSwitch, alsoElsewhere, stillHasRouter, stack, down, stpBlocked, lag, quiet, onlyRouterKnows, ...from }: WhatIfPulledResponse): t.Pulled => ({
  devices, atLeast, critical, anotherWay, maybeAnotherWay, anotherGateway, alsoOnAnotherSwitch, alsoElsewhere, stillHasRouter, stack, down, stpBlocked, stpReadAt: from.stpReadAt && timestampDate(from.stpReadAt), quiet, onlyRouterKnows, vlansUnknown: from.anotherWayVlansUnknown, sitesRead: from.sitesRead || undefined, apart: from.apart.map(named), sideUnknown: from.gatewaySideUnknown || undefined,
  groups: from.groups.map((g) => ({
    node: g.nodeId, name: g.name, through: g.through, devices: g.devices, more: g.more, query: g.query, ports: g.ports, vlans: g.vlans, device: g.deviceId, throughNode: g.throughNodeId, portsOf: g.portsDeviceId, may: g.may, kinds: g.kinds.map(({ type, devices: n }) => ({ type, devices: n })),
    list: g.list.map(device), lose: g.lose || undefined, part: g.part || undefined,
  })),
  gateways: from.gateways.map((g) => ({ name: g.name, address: g.address, node: g.nodeId, port: g.port, networks: g.networks, lostBy: g.lostBy, onlyFor: g.onlyFor, virtual: g.virtual, onlySaysSo: g.onlySaysSo, measured: g.measured, guessedFor: g.guessedFor, pulled: g.pulled, device: g.deviceId || undefined })),
  behind: from.behind.map(machine),
  goesBy: from.goesBy.map(machine),
  ways: from.ways.map(({ name, port, to, workedOut, stpBlocked: wayBlocked, stpUnknown }) => ({ name, port, to, workedOut, stpBlocked: wayBlocked, stpUnknown })),
  missingVlans: from.missingVlans.map(({ name, port, vlan: id }) => ({ name, port, vlan: id })),
  unknown: from.unknown.map((u) => ({ reason: reasons[u.reason] ?? "other", network: u.network, devices: u.devices, notRead: u.through || undefined })),
  eyes: from.eyes.map(({ name, unknown, networks, switches, through, onlyHears, onlyOne }) => ({ name, unknown, networks, switches, notRead: through || undefined, onlyHears: onlyHears || undefined, onlyOne: onlyOne || undefined })),
  lag: lag && { cables: lag.cables, up: lag.up, left: lag.left },
  off: from.vlanOff && vlanOff(from.vlanOff, machine),
});
