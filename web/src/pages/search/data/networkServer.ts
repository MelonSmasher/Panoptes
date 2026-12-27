import type { Timestamp } from "@bufbuild/protobuf/wkt";
import { timestampDate } from "@bufbuild/protobuf/wkt";
import {
  type Brief as ApiBrief,
  GetSwitchResponse_Role as Role,
  type Device_Location,
  type Device_OwnWifi,
  type GetSwitchResponse,
  type GetSwitchResponse_PluggedIn,
  type ListConnectedResponse,
  type ListConnectedResponse_Connected,
  type ListWaitingAddressesResponse,
  type Neighbor as ApiNeighbor,
  type PortRef as ApiPort,
  type TimelineEntry_Moved,
  type TimelineEntry_SwitchOnPort,
} from "../../../gen/panoptes/api/v1/device_pb";
import type { Behind as ApiBehind, Named as ApiNamed } from "../../../gen/panoptes/api/v1/search_pb";
import { portErrors, portPower, powerUnits } from "../../../parts/portHealth";
import type * as t from "./network";
import type { Named } from "./types";

const date = (at?: Timestamp): Date => (at ? timestampDate(at) : new Date(0));
const maybeDate = (at?: Timestamp): Date | undefined => at && timestampDate(at);
const named = (from?: ApiNamed): Named => ({ id: from?.id ?? "", name: from?.name ?? "" });
export const portRef = (from?: ApiPort): t.PortRef | undefined => from && { device: named(from.device), port: from.port, ...(from.somewhereBehind && { somewhereBehind: true }), ...(from.crowded && { crowded: true }), ...(from.nothingBetween && { nothingBetween: true }) };

const duplex = (mode: string): t.Duplex | undefined => (mode === "half" || mode === "full" ? mode : undefined);

const neighbor = ({ protocol, name, description, capabilities, port: theirs, mac, ips, device, known, med }: ApiNeighbor): t.Neighbor => ({
  protocol,
  name,
  description,
  capabilities,
  port: theirs,
  mac,
  ips,
  device: portRef(device),
  known: known && named(known),
  med: med && { itsOwn: med.itsOwn, phone: med.deviceClass === 3, maker: med.maker, model: med.model, hardware: med.hardwareRevision, firmware: med.firmwareRevision, software: med.softwareRevision, serial: med.serialNumber, asset: med.assetId },
});

export const location = (from: Device_Location): t.Location => ({
  at: portRef(from.port) ?? { device: named(), port: "" },
  vlan: from.vlan,
  vlanName: from.vlanName,
  mac: from.mac,
  from: date(from.from),
  to: maybeDate(from.to),
  lastSeen: date(from.lastSeenAt),
  current: from.current,
  neighbors: from.neighbors.map(neighbor),
  behind: behind(from.behind),
  several: from.severalOnPort,
  onAccessPoint: from.onAccessPoint,
  onRadio: from.onRadio,
  wifiNames: from.wifiNames,
  learnedWifiNames: from.learnedWifiNames,
  bitsPerSecond: Number(from.speedBps) || undefined,
  duplex: duplex(from.duplex),
  written: from.portDescription || undefined,
  power: portPower(from.power),
  taughtWifiNames: from.taughtWifiNames,
  accessPointWifiNames: from.accessPointWifiNames,
  moreAccessPointWifiNames: from.moreAccessPointWifiNames,
});

export const ownWifi = (from?: Device_OwnWifi): t.OwnWifi | undefined =>
  from && {
    name: from.name,
    since: date(from.since),
    last: date(from.lastAt),
    still: from.still,
    vlan: from.vlan,
    vlanName: from.vlanName,
    mac: from.mac,
    askedBy: { name: from.askedByName, address: from.askedByAddress, device: from.askedBy && named(from.askedBy), accessPoint: from.askedByAccessPoint },
  };

export const behind = (from?: ApiBehind): t.Behind | undefined =>
  from && { device: named(from.device), type: from.type || undefined, silent: from.tellsNobody, accessPoint: from.accessPoint, notRead: from.notRead, others: from.otherAccessPoints.map(named) };

export const move = ({ from, fromVlan, to, toVlan, roamed, fromAccessPoint, toAccessPoint }: TimelineEntry_Moved): t.Move => ({
  from: portRef(from),
  fromVlan,
  to: portRef(to),
  toVlan,
  roamed,
  fromPoint: fromAccessPoint && named(fromAccessPoint),
  toPoint: toAccessPoint && named(toAccessPoint),
});

export const switchOnPort = ({ port, byCrowd, wasType, computer, leadsTo, unasked }: TimelineEntry_SwitchOnPort): t.SwitchOnPort => ({
  port: portRef(port) ?? { device: named(), port: "" },
  byCrowd,
  wasType: wasType || undefined,
  ...(computer && { computer }),
  ...(leadsTo && { leadsTo: named(leadsTo) }),
  ...(unasked && { unasked }),
});

const brief = (from?: ApiBrief): t.Brief | undefined =>
  from && { type: from.type, maker: from.maker, makerProbable: from.makerProbable, person: from.person, personFullName: from.personFullName || undefined };

const connectedDevice = (from: ListConnectedResponse_Connected): t.ConnectedDevice => ({
  device: named(from.device),
  about: brief(from.about),
  mac: from.mac,
  vlan: from.vlan,
  vlanName: from.vlanName,
  at: portRef(from.port) ?? { device: named(), port: "" },
  onRadio: from.onRadio,
  wifiNames: from.wifiNames,
  learnedWifiNames: from.learnedWifiNames,
  taughtWifiNames: from.taughtWifiNames,
  since: date(from.since),
  lastSeen: date(from.lastSeenAt),
  nowAt: portRef(from.nowOn),
  nowBehind: behind(from.nowBehind),
});

export const connected = (from: ListConnectedResponse): t.Connected => ({
  places: from.places.map((p) => ({ at: portRef(p.port) ?? { device: named(), port: "" }, read: maybeDate(p.readAt), own: p.itsOwn, others: p.otherAccessPoints.map(named) })),
  now: from.now.map(connectedDevice),
  nowCount: from.nowCount,
  lately: from.lately.map(connectedDevice),
  latelyCount: from.latelyCount,
});

const stpPortStates = new Set<t.PortStpState>(["disabled", "blocking", "listening", "learning", "forwarding", "broken", "unknown"]);

const portStpState = (state: string): t.PortStpState => (stpPortStates.has(state as t.PortStpState) ? (state as t.PortStpState) : "unknown");

/** The same on a switch's own page and in the list of all ports. */
export const pluggedIn = (from?: GetSwitchResponse_PluggedIn): t.PluggedIn | undefined => from && { device: named(from.device), read: from.read, behind: from.behind };

export const switchPorts = (from: GetSwitchResponse): t.SwitchPorts => ({
  name: from.systemName,
  description: from.description,
  location: from.location,
  contact: from.contact,
  portsRead: maybeDate(from.portsReadAt),
  hostsRead: maybeDate(from.hostsReadAt),
  started: maybeDate(from.startedAt),
  spanningTree: from.spanningTree && {
    root: from.spanningTree.root && named(from.spanningTree.root),
    isRoot: from.spanningTree.isRoot,
    rootMac: from.spanningTree.rootMac,
    rootPriority: from.spanningTree.rootPriority,
    rootPort: from.spanningTree.rootPort,
    topologyChanged: maybeDate(from.spanningTree.topologyChangedAt),
    multipleTrees: from.spanningTree.multipleTrees,
    readAt: maybeDate(from.spanningTree.readAt),
  },
  vlans: from.vlans.map(({ id, name, addresses }) => ({ id, name, addresses: addresses.map(({ address, down }) => ({ address, down })) })),
  powerUnits: powerUnits(from.powerUnits),
  ports: from.ports.map((p) => ({
    name: p.name,
    description: p.description,
    alias: p.alias,
    physical: p.physical,
    lag: p.lag,
    admin: p.adminStatus,
    status: p.status,
    bitsPerSecond: Number(p.speedBps),
    duplex: duplex(p.duplex),
    pvid: p.pvid,
    tagged: p.taggedVlans,
    untagged: p.untaggedVlans,
    role: p.role === Role.EDGE ? "edge" : p.role === Role.UPLINK ? "uplink" : undefined,
    roleReason: p.roleReason,
    leadsTo: p.leadsTo && named(p.leadsTo),
    leadsOn: p.leadsOn,
    crowded: p.crowded,
    neighbors: p.neighbors.map(neighbor),
    pluggedIn: pluggedIn(p.pluggedIn),
    attached: p.attached.map(({ device, about, mac, vlan, current, lastSeenAt, somewhereBehind }) => ({ device: named(device), about: brief(about), mac, vlan, current, lastSeen: date(lastSeenAt), ...(somewhereBehind && { somewhereBehind }) })),
    attachedCount: p.attachedCount,
    spanningTree: p.spanningTree?.state
      ? { state: portStpState(p.spanningTree.state), since: maybeDate(p.spanningTree.since), rootPort: p.spanningTree.rootPort }
      : undefined,
    errors: portErrors(p.errors),
    power: portPower(p.power),
  })),
});

export const waiting = (from: ListWaitingAddressesResponse): t.Waiting => ({
  total: from.total,
  ranges: from.ranges.map(({ range, count, routers }) => ({ id: range?.id ?? "", count, routers: routers.map(named) })),
  routers: from.routers.map(({ router, infrastructureDeviceId, count, lastReadAt }) => ({
    router: named(router),
    switchId: infrastructureDeviceId,
    count,
    lastRead: maybeDate(lastReadAt),
  })),
  addresses: from.addresses.map(({ ip, addressSpace, since, lastAnsweredAt, until, routers }) => ({
    ip,
    space: named(addressSpace),
    since: date(since),
    lastAnswered: maybeDate(lastAnsweredAt),
    until: date(until),
    routers: routers.map(named),
  })),
});
