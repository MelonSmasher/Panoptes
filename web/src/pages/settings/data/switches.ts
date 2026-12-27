import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import type { EyeStatus_Collector } from "../../../gen/panoptes/api/v1/eye_pb";
import {
  GearGroup,
  GearMark,
  GearState,
  InfrastructureService,
  InfrastructureState,
  type Gear as ApiGear,
  type InfrastructureDevice,
  type InfrastructureSettings,
  type InfrastructureSuggestion,
  type InfrastructureDevice_Access,
  ManagementNetwork_Outdated,
  type ManagementNetwork,
  type SnmpLogin,
  type SnmpLogin_Device,
} from "../../../gen/panoptes/api/v1/infrastructure_pb";
import { SameDeviceService, type DeviceOutline } from "../../../gen/panoptes/api/v1/same_device_pb";
import type { Named as ApiNamed } from "../../../gen/panoptes/api/v1/search_pb";
import { sameDeviceServer } from "../../search/data/sameServer";
import type * as t from "./types";

type SwitchesApi = Pick<
  t.SettingsApi,
  | "switches" | "createSwitch" | "updateSwitch" | "deleteSwitch" | "testSwitch" | "readSwitchNow" | "approveSwitchMac" | "removeSwitchMac" | "switchReplaced" | "suggestions" | "dismissSuggestion" | "restoreSuggestion"
  | "outOfService" | "takeOutOfService" | "bringBack" | "compareSwitches" | "joinSwitches" | "keepSwitchesApart" | "switchDecisions" | "undoSwitchDecision"
  | "logins" | "createLogin" | "updateLogin" | "deleteLogin" | "shareLogin"
  | "managementNetworks" | "readsGear" | "addNetworks" | "leaveNetworkAlone" | "updateManagementNetwork" | "deleteManagementNetwork" | "gear" | "allGear" | "readGear" | "readGearOverV2c"
>;

/** Asks the server about switches, which its messages call infrastructure devices. */
export function switchesApi(transport: Transport): SwitchesApi {
  const api = createClient(InfrastructureService, transport);
  const devices = createClient(SameDeviceService, transport);
  const same = sameDeviceServer(transport);
  return {
    switches: async (signal) => (await api.listInfrastructureDevices({}, { signal })).devices.map(device),
    createSwitch: async (settings, access) =>
      device((await api.createInfrastructureDevice({ settings: writeSettings(settings), access: writeAccess(access) })).device),
    updateSwitch: async (infrastructureDeviceId, settings, access, revision) =>
      device(
        (await api.updateInfrastructureDevice({ infrastructureDeviceId, settings: writeSettings(settings), access: access && writeAccess(access), revision })).device,
      ),
    async deleteSwitch(infrastructureDeviceId) {
      await api.deleteInfrastructureDevice({ infrastructureDeviceId });
    },
    outOfService: async (signal) => (await api.listInfrastructureDevices({ outOfService: true }, { signal })).devices.map(device),
    takeOutOfService: async (infrastructureDeviceId) => device((await api.takeInfrastructureDeviceOutOfService({ infrastructureDeviceId })).device),
    bringBack: async (infrastructureDeviceId, pollerEyeId) => device((await api.bringInfrastructureDeviceBack({ infrastructureDeviceId, pollerEyeId })).device),
    async compareSwitches(deviceId, otherDeviceId, signal) {
      const { device: stays, other: goes, merged, swapped, bothAtOnce } = await devices.previewMerge({ deviceId, otherDeviceId }, { signal });
      const [one, other] = swapped ? [goes, stays] : [stays, goes];
      return { one: outline(one), other: outline(other), name: merged?.device?.name ?? "", atOnce: bothAtOnce };
    },
    joinSwitches: (deviceId, otherDeviceId) => same.merge(deviceId, otherDeviceId),
    keepSwitchesApart: (deviceId, otherDeviceId) => same.keepApart(deviceId, otherDeviceId),
    switchDecisions: async (deviceId, signal) => (await same.decisions(deviceId, signal)).decisions,
    async undoSwitchDecision(decision) {
      await same.undo(decision);
    },
    async testSwitch(infrastructureDeviceId, signal) {
      const { problem, system, profile, checks } = await api.testInfrastructureDevice({ infrastructureDeviceId }, { signal });
      return {
        problem: problem?.message,
        name: system?.name ?? "",
        description: system?.description ?? "",
        profile,
        checks: checks.map(({ method, vrf, state, message }) => ({ method, vrf, state: checkStates.find((s) => s === state) ?? "failed", message })),
      };
    },
    async readSwitchNow(infrastructureDeviceId) {
      const { started, alreadyRunning } = await api.pollInfrastructureDevice({ infrastructureDeviceId });
      return { started, running: alreadyRunning };
    },
    approveSwitchMac: async (infrastructureDeviceId, mac) =>
      device((await api.approveInfrastructureMac({ infrastructureDeviceId, mac })).device),
    removeSwitchMac: async (infrastructureDeviceId, mac) =>
      device((await api.removeInfrastructureMac({ infrastructureDeviceId, mac })).device),
    switchReplaced: async (infrastructureDeviceId) => device((await api.markInfrastructureDeviceReplaced({ infrastructureDeviceId })).device),
    async suggestions(signal) {
      const { suggestions, dismissed } = await api.listInfrastructureSuggestions({}, { signal });
      return { open: suggestions.map(suggestion), dismissed: dismissed.map(suggestion) };
    },
    async logins(signal) {
      const { logins, same } = await api.listSnmpLogins({}, { signal });
      return { all: logins.map(login), same: same.map((one) => ({ switches: one.devices.map(loginSwitch), access: shown(one.access), login: one.login && named(one.login) })) };
    },
    createLogin: async (name, access) => login((await api.createSnmpLogin({ name, access: writeAccess(access) })).login),
    updateLogin: async (loginId, name, access, shortPassphrasesAccepted = false, revision) =>
      login((await api.updateSnmpLogin({ loginId, name, access: access && writeAccess(access), shortPassphrasesAccepted, revision })).login),
    async deleteLogin(loginId) {
      await api.deleteSnmpLogin({ loginId });
    },
    shareLogin: async (infrastructureDeviceIds, into) =>
      login(
        (await api.putSnmpLoginsTogether({ infrastructureDeviceIds, into: "name" in into ? { case: "name", value: into.name } : { case: "loginId", value: into.loginId } })).login,
      ),
    managementNetworks: async (signal) => (await api.listManagementNetworks({}, { signal })).networks.map(managementNetwork),
    readsGear: async (signal) => (await api.listManagementNetworks({}, { signal })).readsGear,
    async addNetworks({ login, networks }) {
      const given = "id" in login ? { case: "loginId" as const, value: login.id } : { case: "newLogin" as const, value: { name: login.name, access: writeAccess(login.access) } };
      return (await api.addManagementNetworks({ login: given, networks: networks.map(({ cidr, spaceId }) => ({ cidr, addressSpaceId: spaceId })) })).networks.map(managementNetwork);
    },
    leaveNetworkAlone: async (managementNetworkId, alone) => managementNetwork((await api.leaveManagementNetworkAlone({ managementNetworkId, alone })).network),
    updateManagementNetwork: async (managementNetworkId, settings, revision) =>
      managementNetwork((await api.updateManagementNetwork({ managementNetworkId, settings: writeNetwork(settings), revision })).network),
    async deleteManagementNetwork(managementNetworkId) {
      await api.deleteManagementNetwork({ managementNetworkId });
    },
    async gear(managementNetworkId, signal) {
      const { gear: all, more, canRead, cannotRead, networkRevision, goesOn, paused, shortLogins, seesLittle, stopped } = await api.listGear({ managementNetworkId }, { signal });
      return {
        all: all.map(gear),
        more,
        canRead,
        cannotRead,
        stopped,
        revision: networkRevision,
        goesOn: { since: goesOn?.since && timestampDate(goesOn.since), logins: goesOn?.logins.map(named) ?? [], eyes: goesOn?.eyes.map(named) ?? [] },
        paused: paused.map(({ login, until, refusedBy }) => ({ login: named(login), until: until ? timestampDate(until) : new Date(0), refusedBy })),
        shortLogins: shortLogins.map(named),
        seesLittle,
      };
    },
    async allGear(signal) {
      const { networks } = await api.listAllGear({}, { signal });
      return Object.fromEntries(networks.map((n) => [n.managementNetworkId, { all: n.gear.map(gear), more: n.more, isPaused: n.paused }]));
    },
    async readGear(managementNetworkId, networkRevision, choices, tryAgainLoginIds, shortPassphrasesAccepted, handOverKeys) {
      const { reading, changed } = await api.readGear({ managementNetworkId, networkRevision, choices, tryAgainLoginIds, shortPassphrasesAccepted, handOverKeys });
      return { reading, changed: changed.map(gear) };
    },
    async readGearOverV2c(managementNetworkId, networkRevision, loginId, read, leave) {
      const choice = ({ address, mac, eyeId, routed }: t.V2cChoice) => ({ ipAddress: address, mac, eyeId, routed });
      const { reading, notRead } = await api.readGearOverV2C({ managementNetworkId, networkRevision, loginId, choices: read.map(choice), leave: leave.map(choice) });
      return { reading, notRead: notRead.map(({ ipAddress, why, help }) => ({ address: ipAddress, why, help })) };
    },
    async dismissSuggestion(suggestionId) {
      await api.dismissInfrastructureSuggestion({ suggestionId });
    },
    async restoreSuggestion(suggestionId) {
      await api.restoreInfrastructureSuggestion({ suggestionId });
    },
  };
}

const outline = (from?: DeviceOutline): t.SwitchOutline => ({
  deviceId: from?.device?.id ?? "",
  macs: (from?.macAddresses ?? []).map(({ mac, vendor }) => ({ mac, vendor })),
  firstSeen: from?.firstSeenAt && timestampDate(from.firstSeenAt),
  lastSeen: from?.lastSeenAt && timestampDate(from.lastSeenAt),
});

const gearStates: Partial<Record<GearState, t.GearState>> = {
  [GearState.READ]: "read",
  [GearState.OUT_OF_SERVICE]: "away",
  [GearState.WAITS]: "waits",
  [GearState.LEFT_ALONE]: "alone",
  [GearState.TRYING]: "trying",
  [GearState.REFUSED]: "refused",
  [GearState.UNREACHABLE]: "unreachable",
  [GearState.UNCLEAR]: "unclear",
  [GearState.NOT_WANTED]: "left",
  [GearState.KNOWN]: "known",
};
const gearGroups: Partial<Record<GearGroup, t.Gear["group"]>> = { [GearGroup.SURE]: "sure", [GearGroup.MAYBE]: "maybe", [GearGroup.NOT_NOW]: "not_now" };
const gearMarks: Partial<Record<GearMark, t.GearMark>> = {
  [GearMark.LLDP]: "lldp",
  [GearMark.CDP]: "cdp",
  [GearMark.EDP]: "edp",
  [GearMark.CLASSIFIED]: "classified",
  [GearMark.CHOSEN]: "chosen",
  [GearMark.MAC_MAKER]: "mac_maker",
  [GearMark.ENGINE_MAKER]: "engine_maker",
  [GearMark.IN_NETWORK]: "in_network",
};

const gear = (g: ApiGear): t.Gear => ({
  key: g.key,
  scheduled: g.scheduled,
  needsPerson: g.needsPerson,
  gaveUp: g.gaveUp,
  addresses: g.ipAddresses,
  name: g.name,
  kind: g.kind,
  maker: g.maker,
  mac: g.mac,
  deviceId: g.device?.id ?? "",
  firstSeen: g.firstSeenAt && timestampDate(g.firstSeenAt),
  record: g.record && named(g.record),
  // One that this app doesn't know isn't one to do something about.
  state: gearStates[g.state] ?? "alone",
  why: g.why,
  help: g.help,
  marks: g.marks.flatMap((m) => gearMarks[m] ?? []),
  group: gearGroups[g.group],
  ticked: g.ticked,
  triedBy: g.triedBy && named(g.triedBy),
  triedAddress: g.triedAddress || undefined,
  triedAt: g.triedAt && timestampDate(g.triedAt),
  nextTry: g.nextTryAt && timestampDate(g.nextTryAt),
  looksLike: g.looksLike && named(g.looksLike),
  bothAnswer: g.bothAnswer,
  v2c: g.v2c && { address: g.v2c.ipAddress, mac: g.v2c.mac, logins: g.v2c.logins.map(named), eye: g.v2c.eye && named(g.v2c.eye), routed: g.v2c.routed, forAddress: g.v2c.forAddress, answersV3: g.v2c.answersV3, cannot: g.v2c.cannot, help: g.v2c.help },
  handOverKey: g.handOverKey,
  handOverProblem: g.handOverProblem,
});

const outdated: Partial<Record<ManagementNetwork_Outdated, t.ManagementNetwork["outdated"]>> = { [ManagementNetwork_Outdated.LOGIN]: "login", [ManagementNetwork_Outdated.EYE]: "eye" };

function managementNetwork(from?: ManagementNetwork): t.ManagementNetwork {
  if (!from) throw new Error("the server's answer is missing what it's about");
  const { cidr = "", addressSpaceId = "", siteId = "", loginIds = [], eyeIds = [], readV2cByItself = false } = from.settings ?? {};
  return {
    id: from.managementNetworkId,
    settings: { cidr, spaceId: addressSpaceId, siteId, loginIds, eyeIds, sendsV2c: readV2cByItself },
    space: named(from.addressSpace),
    site: named(from.site),
    logins: from.logins.map(named),
    eyes: from.eyes.map(named),
    because: from.because.map(named),
    goesOn: from.goesOn,
    sendsV2c: from.sendsV2c,
    outdated: outdated[from.outdated],
    revision: from.revision || undefined,
    since: from.readsByItselfSince && timestampDate(from.readsByItselfSince),
    leftAloneAt: from.leftAloneAt && timestampDate(from.leftAloneAt),
  };
}

const writeNetwork = ({ cidr, spaceId, siteId, loginIds, eyeIds, sendsV2c = false }: t.ManagementNetworkSettings) => ({
  cidr,
  addressSpaceId: spaceId,
  siteId,
  loginIds,
  eyeIds,
  readV2cByItself: sendsV2c,
});

const checkStates = ["ok", "empty", "missing", "failed", "skipped"] as const;

const states: Partial<Record<InfrastructureState, t.SwitchState>> = {
  [InfrastructureState.UNSPECIFIED]: "waiting",
  [InfrastructureState.OFF]: "off",
  [InfrastructureState.WAITING]: "waiting",
  [InfrastructureState.OK]: "ok",
  [InfrastructureState.WARNING]: "warning",
  [InfrastructureState.ERROR]: "error",
  [InfrastructureState.EXCLUDED]: "excluded",
};

export const named = (from?: ApiNamed): t.Named => ({ id: from?.id ?? "", name: from?.name ?? "" });

export const shown = (from?: InfrastructureDevice_Access): t.ShownAccess => ({
  version: from?.version ?? "",
  user: from?.username ?? "",
  auth: from?.authProtocol ?? "",
  priv: from?.privProtocol ?? "",
  inUse: from?.versionInUse === from?.version ? undefined : from?.versionInUse || undefined,
});

const loginSwitch = (from: SnmpLogin_Device): t.LoginSwitch => ({
  id: from.infrastructureDeviceId,
  name: from.name,
  address: from.address,
  eye: from.poller && named(from.poller),
  network: from.network,
  outOfService: from.outOfService || undefined,
  waiting: from.waiting && {
    why: from.waiting.why,
    help: from.waiting.help,
    readWithOld: from.waiting.readWithOld,
    oldStopped: from.waiting.oldStopped,
    tried: from.waiting.triedAt && timestampDate(from.waiting.triedAt),
  },
});

function login(from?: SnmpLogin): t.Login {
  if (!from) throw new Error("the server's answer is missing what it's about");
  return { id: from.loginId, name: from.name, access: shown(from.access), warnings: from.warnings, switches: from.devices.map(loginSwitch), revision: from.revision || undefined };
}

function device(from?: InfrastructureDevice): t.Switch {
  if (!from) throw new Error("the server's answer is missing what it's about");
  const { access } = from;
  return {
    id: from.infrastructureDeviceId,
    settings: settings(from.settings),
    site: named(from.site),
    space: named(from.addressSpace),
    poller: from.poller && named(from.poller),
    deviceId: from.deviceId,
    access: access && { ...shown(access), login: access.login && named(access.login) },
    warnings: from.warnings,
    state: states[from.state] ?? "warning",
    message: from.message,
    collectors: from.collectors.map(collector),
    answeredV3: from.answeredV3,
    approvedMacs: from.approvedMacs,
    currentMac: from.currentMac || undefined,
    macMismatch: from.macMismatch,
    // An older API may return the eye's shortened message without the closing parenthesis.
    multipleAnswers:
      from.multipleAnswers ||
      (from.macMismatch && (from.message.includes("answering for this address at once") || from.message.includes("belongs to another device now, or to two at once"))),
    maybeReplaced: from.maybeReplaced,
    added: from.createdAt ? timestampDate(from.createdAt) : new Date(0),
    found: from.found,
    displaced: from.displacedAt && timestampDate(from.displacedAt),
    retiredAfterDays: from.retiredAfterDays || undefined,
    replacedBy: from.replacedBy && named(from.replacedBy),
    decides: from.decidesAt && timestampDate(from.decidesAt),
    needsPerson: from.needsPerson,
    outSince: from.outOfServiceAt && timestampDate(from.outOfServiceAt),
    revision: from.revision || undefined,
  };
}

const settings = (from?: InfrastructureSettings): t.SwitchSettings => ({
  name: from?.name ?? "",
  address: from?.address ?? "",
  port: from?.port || 161,
  siteId: from?.siteId ?? "",
  spaceId: from?.addressSpaceId ?? "",
  eyeId: from?.pollerEyeId ?? "",
  profile: from?.profile || "auto",
  vrfs: (from?.vrfs ?? []).map(({ name, addressSpaceId, context }) => ({ name, spaceId: addressSpaceId, context })),
  topologyMinutes: from?.topologyMinutes ?? 0,
  fdbMinutes: from?.fdbMinutes ?? 0,
  neighborsMinutes: from?.neighborsMinutes ?? 0,
  carefulNeighbors: from?.carefulNeighbors === "anyway" || from?.carefulNeighbors === "never" ? from.carefulNeighbors : "",
  ports: (from?.ports ?? []).map(({ name, treatAs }) => ({ name, treatAs: treatAs === "uplink" ? "uplink" : "edge" })),
});

const writeSettings = ({ spaceId, eyeId, vrfs, ...rest }: t.SwitchSettings) => ({
  ...rest,
  addressSpaceId: spaceId,
  pollerEyeId: eyeId,
  vrfs: vrfs.map((vrf) => ({ name: vrf.name, addressSpaceId: vrf.spaceId, context: vrf.context })),
});

export function writeAccess(access: t.SnmpAccess) {
  if (access.version === "login") return { kind: { case: "loginId" as const, value: access.id } };
  if (access.version === "v2c") return { kind: { case: "community" as const, value: { community: access.community, byVrf: access.byVrf } } };
  const { user, auth, authPassphrase, priv, privPassphrase } = access;
  return { kind: { case: "user" as const, value: { name: user, authProtocol: auth, authPassphrase, privProtocol: priv, privPassphrase } } };
}

const suggestion = (from: InfrastructureSuggestion): t.SwitchSuggestion => ({
  id: from.suggestionId,
  name: from.name,
  description: from.description,
  capabilities: from.capabilities,
  mac: from.mac,
  addresses: from.addresses,
  settings: settings(from.settings),
  heard: from.heard.map(({ device, eye, port, protocol }) => ({ by: named(device ?? eye), port, protocol })),
  lastSeen: from.lastSeen ? timestampDate(from.lastSeen) : new Date(0),
});

const collectorStates = ["ok", "warning", "error", "disabled"] as const;

/** How one way of collecting does, on an eye or for a switch. */
export const collector = (c: EyeStatus_Collector): t.Collector => ({
  method: c.method,
  range: c.range && named(c.range),
  device: c.device && named(c.device),
  interface: c.interface,
  // One that this app doesn't know is worth a look.
  state: collectorStates.find((state) => state === c.state) ?? "warning",
  message: c.message,
  since: c.since && timestampDate(c.since),
  lastFinished: c.lastFinishedAt && timestampDate(c.lastFinishedAt),
  running: c.running,
  intervalMinutes: c.intervalMinutes,
  egress: c.egressInterface,
});
