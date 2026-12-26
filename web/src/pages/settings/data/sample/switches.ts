import { Code, ConnectError } from "@connectrpc/connect";
import { sampleGear } from "./gear";
import { contains, parseAddress, parseNetwork } from "../../../search/data/sample/net";
import type { GearInShort, Collector, Decision, Eye, Login, ManagementNetwork, ManagementNetworkSettings, LoginSwitch, Named, Network, SettingsApi, SnmpAccess, SnmpCredentials, Switch, SwitchSettings, SwitchSuggestion } from "../types";

const minute = 60_000;
const day = 24 * 60 * minute;

type SwitchesApi = Pick<
  SettingsApi,
  | "switches" | "createSwitch" | "updateSwitch" | "deleteSwitch" | "testSwitch" | "readSwitchNow" | "approveSwitchMac" | "removeSwitchMac" | "switchReplaced" | "suggestions" | "dismissSuggestion" | "restoreSuggestion"
  | "outOfService" | "takeOutOfService" | "bringBack" | "compareSwitches" | "joinSwitches" | "keepSwitchesApart" | "switchDecisions" | "undoSwitchDecision"
  | "logins" | "createLogin" | "updateLogin" | "deleteLogin" | "shareLogin"
  | "managementNetworks" | "readsGear" | "addNetworks" | "leaveNetworkAlone" | "updateManagementNetwork" | "deleteManagementNetwork" | "gear" | "allGear" | "readGear" | "readGearOverV2c" | "readGearOverV2c"
>;

export const newSwitch: SwitchSettings = {
  name: "",
  address: "",
  port: 161,
  siteId: "",
  spaceId: "",
  eyeId: "",
  profile: "auto",
  vrfs: [],
  topologyMinutes: 0,
  fdbMinutes: 0,
  neighborsMinutes: 0,
  carefulNeighbors: "",
  ports: [],
};

/** What an eye says about a switch of Extreme's with an old version. */
const tooOldForEDP =
  "not asked, because this version of EXOS can crash when it's asked for this (CFD-12951, CFD-14139); update the switch to 32.7.3 or newer to see neighbors that only speak EDP";

/** Switches for the sample's networks, and one that nobody has added yet. */
export function sampleSwitches({ now, empty, full = false, byHand = false, each = 0, network, eyes }: { each?: number; now: number; empty: boolean; full?: boolean; byHand?: boolean | "one"; network: Network; eyes: Eye[] }): SwitchesApi {
  const refuse = (message: string, code = Code.InvalidArgument) => new ConnectError(message, code);
  const ago = (ms: number) => new Date(now - ms);
  const collector = (method: string, more: Partial<Collector> = {}): Collector => ({
    method,
    interface: "",
    state: "ok",
    message: "",
    lastFinished: ago(4 * minute),
    running: false,
    intervalMinutes: method === "snmp_fdb" ? 5 : 15,
    egress: "",
    ...more,
  });
  let made = 0;

  const named = (from: Named): Named => ({ id: from.id, name: from.name });
  const siteOf = (settings: SwitchSettings) => network.sites.find((s) => s.id === settings.siteId) ?? network.sites.find((s) => s.id === eyes.find((e) => e.id === settings.eyeId)?.site.id);
  function build(id: string, given: SwitchSettings): Pick<Switch, "id" | "settings" | "site" | "space" | "poller"> {
    if (!parseAddress(given.address)) throw refuse(`"${given.address}" isn't an IP address, such as 192.0.2.1`);
    const site = siteOf(given);
    if (!site) throw refuse("it needs a site, or an eye that polls it");
    const space = network.spaces.find((s) => s.id === given.spaceId) ?? site.space;
    const eye = eyes.find((e) => e.id === given.eyeId);
    return { id, settings: { ...given, siteId: site.id, spaceId: space.id }, site: named(site), space: named(space), poller: eye && named(eye) };
  }
  const logins: { id: string; name: string; access: SnmpCredentials }[] = [];
  /** What each switch is read with. The server compares credentials too, and never says what they are. */
  const read = new Map<string, SnmpAccess>();
  const shown = (access: SnmpAccess): Pick<Switch, "access" | "warnings"> => {
    if (access.version !== "login") return shownOwn(access);
    const { id, name, access: own } = findLogin(access.id);
    const { access: about, warnings } = shownOwn(own);
    return { access: about && { ...about, login: { id, name } }, warnings };
  };
  function findLogin(id: string) {
    const found = logins.find((l) => l.id === id);
    if (!found) throw refuse("there's no such login", Code.NotFound);
    return found;
  }
  const shownOwn = (access: SnmpCredentials): Pick<Switch, "access" | "warnings"> =>
    access.version === "v3"
      ? { access: { version: "v3", user: access.user, auth: access.auth, priv: access.priv }, warnings: [] }
      : {
          access: { version: "v2c", user: "", auth: "", priv: "" },
          warnings: ["SNMPv2c isn't encrypted, so anybody who can listen in gets the community string."],
        };
  const secret: SnmpCredentials = { version: "v3", user: "panoptes", auth: "sha256", authPassphrase: "", priv: "aes128", privPassphrase: "" };
  const fresh = (settings: SwitchSettings): Pick<Switch, "deviceId" | "state" | "message" | "collectors" | "answeredV3" | "approvedMacs" | "macMismatch" | "maybeReplaced" | "added"> => ({
    deviceId: "",
    added: new Date(),
    answeredV3: false,
    approvedMacs: [],
    macMismatch: false,
    maybeReplaced: false,
    state: settings.eyeId ? "waiting" : "off",
    message: "",
    collectors: [],
  });

  const methods = ["snmp_system", "snmp_interfaces", "snmp_fdb", "snmp_neighbors", "snmp_lldp", "snmp_cdp"];
  const switches: Switch[] = empty
    ? []
    : [
        {
          ...build("switch_office", { ...newSwitch, name: "sw-office", address: "192.0.2.8", eyeId: "eye_eye-office", ports: [{ name: "Gi1/0/9", treatAs: "edge" }] }),
          ...shown(secret),
          deviceId: "dev_sw_office",
          added: ago(11 * day),
          answeredV3: true,
          approvedMacs: [],
          macMismatch: false,
          maybeReplaced: false,
          state: "ok",
          message: "",
          collectors: methods.map((m) => collector(m)),
        },
        {
          ...build("switch_warehouse", { ...newSwitch, name: "sw-warehouse", address: "198.51.100.8", eyeId: "eye_eye-warehouse", profile: "cisco-ios" }),
          ...shown({ version: "v2c", community: "", byVrf: {} }),
          deviceId: "dev_sw_warehouse",
          added: ago(400 * day),
          answeredV3: false,
          approvedMacs: [],
          macMismatch: false,
          maybeReplaced: false,
          state: "error",
          message: "it hasn't answered for 2 hours",
          collectors: methods.map((m) => collector(m, { state: "error", message: "no answer", lastFinished: ago(130 * minute) })),
        },
        {
          ...build("switch_west", { ...newSwitch, name: "sw-west", address: "198.51.100.7", eyeId: "eye_eye-warehouse" }),
          ...shown({ version: "v2c", community: "of the west wing", byVrf: {} }),
          deviceId: "",
          added: ago(700 * day),
          answeredV3: false,
          approvedMacs: [],
          macMismatch: false,
          maybeReplaced: false,
          state: "ok",
          message: "",
          collectors: [...methods.filter((m) => m !== "snmp_cdp"), "snmp_edp"].map((m) => collector(m, m === "snmp_edp" ? { message: tooOldForEDP } : {})),
        },
      ];
  // One was added again under another name, and nobody has said yet that it's the same. The other one was never read.
  const unread = (one: ReturnType<typeof build>) => ({ ...one, poller: undefined, settings: { ...one.settings, eyeId: "" } });
  const out: Switch[] = empty
    ? []
    : [
        {
          ...unread(build("switch_office_before", { ...newSwitch, name: "sw-office-old", address: "192.0.2.8", eyeId: "eye_eye-office" })),
          ...shown(secret),
          ...fresh(newSwitch),
          deviceId: "dev_sw_office_before",
          added: ago(400 * day),
          answeredV3: true,
          outSince: ago(12 * day),
        },
        {
          ...unread(build("switch_attic", { ...newSwitch, name: "sw-attic", address: "192.0.2.10", eyeId: "eye_eye-office" })),
          ...shown({ version: "v2c", community: "", byVrf: {} }),
          ...fresh(newSwitch),
          outSince: ago(95 * day),
        },
      ];
  /** Who read those before. */
  const lastEye = new Map(out.map((s) => [s.id, "eye_eye-office"]));
  const decided: { decision: Decision; about: string; undo(): void }[] = [];
  const outlines: Record<string, { macs: { mac: string; vendor: string }[]; firstSeen: Date; lastSeen: Date }> = {
    dev_sw_office: { macs: [{ mac: "00:00:5e:00:53:f1", vendor: "Northgate Networks" }], firstSeen: ago(11 * day), lastSeen: ago(minute) },
    dev_sw_office_before: { macs: [{ mac: "00:00:5e:00:53:f3", vendor: "Northgate Networks" }], firstSeen: ago(400 * day), lastSeen: ago(12 * day) },
    dev_sw_warehouse: { macs: [{ mac: "00:00:5e:00:53:f0", vendor: "Northgate Networks" }], firstSeen: ago(400 * day), lastSeen: ago(130 * minute) },
  };
  const byDevice = (id: string) => {
    const found = [...switches, ...out].find((s) => s.deviceId === id);
    if (!found) throw refuse("there's no such device", Code.NotFound);
    return found;
  };
  function pairOf(a: string, b: string) {
    const [one, other] = [byDevice(a), byDevice(b)];
    if (one.site.id !== other.site.id) throw refuse(`one is at ${one.site.name} and the other at ${other.site.name}, so they can't be the same device`, Code.FailedPrecondition);
    // The one in service goes on, or else the one that was added first.
    const first = other.added < one.added ? other : one;
    const kept = Boolean(one.outSince) !== Boolean(other.outSince) ? (one.outSince ? other : one) : first;
    return { one, other, kept, part: kept === one ? other : one };
  }
  const decide = (what: Decision["what"], about: string, other: Named, undo: () => void) => {
    const decision: Decision = { id: `decided_${++made}`, at: new Date(), by: "you", what, other, macs: outlines[other.id]?.macs.map((m) => m.mac) ?? [], ips: [], canUndo: true };
    decided.unshift({ decision, about, undo });
    return decision.id;
  };
  const heard = (by: Named, port: string) => ({ by, port, protocol: "lldp" });
  let open: SwitchSuggestion[] = empty
    ? []
    : [
        {
          id: "suggestion_lab",
          name: "sw-lab",
          description: "Northgate NX-24, version 7.4",
          capabilities: ["bridge"],
          mac: "00:00:5e:00:53:c8",
          addresses: ["192.0.2.9"],
          settings: { ...newSwitch, name: "sw-lab", address: "192.0.2.9", spaceId: "aspace_main", eyeId: "eye_eye-office" },
          heard: [heard({ id: "dev_sw_office", name: "sw-office" }, "Gi1/0/23")],
          lastSeen: ago(3 * minute),
        },
        {
          // Its eye knows two address spaces that this could be in, so the server leaves that and the address out.
          id: "suggestion_yard",
          name: "sw-yard",
          description: "Northgate NX-8, version 7.2",
          capabilities: ["bridge", "wlan_access_point"],
          mac: "00:00:5e:00:53:ca",
          addresses: ["198.51.100.14", "2001:db8:a::14"],
          settings: { ...newSwitch, name: "sw-yard", eyeId: "eye_eye-office" },
          heard: [heard({ id: "eye_eye-office", name: "eye-office" }, "vlan30")],
          lastSeen: ago(5 * minute),
        },
        {
          id: "suggestion_odd",
          name: "<b>core</b>\u202e",
          description: "",
          capabilities: ["router"],
          mac: "00:00:5e:00:53:c9",
          addresses: [],
          settings: { ...newSwitch, name: "core", spaceId: "aspace_main", eyeId: "eye_eye-warehouse" },
          heard: [heard({ id: "eye_eye-warehouse", name: "eye-warehouse" }, "eth0")],
          lastSeen: ago(2 * day),
        },
      ];
  let dismissed: SwitchSuggestion[] = [];
  read.set("switch_office", secret);
  read.set("switch_warehouse", { version: "v2c", community: "", byVrf: {} });

  /** The switches that haven't taken their login since it was changed. */
  const waiting = new Map<string, NonNullable<LoginSwitch["waiting"]>>();
  if (byHand) {
    const set = (id: string, name: string, address: string, eyeId: string, access: SnmpCredentials, more: Partial<Switch> = {}, port = 161) => {
      read.set(id, access);
      switches.push({ ...build(id, { ...newSwitch, name, address, port, eyeId }), ...shown(access), ...fresh(newSwitch), added: ago(300 * day), state: "ok", answeredV3: access.version === "v3", collectors: methods.map((m) => collector(m)), ...more });
    };
    const dock: SnmpCredentials = byHand === "one" ? secret : { ...secret, user: "dock" };
    const [office, warehouse] = ["eye_eye-office", "eye_eye-warehouse"];
    switches.length = 0;
    out.length = 0;
    set("h1", "sw-office", "192.0.2.8", office, secret, { deviceId: "dev_sw_office" });
    set("h2", "sw-rack-1", "192.0.2.21", office, secret);
    set("h3", "sw-rack-2", "192.0.2.22", office, secret);
    set("h4", "ap-lobby", "192.0.2.23", office, secret);
    set("h5", "sw-dock", "198.51.100.21", warehouse, dock);
    set("h6", "sw-yard", "198.51.100.22", warehouse, dock);
    set("h7", "sw-old", "198.51.100.8", warehouse, { version: "v2c", community: "x", byVrf: {} }, { deviceId: "dev_sw_warehouse" });
    set("h8", "gw-tunnel", "192.0.2.24", office, secret, {}, 1161);
  }

  const ofLogin = ({ id, settings, poller }: Switch): LoginSwitch => ({
    id,
    name: settings.name,
    address: settings.address,
    eye: poller,
    network: network.ranges.find((r) => contains(parseNetwork(r.settings.cidr)!, parseAddress(settings.address)!))?.settings.cidr ?? "",
    waiting: waiting.get(id),
  });
  const byName = <T extends Named>(list: T[]) => list.toSorted((a, b) => a.name.localeCompare(b.name));
  const taking = (id: string) => switches.filter((s) => s.access?.login?.id === id);
  const buildLogin = ({ id, name, access }: (typeof logins)[number]): Login => ({ id, name, access: shownOwn(access).access!, warnings: shownOwn(access).warnings, switches: byName(taking(id).map(ofLogin)) });
  const free = (name: string, id?: string) => {
    if (logins.some((l) => l.name === name && l.id !== id)) throw refuse(`there's already a login called "${name}"`, Code.AlreadyExists);
    return name;
  };

  function find(id: string): Switch {
    const found = switches.find((s) => s.id === id);
    if (!found) throw refuse("there's no such device", Code.NotFound);
    return found;
  }
  const managed: ManagementNetwork[] = [];
  const pickState = (was?: ManagementNetwork) => was && { because: was.because, since: was.since, ...(was.leftAloneAt && { leftAloneAt: was.leftAloneAt }) };
  function manage(id: string, given: ManagementNetworkSettings): ManagementNetwork {
    if (!parseNetwork(given.cidr)) throw refuse(`"${given.cidr}" isn't a network, such as 192.0.2.0/24`);
    if (given.loginIds.length === 0) throw refuse("choose the login that gear there takes");
    if (given.eyeIds.length === 0) throw refuse("choose the eye that reads gear there");
    if (managed.some((m) => m.id !== id && m.settings.cidr === given.cidr)) throw refuse(`${given.cidr} overlaps with ${given.cidr}, which has been added already`, Code.AlreadyExists);
    const by = given.eyeIds.map((eye) => eyes.find((e) => e.id === eye)!);
    const site = network.sites.find((s) => s.id === given.siteId) ?? network.sites.find((s) => s.id === by[0]!.site.id)!;
    const space = network.spaces.find((s) => s.id === given.spaceId) ?? site.space;
    return { id, settings: { ...given, siteId: site.id, spaceId: space.id }, site: named(site), space: named(space), logins: given.loginIds.map(findLogin).map(named), eyes: by.map(named), because: [], goesOn: true, revision: `revision_${++made}`, since: new Date(), ...pickState(managed.find((m) => m.id === id)) };
  }
  if (byHand) {
    // Where gear was set up by hand, more is looked for with the same login.
    logins.push({ id: "login_own", name: "Switches", access: secret });
    managed.push({ ...manage("managed_office", { cidr: "192.0.2.0/24", spaceId: "", siteId: "", loginIds: ["login_own"], eyeIds: ["eye_eye-office"] }), because: ["h1", "h2", "h3", "h4"].map((id) => ({ id, name: find(id).settings.name })) });
  }
  const gear = sampleGear({
    read: () => switches.map(({ id, deviceId, settings: { name, address, port } }) => ({ id, deviceId, name, address, port })),
    isV2c: (loginId) => findLogin(loginId).access.version === "v2c",
    async add(name, address, network, loginId) {
      const settings = { ...newSwitch, name, address, siteId: network.site.id, spaceId: network.space.id, eyeId: network.eyes[0]!.id };
      const access = { version: "login" as const, id: loginId };
      const added = { ...build(`switch_new-${++made}`, settings), ...shown(access), ...fresh(settings) };
      read.set(added.id, access);
      switches.push({ ...added, found: true });
      return { id: added.id, name };
    },
  }, full, each);
  const managedBy = (id: string) => {
    const one = managed.find((m) => m.id === id);
    if (!one) throw refuse("there's no such network with gear", Code.NotFound);
    return one;
  };
  return {
    managementNetworks: async () => structuredClone(managed),
    readsGear: async () => true,
    async addNetworks({ login, networks }) {
      let loginId = "id" in login ? login.id : "";
      const some = networks.map(({ cidr, spaceId }) => ({ cidr, spaceId, siteId: "", loginIds: [loginId || "new"], eyeIds: [(eyes.find((e) => network.ranges.some((r) => r.settings.cidr === cidr && (!spaceId || r.space.id === spaceId) && r.settings.eyeId === e.id)) ?? eyes[0]!).id] }));
      if ("name" in login) {
        loginId = `login_new-${++made}`;
        logins.push({ id: loginId, name: free(login.name), access: login.access });
      }
      const added = some.map((given) => manage(`managed_${++made}`, { ...given, loginIds: [loginId] }));
      managed.push(...added);
      return structuredClone(added);
    },
    async leaveNetworkAlone(id, alone) {
      const { leftAloneAt: _, ...one } = managedBy(id);
      const next = alone ? { ...one, leftAloneAt: new Date() } : one;
      managed.splice(managed.findIndex((m) => m.id === id), 1, next);
      return structuredClone(next);
    },
    async updateManagementNetwork(id, given, revision) {
      if (revision && revision !== managedBy(id).revision) throw refuse("somebody has changed this since you opened it", Code.Aborted);
      return structuredClone(Object.assign(managed.find((m) => m.id === id)!, manage(id, given)));
    },
    async deleteManagementNetwork(id) {
      managed.splice(managed.findIndex((m) => m.id === id), 1);
    },
    async gear(id) {
      await gear.goOn(managedBy(id));
      return gear.list(managedBy(id));
    },
    async allGear() {
      const lists: Record<string, GearInShort> = {};
      for (const one of managed) {
        await gear.goOn(one);
        const { all, more, paused } = gear.list(one);
        lists[one.id] = { all, more, isPaused: paused.length > 0 };
      }
      return lists;
    },
    readGearOverV2c: (id, revision, loginId, chosen, leave) => gear.pressV2c(managedBy(id), revision, loginId, chosen, leave),
    readGear: (id, revision, choices, tryAgain, _, handOver) => gear.press(managedBy(id), revision, choices, tryAgain, handOver),
    switches: async () => structuredClone(switches.toSorted((a, b) => a.settings.name.localeCompare(b.settings.name)).map((s) => ({ ...s, needsPerson: ["error", "warning", "off"].includes(s.state) }))),
    async createSwitch(settings, access) {
      const added = { ...build(`switch_new-${++made}`, settings), ...shown(access), ...fresh(settings) };
      read.set(added.id, access);
      switches.push(added);
      open = open.filter((s) => !s.addresses.includes(settings.address));
      return structuredClone(added);
    },
    async updateSwitch(id, settings, access) {
      const was = find(id);
      const next = build(id, settings);
      if (!access && !was.access?.login && (was.settings.address !== settings.address || was.settings.port !== settings.port || was.space.id !== next.space.id)) {
        throw refuse("the login has to be entered again when the address, its address space or the port changes");
      }
      if (access) read.set(id, access);
      return structuredClone(Object.assign(was, next, access && shown(access), !settings.eyeId && { state: "off", message: "", collectors: [] }));
    },
    async deleteSwitch(id) {
      const past = out.findIndex((s) => s.id === id);
      if (past >= 0) out.splice(past, 1);
      else switches.splice(switches.indexOf(find(id)), 1);
    },
    outOfService: async () => structuredClone(out.toSorted((a, b) => b.outSince!.getTime() - a.outSince!.getTime())),
    async takeOutOfService(id) {
      const kept = out.find((s) => s.id === id);
      if (kept) return structuredClone(Object.assign(kept, { retiredAfterDays: undefined, message: "" }));
      const one = find(id);
      switches.splice(switches.indexOf(one), 1);
      lastEye.set(id, one.settings.eyeId);
      out.push(Object.assign(one, unread(one), { outSince: new Date(), state: "off" as const, message: "", collectors: [] }));
      return structuredClone(one);
    },
    async bringBack(id, eyeId) {
      const one = out.find((s) => s.id === id);
      if (!one) throw refuse("there's no such device", Code.NotFound);
      const taken = switches.find((s) => s.settings.name === one.settings.name || (s.space.id === one.space.id && s.settings.address === one.settings.address));
      if (taken) throw refuse(`${taken.settings.name} has its name or its address now`, Code.AlreadyExists);
      const settings = { ...one.settings, eyeId: eyeId || lastEye.get(id) || "" };
      out.splice(out.indexOf(one), 1);
      switches.push(Object.assign(one, build(id, settings), { outSince: undefined, state: settings.eyeId ? ("waiting" as const) : ("off" as const) }));
      return structuredClone(one);
    },
    async compareSwitches(a, b) {
      const { one, other, kept } = pairOf(a, b);
      return structuredClone({ one: { deviceId: a, macs: [], ...outlines[a] }, other: { deviceId: b, macs: [], ...outlines[b] }, name: kept.settings.name, atOnce: !one.outSince && !other.outSince });
    },
    async joinSwitches(a, b) {
      const { kept, part } = pairOf(a, b);
      if (part.outSince) out.splice(out.indexOf(part), 1);
      else {
        switches.splice(switches.indexOf(part), 1);
        lastEye.set(part.id, part.settings.eyeId);
        Object.assign(part, unread(part), { outSince: new Date(), state: "off" as const, message: "", collectors: [] });
      }
      return { id: kept.deviceId, decision: decide("merged", kept.deviceId, { id: part.deviceId, name: part.settings.name }, () => out.push(part)) };
    },
    async keepSwitchesApart(a, b) {
      return decide("kept_apart", a, { id: b, name: byDevice(b).settings.name }, () => {});
    },
    switchDecisions: async (id) =>
      structuredClone(
        decided.flatMap(({ decision, about }) => {
          if (about === id) return [decision];
          return decision.what === "kept_apart" && decision.other.id === id ? [{ ...decision, other: { id: about, name: byDevice(about).settings.name } }] : [];
        }),
      ),
    async undoSwitchDecision(id) {
      const at = decided.findIndex((d) => d.decision.id === id);
      if (at < 0) throw refuse("there's no such decision", Code.NotFound);
      decided.splice(at, 1)[0]!.undo();
    },
    async testSwitch(id) {
      const { state, settings, poller } = find(id);
      if (!poller) throw refuse("nobody reads this device; choose an eye for it first", Code.FailedPrecondition);
      if (state === "error") {
        return { problem: `${settings.address} doesn't answer. See that SNMP is on, and that the eye's address is allowed to ask.`, name: "", description: "", profile: "", checks: [] };
      }
      return {
        name: settings.name,
        description: "Northgate NX-48, version 7.4",
        profile: "standard",
        checks: methods.map((method) => ({
          method,
          vrf: "",
          state: method === "snmp_cdp" ? ("missing" as const) : ("ok" as const),
          message: "",
        })),
      };
    },
    async readSwitchNow(id) {
      if (find(id).state === "error") throw refuse(`${find(id).poller?.name} doesn't answer`, Code.Unavailable);
      return { started: methods.length, running: 0 };
    },
    async approveSwitchMac(id, mac) {
      const one = find(id);
      const norm = mac.trim().toLowerCase();
      if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(norm) || norm === "00:00:00:00:00:00" || (Number.parseInt(norm.slice(0, 2), 16) & 1) !== 0) {
        throw refuse(`"${mac}" isn't a unicast MAC address, such as 00:00:5e:00:53:01`);
      }
      if (!one.approvedMacs.includes(norm)) {
        if (one.approvedMacs.length >= 8) throw refuse("a switch can have at most 8 approved MAC addresses; remove an old one first", Code.FailedPrecondition);
        one.approvedMacs = [...one.approvedMacs, norm];
      }
      one.currentMac = norm;
      one.macMismatch = false;
      one.state = "ok";
      one.message = "";
      return structuredClone(one);
    },
    async switchReplaced(id) {
      const one = find(id);
      if (one.access?.version === "v2c") throw refuse(`${one.settings.name} is read over SNMPv2c; approve its new MAC address instead`, Code.FailedPrecondition);
      one.approvedMacs = [];
      one.maybeReplaced = false;
      one.state = "ok";
      one.message = "";
      return structuredClone(one);
    },
    async removeSwitchMac(id, mac) {
      const one = find(id);
      const norm = mac.trim().toLowerCase();
      if (one.access?.version !== "v3" && one.approvedMacs.includes(norm) && one.approvedMacs.length <= 1) {
        throw refuse("a switch must keep at least one approved MAC address; approve the new one first", Code.FailedPrecondition);
      }
      one.approvedMacs = one.approvedMacs.filter((m) => m !== norm);
      return structuredClone(one);
    },
    async logins() {
      const same = new Map<string, { switches: LoginSwitch[]; access: NonNullable<Switch["access"]>; login?: Named }>();
      for (const { id, name, access } of logins) same.set(JSON.stringify(access), { switches: [], access: shownOwn(access).access!, login: { id, name } });
      for (const one of switches.filter((s) => s.access && !s.access.login)) {
        const own = JSON.stringify(read.get(one.id));
        if (!same.has(own)) same.set(own, { switches: [], access: one.access! });
        same.get(own)!.switches.push(ofLogin(one));
      }
      return structuredClone({
        all: byName(logins).map(buildLogin),
        same: [...same.values()].filter((g) => g.switches.length > (g.login ? 0 : 1)).map((g) => ({ ...g, switches: byName(g.switches) })),
      });
    },
    async createLogin(name, access) {
      const login = { id: `login_new-${++made}`, name: free(name), access };
      logins.push(login);
      return buildLogin(login);
    },
    async updateLogin(id, name, access) {
      const login = Object.assign(findLogin(id), { name: free(name, id) }, access && { access });
      for (const one of taking(id)) {
        Object.assign(one, shown({ version: "login", id }));
        const [why, help] = one.poller
          ? [`its eye ${one.poller.name} hasn't tried it yet`, ""]
          : ["nobody reads it, so nobody can try", "choose an eye for it"];
        if (access) waiting.set(one.id, { why, help, readWithOld: one.poller !== undefined, oldStopped: false });
      }
      return structuredClone(buildLogin(login));
    },
    async deleteLogin(id) {
      const login = findLogin(id);
      if (taking(id).length > 0) throw refuse(`${login.name} can't be deleted while it's used, by ${taking(id)[0]!.settings.name}; choose another login for them first`, Code.FailedPrecondition);
      logins.splice(logins.indexOf(login), 1);
    },
    async shareLogin(ids, into) {
      const members = ids.map(find);
      const own = read.get(members[0]!.id) as SnmpCredentials;
      const login = "loginId" in into ? findLogin(into.loginId) : { id: `login_new-${++made}`, name: free(into.name), access: own };
      if (!("loginId" in into)) logins.push(login);
      for (const one of members) {
        read.set(one.id, { version: "login", id: login.id });
        Object.assign(one, shown({ version: "login", id: login.id }));
      }
      return structuredClone(buildLogin(login));
    },
    suggestions: async () => structuredClone({ open, dismissed }),
    async dismissSuggestion(id) {
      dismissed = [...dismissed, ...open.filter((s) => s.id === id)];
      open = open.filter((s) => s.id !== id);
    },
    async restoreSuggestion(id) {
      open = [...open, ...dismissed.filter((s) => s.id === id)];
      dismissed = dismissed.filter((s) => s.id !== id);
    },
  };
}
