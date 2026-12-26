import { Code, ConnectError } from "@connectrpc/connect";
import { contains, parseAddress, parseNetwork } from "../../../search/data/sample/net";
import type {
  EnrollmentToken,
  Exclusion,
  GuardChange,
  ExclusionSettings,
  Eye,
  LookupKey,
  ScriptKey,
  Named,
  Network,
  Range,
  RangeOffer,
  RangeSettings,
  SettingsApi,
  Site,
  SiteSettings,
  User, UserAccess, VisitorCheck, VisitorNetwork, WaitingPerson,
  WifiPlace,
} from "../types";
import { builtInBlocks, builtInPorts, defaults, sampleNetwork, sampleOffers, sampleScans } from "./network";
import { branches } from "../../../search/data/sample/devices";
import { sampleChanges } from "./changes";
import { sampleDhcp } from "./dhcp";
import { sampleEveryPort } from "./everyPort";
import { sampleSignIn } from "./signIn";
import { sampleSingle } from "./single";
import { sampleSwitches } from "./switches";
import { sampleTagRules } from "./tagRules";
import { sampleWorkers } from "./workers";

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;

const refuse = (message: string, code = Code.InvalidArgument) => new ConnectError(message, code);
const named = ({ id, name }: Named): Named => ({ id, name });
const overlaps = (a: string, b: string) => {
  const [x, y] = [parseNetwork(a)!, parseNetwork(b)!];
  return contains(x, y) || contains(y, x);
};

interface Options {
  now?: number;
  /** Starts as a new installation does, with one user and nothing to scan. */
  empty?: boolean;
  full?: boolean;
  /** All switches were set up by hand: six that Panoptes could look after, and two that it can't. */
  byHand?: boolean | "one";
  /** Milliseconds until the next device in a new network is found and read. Otherwise all of them are there right away. */
  findsEach?: number;
  /** It can try every TCP port. */
  everyPort?: boolean;
  /** How long a new eye takes to enroll once there's a token for it. */
  enrollAfter?: number;
}

/** Settings for the networks that the sample devices are on. Changes are kept in memory. */
export function createSampleSettings({ now = Date.now(), empty = false, full = false, byHand = false, findsEach = 0, everyPort = false, enrollAfter = 8000 }: Options = {}): SettingsApi {
  const ago = (ms: number) => new Date(now - ms);
  let made = 0;
  const newId = (kind: string) => `${kind}_new-${++made}`;

  const sample = sampleNetwork(now, full);
  const network: Network = empty
    ? { sites: [], spaces: [], ranges: [], exclusions: [], owned: [], macBlocks: [...builtInBlocks], commonPorts: [builtInPorts], defaults }
    : sample.network;
  // Where everything was set up by hand, no server reports sign-ins yet.
  const wifi: WifiPlace[] = empty || byHand ? [] : sample.wifi;
  const eyes: Eye[] = empty ? [] : sample.eyes;
  const offers: RangeOffer[] = empty ? [] : sampleOffers(sample, now);
  const visitors: VisitorNetwork[] = empty ? [] : sample.visitors;
  const deletion = { byAge: false, byHand: false };
  const tokens: (EnrollmentToken & { used?: boolean })[] = [];

  const sam: User = { id: "user_sam", username: "sam", role: "admin", created: ago(empty ? minute : 400 * day), lastSignedIn: ago(empty ? minute : 2 * hour), disabled: false, owner: true };
  const users: User[] = empty
    ? [sam]
    : [
        sam,
        { id: "user_robin", username: "robin", role: "member", created: ago(210 * day), lastSignedIn: ago(3 * day), disabled: false, owner: false },
        { id: "user_kit", username: "kit@example.com", role: "viewer", created: ago(6 * day), disabled: false, owner: false, link: { issuer: "https://login.example.com", since: ago(6 * day) } },
        { id: "user_ash", username: "ash", role: "admin", created: ago(330 * day), lastSignedIn: ago(20 * hour), disabled: false, owner: false },
        { id: "user_lee", username: "lee", role: "admin", created: ago(400 * day), lastSignedIn: ago(95 * day), disabled: true, owner: false },
        ...(full ? branches : []).map(({ site }, i): User => ({ id: `user_${site.id}`, username: `${site.name.toLowerCase().replace(" ", ".")}.operations@example.com`, role: i % 3 === 0 ? "member" : "viewer", created: ago((20 + i * 31) * day), lastSignedIn: i % 4 === 0 ? undefined : ago((1 + i * 9) * hour), disabled: false, owner: false })),
      ];
  const [guest, lab, main] = ["guest", "lab", "main"].map((name) => sample.network.spaces.find((s) => s.name === name)!) as [Named, Named, Named];
  const keys: LookupKey[] = empty
    ? []
    : [
        { id: "key_1", name: "Perimeter firewall", spaces: [main, guest], perMinute: 6000, extras: [], created: ago(120 * day), lastUsed: ago(3 * minute) },
        { id: "key_2", name: "Log enrichment", spaces: [main, guest, lab], perMinute: 60_000, extras: ["services", "vulnerabilities"], created: ago(12 * day) },
        { id: "key_3", name: "Old script", spaces: [main], perMinute: 600, extras: [], created: ago(300 * day), lastUsed: ago(130 * day), revoked: ago(120 * day) },
      ];

  const halfAYear = 180 * day;
  const scriptKeys: ScriptKey[] = empty
    ? []
    : [
        { id: "script_1", name: "Nightly report", vulnerabilities: true, notes: false, created: ago(90 * day), lastUsed: ago(9 * hour), lastFrom: "192.0.2.10", sleeps: ago(9 * hour - halfAYear) },
        { id: "script_2", name: "Compare with the asset list", vulnerabilities: false, notes: true, created: ago(200 * day), lastUsed: ago(168 * day), lastFrom: "192.0.2.100", sleeps: ago(168 * day - halfAYear) },
        { id: "script_3", name: "Audit in spring", vulnerabilities: false, notes: false, created: ago(300 * day), lastUsed: ago(270 * day), lastFrom: "2001:db8:10::a", sleeps: ago(90 * day) },
        { id: "script_4", name: "Trial", vulnerabilities: true, notes: true, created: ago(60 * day), expires: ago(30 * day), sleeps: ago(60 * day - halfAYear) },
      ];

  function find<T extends { id: string }>(all: T[], id: string): T {
    const found = all.find((one) => one.id === id);
    if (!found) throw refuse("it isn't there any more", Code.NotFound);
    return found;
  }

  function markable(spaceId: string, cidr: string) {
    const net = parseNetwork(cidr);
    if (!net || !cidr.includes("/")) throw refuse(`"${cidr}" isn't a network, such as 192.0.2.0/24`);
    // A smaller one becomes a part of it.
    const other = visitors.find((v) => v.space.id === spaceId && overlaps(v.cidr, net.text) && parseNetwork(v.cidr)!.length <= net.length);
    if (other) throw refuse(other.cidr === net.text ? `${net.text} is marked already` : `${other.cidr} is marked already`, Code.AlreadyExists);
    if (!network.ranges.some((r) => r.space.id === spaceId && overlaps(net.text, r.settings.cidr))) throw refuse(`none of your ranges is in ${net.text}`);
    return net;
  }

  function checkVisitors(cidr: string): VisitorCheck {
    const guests = cidr === "198.51.100.0/24";
    return {
      visitors: guests ? 26 : 3, ordinary: guests ? 2 : 14, vlans: guests ? [30] : [10],
      residents: guests
        ? [
            { device: { id: "dev_11", name: "gw-warehouse" }, ip: "198.51.100.1", vendor: "Example Networks", type: "", firstSeen: ago(20 * day), perhapsGateway: true },
            { device: { id: "dev_12", name: "lobby-tv" }, ip: "198.51.100.9", vendor: "Example Displays", type: "TV", firstSeen: ago(210 * day), perhapsGateway: false },
            { device: { id: "dev_13", name: "" }, ip: "198.51.100.31", vendor: "Example Tills", type: "", firstSeen: ago(64 * day), perhapsGateway: false },
          ]
        : [],
    };
  }

  function remove<T>(all: T[], one: T) {
    all.splice(all.indexOf(one), 1);
  }

  /** Says no to a name that something else already has. */
  function free(all: Named[], name: string, id?: string) {
    if (all.some((one) => one.id !== id && one.name.toLowerCase() === name.toLowerCase())) {
      throw refuse(`the name ${name} is taken`, Code.AlreadyExists);
    }
  }

  function byName<T extends Named>(all: T[]): T[] {
    return all.sort((a, b) => a.name.localeCompare(b.name));
  }

  function siteFrom(id: string, { name, spaceId }: SiteSettings): Site {
    free(network.sites, name, id);
    if (spaceId) return { id, name, space: find(network.spaces, spaceId) };
    free(network.spaces, name);
    const space = { id: newId("aspace"), name };
    network.spaces.push(space);
    byName(network.spaces);
    return { id, name, space };
  }

  /** What the guard on the eye's host would need before the eye can collect on an interface. */
  function lacking({ status }: Eye, { reach }: RangeSettings): GuardChange | undefined {
    if (!status || reach.kind !== "attached" || [...status.guard.vlanInterfaces, ...status.guard.managementInterfaces].includes(reach.interface)) return undefined;
    return { kind: /vlan|\.\d+$/.test(reach.interface) ? "eye_vlan" : "eye_management", host: "", interface: reach.interface, network: "", canAllow: true };
  }

  function rangeFrom(id: string, given: RangeSettings): Range {
    const eye = find(eyes, given.eyeId);
    const wanted = parseNetwork(given.cidr);
    if (!wanted || !given.cidr.includes("/")) throw refuse(`${given.cidr || "that"} isn't a network. Write it like 192.0.2.0/24`);
    const site = find(network.sites, given.siteId || eye.site.id);
    const space = given.spaceId ? find(network.spaces, given.spaceId) : given.reach.kind === "routed" ? eye.routedSpace : site.space;
    if (given.reach.kind === "routed") {
      if (wanted.bits === 128) throw refuse("an eye can only sweep IPv6 networks that its host is on");
      if (!parseAddress(given.reach.anchor)) throw refuse("a routed range needs an anchor, which is an address that always answers");
      if (![...network.owned.map((o) => o.cidr), "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"].some((cidr) => contains(parseNetwork(cidr)!, wanted))) {
        throw refuse(`${given.cidr} is public address space. If it's yours, add it to the public networks you own first`);
      }
    }
    for (const other of network.ranges) {
      const theirs = parseNetwork(other.settings.cidr)!;
      const same = theirs.text === wanted.text && other.eye.id !== eye.id;
      if (other.id !== id && other.space.id === space.id && !same && (contains(theirs, wanted) || contains(wanted, theirs))) {
        throw refuse(`it overlaps ${other.settings.cidr}, which ${other.eye.name} collects from`);
      }
    }
    const settings = { ...given, siteId: site.id, spaceId: space.id };
    const sweepSeconds = wanted.bits === 128 ? 0 : Math.ceil(2 ** (32 - wanted.length) / 100);
    return { id, settings, eye: named(eye), site: named(site), space: named(space), sweepSeconds, scans: sampleScans(space, settings), guardLacks: lacking(eye, given) };
  }

  function recount() {
    for (const eye of eyes) eye.ranges = network.ranges.filter((r) => r.eye.id === eye.id).length;
  }

  const exclusionFrom = (id: string, { cidr, spaceId, reason }: ExclusionSettings): Exclusion => {
    const wanted = parseNetwork(cidr);
    if (!wanted) throw refuse(`${cidr || "that"} isn't a network or an address`);
    return { id, cidr: wanted.text, space: spaceId ? find(network.spaces, spaceId) : undefined, reason };
  };

  /** Stands in for somebody running the command: the token is used after a while. */
  function enrollWaiting() {
    for (const token of tokens) {
      if (token.used || Date.now() - token.created.getTime() < enrollAfter) continue;
      token.used = true;
      const at = new Date(token.created.getTime() + enrollAfter);
      const existing = token.eye && eyes.find((e) => e.id === token.eye!.id);
      if (existing) {
        Object.assign(existing, { state: "online", revoked: undefined, enrolled: at, lastHeard: new Date(), problems: [] });
        continue;
      }
      const site = find(network.sites, token.site.id);
      const status = sample.eyes.find((e) => e.name === "eye-office")!.status!;
      eyes.push({
        id: newId("eye"),
        name: `eye-${site.name.toLowerCase().replace(/\W+/g, "-")}${eyes.length || ""}`,
        site: named(site),
        routedSpace: site.space,
        routedPacketsPerSecond: 1000,
        state: "online",
        problems: [],
        lastHeard: new Date(),
        enrolled: at,
        ranges: 0,
        version: "0.3.0",
        started: at,
        clockAheadSeconds: 0,
        upToDate: true,
        status: { ...status, collectors: [] },
        speaksForOthers: [],
      });
    }
  }

  // Somebody whom the provider vouches for, and somebody who chose a name that's taken here.
  const issuer = "https://login.example.com";
  let waiting: WaitingPerson[] = empty
    ? []
    : [
        { id: "waiting_wren", username: "wren", identity: { issuer, username: "wren", name: "Wren Alder", email: "wren@example.com", emailConfirmed: true }, firstSeen: ago(50 * minute), lastSeen: ago(50 * minute) },
        { id: "waiting_ash", username: "ash-2", identity: { issuer, username: "ash", name: "<b>Ash</b>\u202e", email: "ash@example.net", emailConfirmed: false }, firstSeen: ago(3 * day), lastSeen: ago(20 * hour) },
      ];
  // One administrator made a key that a firewall uses, one that nothing does, and a token for an eye.
  const makers: Record<string, string> = { key_1: "user_ash", key_2: "user_ash" };
  let left: UserAccess[] = empty ? [] : [{ id: "token_dock", kind: "eye_token", name: "Warehouse", created: ago(3 * hour), expires: ago(-21.5 * hour) }];
  const madeBy = (id: string): UserAccess[] => [
    ...keys.filter((k) => makers[k.id] === id && !k.revoked).map((k): UserAccess => ({ id: k.id, kind: "key", name: k.name, created: k.created, lastUsed: k.lastUsed })),
    ...(id === "user_ash" ? structuredClone(left) : []),
  ];
  function takeBack(id: string, revoke: string[]) {
    const made = madeBy(id).map((a) => a.id);
    if (!revoke.every((r) => made.includes(r))) throw refuse("one of these isn't theirs, or doesn't work any more", Code.NotFound);
    for (const key of keys) if (revoke.includes(key.id)) key.revoked = new Date();
    left = left.filter((a) => !revoke.includes(a.id));
  }
  function notTheOwner(user: User) {
    if (user.owner) throw refuse("this is the owner, whom only the command panoptes owner-password on the server can change", Code.FailedPrecondition);
  }
  function anotherOne(user: User) {
    notTheOwner(user);
    if (user.role === "admin" && !users.some((u) => u !== user && u.role === "admin" && !u.disabled)) throw refuse("this is the only administrator", Code.FailedPrecondition);
  }

  const switches = sampleSwitches({ now, empty, full, byHand, each: findsEach, network, eyes });
  return {
    ...sampleSignIn({ now, empty, newId }),
    ...sampleChanges({ now, empty }),
    ...sampleTagRules({ now, empty }),
    ...sampleDhcp(now, () => eyes, () => network.ranges),
    ...switches,
    ...sampleSingle({ now, empty, network, eyes }),
    ...sampleWorkers({ now, empty, enrollAfter, network }),
    users: async () => structuredClone(users),
    async createUser({ username, role }) {
      if (users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
        throw refuse("there's already a user with that name", Code.AlreadyExists);
      }
      const user: User = { id: newId("user"), username, role, created: new Date(), disabled: false, owner: false };
      users.push(user);
      return structuredClone(user);
    },
    async resetPassword(id) {
      const user = find(users, id);
      notTheOwner(user);
      if (user.link) throw refuse("this user signs in through a provider, and has no password here", Code.FailedPrecondition);
    },
    async removeLink(id) {
      const user = find(users, id);
      if (!user.link) throw refuse("this user signs in with a password already", Code.FailedPrecondition);
      delete user.link;
      return structuredClone(user);
    },
    async becomeOwner(password) {
      if (users.some((u) => u.owner)) throw refuse("there's an owner already, and only the command panoptes owner-password on the server makes somebody else the owner", Code.FailedPrecondition);
      const you = users.find((u) => u.username === "sam") ?? users[0]!;
      if (you.link && !password) throw refuse("it needs at least 12 characters", Code.InvalidArgument);
      delete you.link;
      you.owner = true;
      return structuredClone(you);
    },
    waiting: async () => structuredClone(waiting),
    async letIn(id, role) {
      const { username, identity } = find(waiting, id);
      const user: User = { id: newId("user"), username, role, created: new Date(), disabled: false, owner: false, link: { issuer: identity.issuer, since: new Date() } };
      users.push(user);
      waiting = waiting.filter((p) => p.id !== id);
      return structuredClone(user);
    },
    async turnAway(id) {
      find(waiting, id);
      waiting = waiting.filter((p) => p.id !== id);
    },
    userAccess: async (id) => ({ made: madeBy(find(users, id).id), servers: !empty && id === "user_ash" ? ["DHCP East", "East"] : [] }),
    async setUserRole(id, role, revoke) {
      const user = find(users, id);
      if (role !== "admin") anotherOne(user);
      takeBack(id, revoke);
      user.role = role;
      return madeBy(id);
    },
    roleByGroup: async () => ({ role: "member", group: "Help desk" }),
    async leaveRoleToGroups(id) {
      find(users, id).roleByGroup = true;
    },
    async disableUser(id, revoke) {
      const user = find(users, id);
      anotherOne(user);
      takeBack(id, revoke);
      user.disabled = true;
      return madeBy(id);
    },
    async enableUser(id) {
      const user = find(users, id);
      user.disabled = false;
      return structuredClone(user);
    },
    async removeUser(id) {
      if (!find(users, id).disabled) throw refuse("disable the account first", Code.FailedPrecondition);
      takeBack(id, madeBy(id).map((a) => a.id));
      users.splice(users.findIndex((u) => u.id === id), 1);
    },

    keys: async () => structuredClone(keys),
    async createKey({ name, spaces: ids, perMinute, extras }) {
      const key: LookupKey = { id: newId("key"), name, spaces: ids.map((id) => find(network.spaces, id)), perMinute, extras, created: new Date() };
      keys.unshift(key);
      return { key: structuredClone(key), secret: "panoptes_lookup_c2FtcGxlLWtleS10aGF0LW9wZW5zLW5vdGhpbmc" };
    },
    async revokeKey(id) {
      find(keys, id).revoked = new Date();
    },
    scriptKeys: async () => structuredClone(scriptKeys),
    async createScriptKey(given) {
      const key: ScriptKey = { id: newId("script"), ...given, created: new Date(), sleeps: new Date(Date.now() + halfAYear) };
      scriptKeys.unshift(key);
      return { key: structuredClone(key), secret: "panoptes_script_c2FtcGxlLWtleS10aGF0LW9wZW5zLW5vdGhpbmc" };
    },
    async revokeScriptKey(id) {
      find(scriptKeys, id).revoked = new Date();
    },
    async wakeScriptKey(id) {
      const key = find(scriptKeys, id);
      key.sleeps = new Date(Date.now() + halfAYear);
      return structuredClone(key);
    },

    network: async () => structuredClone(network),
    async createSite(given) {
      const site = siteFrom(newId("site"), given);
      byName(network.sites).push(site);
      byName(network.sites);
      return structuredClone(site);
    },
    async updateSite(id, given) {
      return structuredClone(Object.assign(find(network.sites, id), siteFrom(id, given)));
    },
    async deleteSite(id) {
      const site = find(network.sites, id);
      if (eyes.some((e) => e.site.id === id) || network.ranges.some((r) => r.site.id === id)) {
        throw refuse("the site still has eyes or ranges. Move or delete them first", Code.FailedPrecondition);
      }
      remove(network.sites, site);
    },
    async createSpace(name) {
      free(network.spaces, name);
      const space = { id: newId("aspace"), name };
      network.spaces.push(space);
      byName(network.spaces);
      return { ...space };
    },
    async updateSpace(id, name) {
      const space = find(network.spaces, id);
      free(network.spaces, name, id);
      space.name = name;
      return { ...space };
    },
    async deleteSpace(id) {
      const space = find(network.spaces, id);
      if (network.sites.some((s) => s.space.id === id) || network.ranges.some((r) => r.space.id === id)) {
        throw refuse("the address space is still in use", Code.FailedPrecondition);
      }
      remove(network.spaces, space);
    },
    async checkRange(given, id = "") {
      const { sweepSeconds, scans, guardLacks } = rangeFrom(id, given);
      const inside = visitors.find((v) => v.space.id === given.spaceId && overlaps(v.cidr, given.cidr));
      return { sweepSeconds, scans, guardLacks, visitorNetwork: inside?.cidr };
    },
    async createRange(given) {
      const range = rangeFrom(newId("range"), given);
      network.ranges.push(range);
      recount();
      return structuredClone(range);
    },
    ...sampleEveryPort({ available: everyPort, empty, network }),
    async rangeOffers() {
      const taken = (o: RangeOffer) => network.ranges.some((r) => r.space.id === o.space.id && contains(parseNetwork(r.settings.cidr)!, parseNetwork(o.settings.cidr)!));
      const open = offers.filter((o) => !taken(o)).map((o) => ({ ...o, chosen: o.doubts.length === 0 && !o.dismissed, scans: sampleScans(o.space, o.settings), guardLacks: lacking(find(eyes, o.eye.id), o.settings) }));
      return structuredClone({ offers: open, provider: empty ? [] : ["10.0.99.0/24"] });
    },
    async dismissOffer(spaceId, cidr) {
      for (const o of offers) if (o.space.id === spaceId && o.settings.cidr === cidr) o.dismissed = new Date();
    },
    async restoreOffer(spaceId, cidr) {
      for (const o of offers) if (o.space.id === spaceId && o.settings.cidr === cidr) o.dismissed = undefined;
    },
    async updateRange(id, given) {
      const range = find(network.ranges, id);
      Object.assign(range, rangeFrom(id, given));
      recount();
      return structuredClone(range);
    },
    async deleteRange(id) {
      remove(network.ranges, find(network.ranges, id));
      recount();
    },
    async setCommonPorts(siteId, { tcp, udp }) {
      const site = siteId ? find(network.sites, siteId) : undefined;
      network.commonPorts = [
        ...network.commonPorts.filter((p) => p.site?.id !== siteId),
        { site: site && { id: site.id, name: site.name }, tcp, udp, builtIn: false },
      ].sort((a, b) => (a.site?.name ?? "").localeCompare(b.site?.name ?? ""));
    },
    async resetCommonPorts(siteId) {
      network.commonPorts = network.commonPorts.filter((p) => p.site?.id !== siteId);
      if (!siteId) network.commonPorts.unshift(builtInPorts);
    },
    async previewExclusion(cidr) {
      const net = parseNetwork(cidr.includes("/") ? cidr : `${cidr}/32`);
      if (!net) throw refuse(`"${cidr}" isn't an address or a network, such as 192.0.2.0/24`);
      // sw-office also has an address in the guest network.
      const own = (address: string) => (address === "192.0.2.8" ? ["203.0.113.8"] : []);
      const stopped = (await switches.switches()).flatMap(({ id, settings: { name, address } }) => {
        const excluded = [address, ...(cidr.includes("/") && !cidr.endsWith("/32") ? [] : own(address))].find((a) => contains(net, parseAddress(a)!));
        return excluded ? [{ switch: { id, name }, address, excluded }] : [];
      });
      return { stopped, more: 0 };
    },
    async createExclusion(given) {
      const exclusion = exclusionFrom(newId("exclusion"), given);
      network.exclusions.push(exclusion);
      return structuredClone(exclusion);
    },
    async updateExclusion(id, given) {
      return structuredClone(Object.assign(find(network.exclusions, id), exclusionFrom(id, given)));
    },
    async deleteExclusion(id) {
      remove(network.exclusions, find(network.exclusions, id));
    },
    async addOwned(cidr, note) {
      const wanted = parseNetwork(cidr);
      if (!wanted || !cidr.includes("/")) throw refuse(`${cidr || "that"} isn't a network. Write it like 203.0.113.0/24`);
      if (network.owned.some((o) => o.cidr === wanted.text)) throw refuse(`${wanted.text} is there already`, Code.AlreadyExists);
      network.owned.push({ cidr: wanted.text, note });
      return { cidr: wanted.text, note };
    },
    async removeOwned(cidr) {
      const owned = network.owned.find((o) => o.cidr === cidr);
      if (!owned) throw refuse("it isn't there any more", Code.NotFound);
      if (network.ranges.some((r) => r.settings.reach.kind === "routed" && contains(parseNetwork(cidr)!, parseNetwork(r.settings.cidr)!))) {
        throw refuse("a range is in it. Delete that first", Code.FailedPrecondition);
      }
      remove(network.owned, owned);
    },
    async addMacBlock(written, note) {
      const prefix = written.toLowerCase().replaceAll("-", ":");
      const bytes = prefix.split("/")[0]!.split(":");
      const bits = prefix.includes("/") ? Number(prefix.split("/")[1]) : bytes.length * 8;
      if (!/^[0-9a-f]{2}(:[0-9a-f]{2}){0,5}(\/\d+)?$/.test(prefix)) throw refuse(`"${written}" isn't the beginning of a MAC address, such as 02:00:5e`);
      if (bits < 16) throw refuse(`${prefix} is too short: phones make up addresses that begin like that. It takes at least two bytes`);
      if (!/^.[26ae]/.test(prefix)) throw refuse(`${prefix} needs no entry: only addresses whose second digit is 2, 6, a or e are ever taken for randomized`);
      const known = network.macBlocks.find((b) => b.prefix === prefix || (b.builtIn && prefix.startsWith(b.prefix)));
      if (known) throw refuse(known.builtIn ? `${known.prefix} is known already: ${known.note}` : `${prefix} is there already`, Code.AlreadyExists);
      const block = { prefix, note, builtIn: false };
      network.macBlocks.push(block);
      return { ...block };
    },
    async confirmClock() {},
    async removeMacBlock(prefix) {
      const block = network.macBlocks.find((b) => b.prefix === prefix && !b.builtIn);
      if (!block) throw refuse("it isn't in the list any more", Code.NotFound);
      remove(network.macBlocks, block);
    },
    wifi: async () => structuredClone(wifi.filter((w) => w.learned || !wifi.some((o) => o.learned && o.name === w.name && o.site.id === w.site.id && o.vlan === w.vlan))),
    async addWifiName(siteId, vlan, name) {
      const site = named(find(network.sites, siteId));
      if (!name || new TextEncoder().encode(name).length > 32) throw refuse("the name of a Wi-Fi is one line of up to 32 bytes, which is as many letters without accents");
      if (wifi.some((w) => !w.learned && w.site.id === siteId && w.vlan === vlan && w.name === name)) throw refuse(`VLAN ${vlan} has that name already`, Code.AlreadyExists);
      const known = wifi.find((w) => w.site.id === siteId && w.vlan === vlan);
      wifi.push({ site, vlan, name, vlanName: known?.vlanName ?? "", now: known?.now ?? 0, learned: false });
      wifi.sort((a, b) => a.name.localeCompare(b.name) || a.site.name.localeCompare(b.site.name) || a.vlan - b.vlan);
      return { site, vlan, name };
    },
    async removeWifiName(siteId, vlan, name) {
      const old = wifi.find((w) => !w.learned && w.site.id === siteId && w.vlan === vlan && w.name === name);
      if (!old) throw refuse("that name isn't in the list", Code.NotFound);
      remove(wifi, old);
    },

    canMarkVisitors: async () => true,
    async visitors() {
      for (const v of visitors) if (now - v.marked.getTime() < minute) v.reviewed = Date.now() - v.marked.getTime() > 2000;
      return structuredClone(visitors);
    },
    async oldDevices() {
      const day = 24 * 60 * minute;
      const first = (...names: string[]) => names.map((name, n) => ({ id: `dev_old_${n}`, name }));
      const devices = empty ? 0 : 214;
      const forecast = (ahead: number, goes: number, kept: number, alerted: number, names: string[]) => ({ at: new Date(now + ahead * day), goes, kept, alerted, first: first(...names) });
      const phones = ["iPhone \u00b791:3f:a2", "Galaxy-A54 \u00b70c:77:1e", "", "Pixel-7 \u00b75a:02:c4", "iPad \u00b7e8:11:90"];
      return {
        ...deletion, keptDays: 800, randomizedDays: 450, devices, deleted: 0, mostAtOnce: 500, incomplete: false, waiting: 0,
        first: empty ? undefined : new Date(now + 438 * day), countedFrom: new Date(now - 12 * day),
        paused: empty ? [] : [{ site: { id: "site_cabin", name: "Cabin" }, eye: { id: "eye_cabin", name: "cabin" }, since: new Date(now - 9 * day) }],
        forecasts: empty ? [forecast(0, 0, 0, 0, []), forecast(365, 0, 0, 0, []), forecast(1095, 0, 0, 0, [])] : [forecast(0, 0, 0, 0, []), forecast(365, 0, 0, 0, []), forecast(1095, 61, 9, 1, ["old-laser", ...phones.slice(0, 4)])],
      };
    },
    async setDeletion(what) {
      Object.assign(deletion, what);
    },
    checkVisitors: async (spaceId, cidr) => checkVisitors(markable(spaceId, cidr).text),
    async markVisitors(spaceId, cidr, how, known) {
      const { text } = markable(spaceId, cidr);
      const by = network.ranges.filter((r) => r.space.id === spaceId && overlaps(text, r.settings.cidr)).map((r) => r.eye);
      const { visitors: count } = checkVisitors(text);
      const inside = visitors.filter((v) => v.space.id === spaceId && overlaps(v.cidr, text));
      for (const one of inside) remove(visitors, one);
      how = { ...how, vlans: [...new Set([...how.vlans, ...inside.flatMap((v) => v.vlans)])].sort((a, b) => a - b) };
      const made: VisitorNetwork = {
        id: newId("visitors"), space: named(find(network.spaces, spaceId)), cidr: text, ...how, marked: new Date(), reviewed: false,
        eyes: [...new Map(by.map((e) => [e.id, named(e)])).values()], now: Math.max(0, count - known.length), week: count * 4, cameSince: 0,
      };
      visitors.push(made);
      return structuredClone(made);
    },
    async updateVisitors(id, how) {
      return structuredClone(Object.assign(find(visitors, id), how));
    },
    async unmarkVisitors(id) {
      remove(visitors, find(visitors, id));
    },

    async eyes() {
      enrollWaiting();
      const last = (e: Eye) => (e.state === "revoked" ? 1 : 0);
      return structuredClone(eyes.toSorted((a, b) => last(a) - last(b) || a.name.localeCompare(b.name))).map((e) => ({ ...e, status: undefined }));
    },
    async eye(id) {
      enrollWaiting();
      return structuredClone(find(eyes, id));
    },
    async updateEye(id, { name, siteId, routedSpaceId, routedPacketsPerSecond }) {
      const eye = find(eyes, id);
      free(eyes, name, id);
      const space = find(network.spaces, routedSpaceId || eye.routedSpace.id);
      if (space.id !== eye.routedSpace.id && network.ranges.some((r) => r.eye.id === id && r.settings.reach.kind === "routed")) {
        throw refuse("the eye has routed ranges in the address space it's in now. Delete them first", Code.FailedPrecondition);
      }
      Object.assign(eye, { name, site: named(find(network.sites, siteId)), routedSpace: space, routedPacketsPerSecond });
      for (const range of network.ranges) if (range.eye.id === id) range.eye = named(eye);
      return structuredClone(eye);
    },
    async revokeEye(id) {
      Object.assign(find(eyes, id), { state: "revoked", revoked: new Date(), problems: [] });
    },
    async collectNow(id, rangeId) {
      const eye = find(eyes, id);
      if (eye.state === "offline" || eye.state === "waiting") throw refuse(`${eye.name} doesn't answer`, Code.Unavailable);
      return { started: rangeId ? 1 : eye.ranges, running: 0 };
    },

    tokens: async () => tokens.filter((t) => !t.used && t.expires.getTime() > Date.now()).map((t) => structuredClone(t)),
    async createToken(who) {
      const eye = "eyeId" in who ? find(eyes, who.eyeId) : undefined;
      const site = "siteId" in who ? find(network.sites, who.siteId) : eye!.site;
      const token = { id: newId("token"), site: named(site), eye: eye && named(eye), created: new Date(), expires: new Date(Date.now() + hour) };
      tokens.push(token);
      return {
        token: structuredClone(token),
        secret: "panoptes1_c2FtcGxlLXRva2VuLXRoYXQtb3BlbnMtbm90aGluZ3NhbXBsZS10b2tlbi10aGF0LW9wZW5zLW5vdGhpbmc",
        serverUrl: "https://panoptes.example:8444",
      };
    },
    async revokeToken(id) {
      remove(tokens, find(tokens, id));
    },
  };
}
