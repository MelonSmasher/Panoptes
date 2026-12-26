import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient } from "@connectrpc/connect";
import { sampled, sampleIsFull, sampleIsNew } from "../auth/sample";
import {
  DirectoryComputersService,
  DirectoryComputerStateFilter,
  DirectoryComputerSystemFilter,
  type DirectoryComputer as ProtoComputer,
  type DirectoryComputerSource as ProtoSource,
} from "../gen/panoptes/api/v1/directory_computers_pb";
import { SignInTestStep_Outcome } from "../gen/panoptes/api/v1/sign_in_pb";
import type { TestStep } from "../pages/settings/data/signIn";
import { defineSource } from "./source";

export type SignInDirectoryOption = {
  id: string;
  name: string;
  servers: string[];
  startTls: boolean;
  ca: string;
  serviceAccount: string;
  on: boolean;
};

export type ComputerSourceSettings = {
  name: string;
  signInDirectoryId: string;
  reuseLogin: boolean;
  servers: string[];
  startTls: boolean;
  ca: string;
  serviceAccount: string;
  base: string;
};

export type ComputerSource = {
  id: string;
  revision: bigint;
  settings: ComputerSourceSettings;
  on: boolean;
  /** It's being read, or about to be. */
  reading: boolean;
  lastRead?: Date;
  /** The last read that found something, and how many computers. The list can have more. */
  lastGood?: Date;
  lastGoodCount: number;
  failingSince?: Date;
  /** What's wrong, and when Panoptes tries again. Without failingSince, it was read, and this is a note about it. */
  lastError: string;
  lastTruncated: boolean;
  secretLost: boolean;
  signInRemoved: boolean;
  enabledComputers: number;
  disabledComputers: number;
  /** Those of which nobody may read whether they're disabled. */
  unknownComputers?: number;
  goneComputers: number;
  dropHeldAt?: Date;
  dropHeldCount: number;
  dropHeldTotal: number;
  dropHeldReads: number;
  signInName: string;
  turnedOff: boolean;
};

export type DirectoryComputer = {
  sourceId: string;
  sourceName: string;
  objectId: string;
  dnsHostName: string;
  cn: string;
  accountName: string;
  os: string;
  osVersion: string;
  release: string;
  isWindows: boolean;
  lastLogon?: Date;
  pwdLastSet?: Date;
  osChanged?: Date;
  createdThere?: Date;
  disabled: boolean;
  stateUnknown?: boolean;
  firstRead?: Date;
  lastRead?: Date;
  goneAt?: Date;
  /** The device that it signs in to the network from, or that it probably is by its name in DNS. "" if nobody knows. */
  deviceId: string;
  probably?: boolean;
  /** Otherwise, where DNS says that it is, and who has that address now. */
  dnsIp?: string;
  dnsDeviceId?: string;
};

export type ComputerStateFilter = "all" | "active" | "disabled" | "gone";
export type ComputerSystemFilter = "all" | "windows" | "other";

export type ListComputersQuery = {
  sourceId?: string;
  search?: string;
  state?: ComputerStateFilter;
  system?: ComputerSystemFilter;
  pageSize?: number;
  offset?: number;
};

export type ListComputersResult = {
  computers: DirectoryComputer[];
  total: number;
  enabledTotal: number;
  disabledTotal: number;
  goneTotal: number;
  windowsTotal: number;
  otherTotal: number;
  /** This server's DNS was asked, and knows none of them. */
  dnsKnowsNone?: boolean;
};

export type ListSourcesResult = {
  sources: ComputerSource[];
  signInDirectories: SignInDirectoryOption[];
};

export type SaveSourceResult = {
  source: ComputerSource;
  steps: TestStep[];
  passed: boolean;
};

interface Api {
  listSources(signal: AbortSignal): Promise<ListSourcesResult>;
  createSource(settings: ComputerSourceSettings, secret: string): Promise<SaveSourceResult>;
  updateSource(id: string, revision: bigint, settings: ComputerSourceSettings, secret?: string): Promise<SaveSourceResult>;
  deleteSource(id: string): Promise<void>;
  turnOnSource(id: string, revision: bigint): Promise<ComputerSource>;
  turnOffSource(id: string): Promise<void>;
  readNow(id: string): Promise<ComputerSource>;
  listComputers(query: ListComputersQuery, signal: AbortSignal): Promise<ListComputersResult>;
  /** The computer that a device is, or probably is. null if nobody knows. */
  ofDevice(id: string, signal: AbortSignal): Promise<DirectoryComputer | null>;
}

const stateToProto: Record<ComputerStateFilter, DirectoryComputerStateFilter> = {
  all: DirectoryComputerStateFilter.ALL,
  active: DirectoryComputerStateFilter.ACTIVE,
  disabled: DirectoryComputerStateFilter.DISABLED,
  gone: DirectoryComputerStateFilter.GONE,
};

const systemToProto: Record<ComputerSystemFilter, DirectoryComputerSystemFilter> = {
  all: DirectoryComputerSystemFilter.UNSPECIFIED,
  windows: DirectoryComputerSystemFilter.WINDOWS,
  other: DirectoryComputerSystemFilter.OTHER,
};

const outcomeOf = (o: SignInTestStep_Outcome): TestStep["outcome"] =>
  o === SignInTestStep_Outcome.GOOD ? "good" : o === SignInTestStep_Outcome.WARNING ? "warning" : "failed";

function fromSource(s: ProtoSource): ComputerSource {
  const cfg = s.settings;
  return {
    id: s.sourceId,
    revision: s.revision,
    settings: {
      name: cfg?.name ?? "",
      signInDirectoryId: cfg?.signInDirectoryId ?? "",
      reuseLogin: cfg?.reuseLogin ?? false,
      servers: cfg?.servers ?? [],
      startTls: cfg?.startTls ?? false,
      ca: cfg?.ca ?? "",
      serviceAccount: cfg?.serviceAccount ?? "",
      base: cfg?.base ?? "",
    },
    on: s.on,
    reading: s.reading,
    lastRead: s.lastReadAt && timestampDate(s.lastReadAt),
    lastGood: s.lastGoodAt && timestampDate(s.lastGoodAt),
    lastGoodCount: s.lastGoodCount,
    failingSince: s.failingSince && timestampDate(s.failingSince),
    lastError: s.lastError,
    lastTruncated: s.lastTruncated,
    secretLost: s.secretLost,
    signInRemoved: s.signInRemoved,
    enabledComputers: s.enabledComputers,
    disabledComputers: s.disabledComputers,
    unknownComputers: s.unknownComputers,
    goneComputers: s.goneComputers,
    dropHeldAt: s.dropHeldAt && timestampDate(s.dropHeldAt),
    dropHeldCount: s.dropHeldCount,
    dropHeldTotal: s.dropHeldTotal,
    dropHeldReads: s.dropHeldReads,
    signInName: s.signInName,
    turnedOff: s.turnedOff,
  };
}

function fromComputer(c: ProtoComputer): DirectoryComputer {
  return {
    sourceId: c.sourceId,
    sourceName: c.sourceName,
    objectId: c.objectId,
    dnsHostName: c.dnsHostName,
    cn: c.cn,
    accountName: c.accountName,
    os: c.os,
    osVersion: c.osVersion,
    release: c.release,
    isWindows: c.isWindows,
    lastLogon: c.lastLogonAt && timestampDate(c.lastLogonAt),
    pwdLastSet: c.pwdLastSetAt && timestampDate(c.pwdLastSetAt),
    osChanged: c.osChangedAt && timestampDate(c.osChangedAt),
    createdThere: c.createdThereAt && timestampDate(c.createdThereAt),
    disabled: c.disabled,
    stateUnknown: c.stateUnknown,
    firstRead: c.firstReadAt && timestampDate(c.firstReadAt),
    lastRead: c.lastReadAt && timestampDate(c.lastReadAt),
    goneAt: c.goneAt && timestampDate(c.goneAt),
    deviceId: c.deviceId,
    probably: c.deviceProbably,
    dnsIp: c.dnsIp,
    dnsDeviceId: c.dnsDeviceId,
  };
}

export const [useDirectoryComputers, DirectoryComputersSource] = defineSource<Api>((transport) => {
  if (import.meta.env.VITE_SAMPLE === "true") return sampled(sample());
  const client = createClient(DirectoryComputersService, transport);
  return {
    async listSources(signal) {
      const res = await client.listDirectoryComputerSources({}, { signal });
      return {
        sources: res.sources.map(fromSource),
        signInDirectories: res.signInDirectories.map((d) => ({
          id: d.directoryId,
          name: d.name,
          servers: d.servers,
          startTls: d.startTls,
          ca: d.ca,
          serviceAccount: d.serviceAccount,
          on: d.on,
        })),
      };
    },
    async createSource(settings, secret) {
      const res = await client.createDirectoryComputerSource({ settings, secret });
      return {
        source: fromSource(res.source!),
        steps: res.steps.map((st) => ({ name: st.name, outcome: outcomeOf(st.outcome), text: st.text })),
        passed: res.passed,
      };
    },
    async updateSource(sourceId, revision, settings, secret) {
      const res = await client.updateDirectoryComputerSource({ sourceId, revision, settings, secret: secret ?? "" });
      return {
        source: fromSource(res.source!),
        steps: res.steps.map((st) => ({ name: st.name, outcome: outcomeOf(st.outcome), text: st.text })),
        passed: res.passed,
      };
    },
    async deleteSource(sourceId) {
      await client.deleteDirectoryComputerSource({ sourceId });
    },
    async turnOnSource(sourceId, revision) {
      const res = await client.turnOnDirectoryComputerSource({ sourceId, revision });
      return fromSource(res.source!);
    },
    async turnOffSource(sourceId) {
      await client.turnOffDirectoryComputerSource({ sourceId });
    },
    async readNow(sourceId) {
      const res = await client.readDirectoryComputersNow({ sourceId });
      return fromSource(res.source!);
    },
    async ofDevice(deviceId, signal) {
      const { computer } = await client.getComputerOfDevice({ deviceId }, { signal });
      return computer ? fromComputer(computer) : null;
    },
    async listComputers(query, signal) {
      const res = await client.listDirectoryComputers(
        {
          sourceId: query.sourceId ?? "",
          search: query.search ?? "",
          state: stateToProto[query.state ?? "all"],
          system: systemToProto[query.system ?? "all"],
          pageSize: query.pageSize ?? 50,
          offset: query.offset ?? 0,
        },
        { signal },
      );
      return {
        computers: res.computers.map(fromComputer),
        total: res.total,
        enabledTotal: res.enabledTotal,
        disabledTotal: res.disabledTotal,
        goneTotal: res.goneTotal,
        windowsTotal: res.windowsTotal,
        otherTotal: res.otherTotal,
        dnsKnowsNone: res.dnsKnowsNone,
      };
    },
  };
});

function sample(): Api {
  const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000);
  const daysAgo = (d: number) => new Date(Date.now() - d * 86_400_000);

  const signInDirectories: SignInDirectoryOption[] = [
    {
      id: "signin-ad-1",
      name: "Example AD",
      servers: ["dc1.example.com", "dc2.example.com"],
      startTls: false,
      ca: "",
      serviceAccount: "CN=Panoptes,OU=Services,DC=example,DC=com",
      on: true,
    },
  ];

  let computers: DirectoryComputer[] = sampleIsNew()
    ? []
    : [
        {
          sourceId: "src-office",
          sourceName: "Office AD",
          objectId: "00000000-0000-0000-0000-000000000001",
          deviceId: "dev_15",
          dnsHostName: "ws-birch.example.com",
          cn: "WS-BIRCH",
          accountName: "WS-BIRCH",
          os: "Windows 11 Pro",
          osVersion: "10.0 (26100)",
          release: "Windows 11 24H2",
          isWindows: true,
          lastLogon: hoursAgo(2),
          pwdLastSet: daysAgo(5),
          disabled: false,
          firstRead: daysAgo(30),
          lastRead: hoursAgo(3),
        },
        {
          sourceId: "src-office",
          sourceName: "Office AD",
          objectId: "00000000-0000-0000-0000-000000000002",
          deviceId: "",
          dnsHostName: "srv-ad-01.example.com",
          cn: "SRV-AD-01",
          accountName: "SRV-AD-01",
          os: "Windows Server 2025 Standard",
          osVersion: "10.0 (26100)",
          release: "Windows Server 2025",
          isWindows: true,
          lastLogon: hoursAgo(1),
          pwdLastSet: daysAgo(12),
          disabled: false,
          firstRead: daysAgo(30),
          lastRead: hoursAgo(3),
        },
        {
          sourceId: "src-office",
          sourceName: "Office AD",
          objectId: "00000000-0000-0000-0000-000000000003",
          deviceId: "dev_1b",
          probably: true,
          dnsHostName: "ws-maple.example.com",
          cn: "WS-MAPLE",
          accountName: "WS-MAPLE",
          os: "Windows 10 Enterprise LTSC",
          osVersion: "10.0 (19044)",
          release: "Windows 10 21H2",
          isWindows: true,
          lastLogon: daysAgo(16),
          pwdLastSet: daysAgo(20),
          disabled: false,
          firstRead: daysAgo(30),
          lastRead: hoursAgo(3),
        },
        {
          sourceId: "src-office",
          sourceName: "Office AD",
          objectId: "00000000-0000-0000-0000-000000000004",
          deviceId: "",
          dnsHostName: "dev-insider-02.example.com",
          cn: "DEV-INSIDER-02",
          accountName: "DEV-INSIDER-02",
          os: "Windows 11 Pro",
          osVersion: "10.0 (27744)",
          release: "",
          isWindows: true,
          lastLogon: hoursAgo(5),
          pwdLastSet: daysAgo(3),
          disabled: false,
          firstRead: daysAgo(10),
          lastRead: hoursAgo(3),
        },
        {
          sourceId: "src-office",
          sourceName: "Office AD",
          objectId: "00000000-0000-0000-0000-000000000005",
          deviceId: "",
          dnsIp: "192.0.2.77",
          dnsDeviceId: "dev_03",
          dnsHostName: "conf-laptop-19.example.com",
          cn: "CONF-LAPTOP-19",
          accountName: "CONF-LAPTOP-19",
          os: "Windows 10 Enterprise",
          osVersion: "10.0 (22631)",
          release: "Windows 11 23H2",
          isWindows: true,
          lastLogon: daysAgo(42),
          pwdLastSet: daysAgo(42),
          disabled: false,
          firstRead: daysAgo(30),
          lastRead: hoursAgo(3),
        },
        {
          sourceId: "src-office",
          sourceName: "Office AD",
          objectId: "00000000-0000-0000-0000-000000000006",
          deviceId: "",
          dnsHostName: "app-linux-03.example.com",
          cn: "APP-LINUX-03",
          accountName: "APP-LINUX-03",
          os: "Ubuntu",
          osVersion: "24.04",
          release: "",
          isWindows: false,
          lastLogon: daysAgo(2),
          disabled: false,
          firstRead: daysAgo(30),
          lastRead: hoursAgo(3),
        },
        {
          sourceId: "src-office",
          sourceName: "Office AD",
          objectId: "00000000-0000-0000-0000-000000000007",
          deviceId: "",
          dnsHostName: "retired-pc-09.example.com",
          cn: "RETIRED-PC-09",
          accountName: "RETIRED-PC-09",
          os: "Windows 10 Pro",
          osVersion: "10.0 (19045)",
          release: "Windows 10 22H2",
          isWindows: true,
          lastLogon: daysAgo(118),
          disabled: true,
          firstRead: daysAgo(30),
          lastRead: hoursAgo(3),
        },
        {
          sourceId: "src-office",
          sourceName: "Office AD",
          objectId: "00000000-0000-0000-0000-000000000008",
          deviceId: "",
          dnsHostName: "old-finance-04.example.com",
          cn: "OLD-FINANCE-04",
          accountName: "OLD-FINANCE-04",
          os: "Windows 10 Enterprise",
          osVersion: "10.0 (19045)",
          release: "Windows 10 22H2",
          isWindows: true,
          lastLogon: daysAgo(160),
          disabled: true,
          firstRead: daysAgo(30),
          lastRead: daysAgo(5),
          goneAt: daysAgo(3),
        },
      ];

  let sources: ComputerSource[] = sampleIsNew()
    ? []
    : [
        {
          id: "src-office",
          revision: 1n,
          settings: {
            name: "Office AD",
            signInDirectoryId: "",
            reuseLogin: false,
            servers: ["dc1.example.com", "dc2.example.com"],
            startTls: false,
            ca: "",
            serviceAccount: "CN=PanoptesComputers,OU=Services,DC=example,DC=com",
            base: "OU=Workstations,DC=example,DC=com",
          },
          on: true,
          reading: false,
          lastRead: hoursAgo(3),
          lastGood: hoursAgo(3),
          lastGoodCount: 7,
          lastError: "",
          lastTruncated: false,
          secretLost: false,
          signInRemoved: false,
          enabledComputers: 6,
          disabledComputers: 1,
          goneComputers: 1,
          dropHeldCount: 0,
          dropHeldTotal: 0,
          dropHeldReads: 0,
          signInName: "",
          turnedOff: false,
        },
      ];

  if (sampleIsFull()) {
    sources.push({
      id: "src-branch",
      revision: 1n,
      settings: {
        name: "Branch AD",
        signInDirectoryId: "signin-ad-1",
        reuseLogin: true,
        servers: [],
        startTls: false,
        ca: "",
        serviceAccount: "",
        base: "OU=Branch,DC=example,DC=com",
      },
      on: true,
      reading: false,
      lastRead: hoursAgo(1),
      lastGood: hoursAgo(1),
      lastGoodCount: 6,
      lastError: "",
      lastTruncated: false,
      secretLost: false,
      signInRemoved: false,
      enabledComputers: 24,
      disabledComputers: 0,
      goneComputers: 0,
      dropHeldAt: hoursAgo(1),
      dropHeldCount: 18,
      dropHeldTotal: 24,
      dropHeldReads: 1,
      signInName: "Example AD",
      turnedOff: false,
    });
    sources.push({
      ...sources[0]!,
      id: "src-lab",
      settings: { ...sources[0]!.settings, name: "Lab AD", signInDirectoryId: "signin-ad-1", reuseLogin: true, servers: [], serviceAccount: "", base: "" },
      lastRead: hoursAgo(2),
      lastGood: daysAgo(4),
      lastGoodCount: 221,
      failingSince: daysAgo(3),
      lastError: "The directory refused the login: the password has expired. Once the right password is under Signing in, Panoptes reads again by itself. Until then, it tries once a day, so that the account isn't locked.",
      enabledComputers: 212,
      disabledComputers: 9,
      goneComputers: 0,
      signInName: "Example AD",
    });
    const more = (sourceId: string, sourceName: string, prefix: string, enabled: number, disabled: number): DirectoryComputer[] =>
      Array.from({ length: enabled + disabled }, (_, i) => {
        const cn = `${prefix}-${String(i + 1).padStart(3, "0")}`;
        return {
          sourceId, sourceName, objectId: `${sourceId}-${i}`, deviceId: "", cn, accountName: cn, dnsHostName: `${cn.toLowerCase()}.example.com`,
          os: "Windows 11 Enterprise", osVersion: "10.0 (26100)", release: "Windows 11 24H2", isWindows: true,
          lastLogon: hoursAgo(3 + i), disabled: i >= enabled, firstRead: daysAgo(30), lastRead: hoursAgo(1),
        };
      });
    computers = [...computers, ...more("src-branch", "Branch AD", "BRANCH", 24, 0), ...more("src-lab", "Lab AD", "LAB", 212, 9)];
  }

  const goodSteps = (base: string): TestStep[] => [
    { name: "Connect and sign in", outcome: "good", text: "Connected over TLS and signed in." },
    { name: "Check the base", outcome: "good", text: base ? "The base is in this directory." : "Using the whole domain." },
    { name: "Read computers", outcome: "good", text: "Read 20 computers (and more), 19 with an operating system." },
  ];

  return {
    async listSources() {
      const now = sources;
      // Here, a read is over by the next look, and finds what's there already.
      sources = sources.map((s) => (s.reading ? { ...s, reading: false, lastRead: new Date(), lastGood: new Date(), lastGoodCount: s.enabledComputers + s.disabledComputers, lastError: "", failingSince: undefined } : s));
      return { sources: now, signInDirectories };
    },
    async createSource(settings) {
      const si = signInDirectories.find((d) => d.id === settings.signInDirectoryId);
      const passed = !settings.servers.some((s) => s.includes("fail"));
      const steps: TestStep[] = passed
        ? goodSteps(settings.base)
        : [{ name: "Connect and sign in", outcome: "failed", text: "Nothing answers there within two seconds. Look at the name and the port, and whether a firewall is in between." }];
      const created: ComputerSource = {
        id: `src-new-${sources.length}`,
        revision: 1n,
        settings,
        on: passed,
        reading: passed,
        lastError: passed ? "" : steps[0]!.text,
        lastTruncated: false,
        secretLost: false,
        signInRemoved: false,
        enabledComputers: 0,
        disabledComputers: 0,
        goneComputers: 0,
        dropHeldCount: 0,
        dropHeldTotal: 0,
        dropHeldReads: 0,
        lastGoodCount: 0,
        signInName: si?.name ?? "",
        turnedOff: false,
      };
      sources = [...sources, created];
      return { source: created, steps, passed };
    },
    async updateSource(id, _revision, settings) {
      const si = signInDirectories.find((d) => d.id === settings.signInDirectoryId);
      const passed = !settings.servers.some((s) => s.includes("fail"));
      const steps: TestStep[] = passed
        ? goodSteps(settings.base)
        : [{ name: "Connect and sign in", outcome: "failed", text: "Nothing answers there within two seconds. Look at the name and the port, and whether a firewall is in between." }];
      let updated!: ComputerSource;
      sources = sources.map((s) => {
        if (s.id !== id) return s;
        updated = {
          ...s,
          revision: s.revision + 1n,
          settings,
          on: passed && !s.turnedOff ? true : s.on,
          reading: passed && !s.turnedOff,
          lastError: passed ? "" : steps[0]!.text,
          signInRemoved: false,
          signInName: si?.name ?? "",
        };
        return updated;
      });
      return { source: updated, steps, passed };
    },
    async deleteSource(id) {
      sources = sources.filter((s) => s.id !== id);
      computers = computers.filter((c) => c.sourceId !== id);
    },
    async turnOnSource(id) {
      sources = sources.map((s) => (s.id === id ? { ...s, on: true, turnedOff: false, reading: true } : s));
      return sources.find((s) => s.id === id)!;
    },
    async turnOffSource(id) {
      sources = sources.map((s) => (s.id === id ? { ...s, on: false, turnedOff: true, reading: false } : s));
    },
    async readNow(id) {
      sources = sources.map((s) => (s.id === id ? { ...s, reading: true } : s));
      return sources.find((s) => s.id === id)!;
    },
    async ofDevice(id) {
      return computers.find((c) => c.deviceId === id && !c.goneAt) ?? null;
    },
    async listComputers(query) {
      let base = computers;
      if (query.sourceId) base = base.filter((c) => c.sourceId === query.sourceId);
      const q = (query.search ?? "").trim().toLowerCase();
      if (q) {
        base = base.filter((c) =>
          [c.dnsHostName, c.cn, c.accountName, c.os, c.osVersion, c.release].some((v) => v.toLowerCase().includes(q)),
        );
      }
      const enabledTotal = base.filter((c) => !c.goneAt && !c.disabled).length;
      const disabledTotal = base.filter((c) => !c.goneAt && c.disabled).length;
      const goneTotal = base.filter((c) => !!c.goneAt).length;
      const windowsTotal = base.filter((c) => !c.goneAt && c.isWindows).length;
      const otherTotal = base.filter((c) => !c.goneAt && !c.isWindows).length;

      let filtered = base;
      if (query.state === "active") filtered = filtered.filter((c) => !c.goneAt && !c.disabled);
      else if (query.state === "disabled") filtered = filtered.filter((c) => !c.goneAt && c.disabled);
      else if (query.state === "gone") filtered = filtered.filter((c) => !!c.goneAt);

      if (query.system === "windows") filtered = filtered.filter((c) => c.isWindows);
      else if (query.system === "other") filtered = filtered.filter((c) => !c.isWindows);

      const offset = query.offset ?? 0;
      const pageSize = query.pageSize ?? 50;
      return {
        computers: filtered.slice(offset, offset + pageSize),
        total: filtered.length,
        enabledTotal,
        disabledTotal,
        goneTotal,
        windowsTotal,
        otherTotal,
      };
    },
  };
}
