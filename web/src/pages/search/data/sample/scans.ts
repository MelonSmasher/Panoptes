import { Code, ConnectError } from "@connectrpc/connect";
import type { Cameras, InPlace, Named, OwnPort, Scan, ScanSettings, SearchApi, Vnc } from "../types";
import type { SampleDevice } from "./devices";

const second = 1000;
const hour = 3600 * second;
const usual: ScanSettings = { off: false, everyHours: 0, allPorts: false };

/** How long one of the sample's scans takes. */
const length = 6 * second;

/** The sample's router redirects the DNS of the warehouse. */
const redirected = ({ bindings }: SampleDevice, now: number): InPlace[] =>
  bindings.filter((b) => !b.to && b.ip.startsWith("198.51.100.")).flatMap(({ ip }) => (["tcp", "udp"] as const).map((transport) => ({ ip, transport, port: 53, protocol: "dns", since: new Date(now - 30 * hour), last: new Date(now - 6 * hour), listed: false })));

/** Scans of the sample devices. The guests have no worker, and a stale device has no address. */
export function sampleScans(find: (id: string) => SampleDevice, now: number): Pick<SearchApi, "scans" | "scanNow" | "scanAllPorts" | "allowAllPorts" | "cancelScan" | "updateScans" | "setOwnPort" | "allowVnc" | "allowCamera"> {
  const chosen = new Map<string, ScanSettings>();
  const asked = new Map<string, number>();
  const own = new Map<string, OwnPort[]>();
  const watched = new Map<string, Pick<Cameras, "allowed" | "by" | "at">>();
  const screens = new Map<string, Pick<Vnc, "allowed" | "by" | "at">>();

  function cameras({ id, services }: SampleDevice): Cameras | undefined {
    const ports = services.filter((s) => s.protocol === "rtsp").map((s) => s.port);
    return ports.length === 0 ? undefined : { unavailable: false, allowed: false, ...watched.get(id), ports, looks: [] };
  }

  /** Those with VNC were looked at six hours ago, if somebody has allowed it by now. */
  function vnc({ id, services, bindings }: SampleDevice): Vnc | undefined {
    const ports = services.filter((s) => s.protocol === "vnc").map((s) => s.port);
    if (ports.length === 0) return undefined;
    const said = screens.get(id) ?? { allowed: false };
    const space = bindings[0]!.space;
    return { unavailable: false, ...said, ports, looks: said.allowed ? ports.map((port) => ({ space, port, outcome: "password", reason: "", width: 0, height: 0, at: new Date(now - 6 * hour), gone: false })) : [] };
  }

  function scan(device: SampleDevice, space: Named, open: boolean): Scan {
    const { off, everyHours } = chosen.get(device.id) ?? usual;
    const start = asked.get(device.id);
    const worker = { id: "worker_office", name: "worker-office" };
    // Each device has its own time of the day.
    const turn = ([...device.id].reduce((sum, c) => sum + c.charCodeAt(0) * 37, 0) % 20) + 1;
    const last = start !== undefined && start + length <= Date.now() ? start + length : now - turn * hour;
    const probed = device.services.some((s) => s.source === "active");
    const state = !open ? "no_address" : space.name === "guest" ? "no_worker" : off ? "off" : start !== undefined && start + length > Date.now() ? "underway" : "planned";
    return {
      space,
      state,
      due: state === "planned" ? new Date(last + (everyHours || 24) * hour) : undefined,
      again: false,
      cancelled: false,
      last: probed ? { finished: new Date(last), outcome: "complete", worker, left: [], silent: false, cancelled: false, stopped: 0 } : undefined,
      notAsked: probed && device.bindings.some((b) => b.space.name === "guest" && b.space.id !== space.id) ? { why: "address", ip: device.bindings.find((b) => b.space.id !== space.id)!.ip } : undefined,
    };
  }

  return {
    async scans(id) {
      const device = find(id);
      const spaces = new Map(device.bindings.map((b) => [b.space.id, b.space]));
      return {
        settings: { ...(chosen.get(id) ?? usual) },
        scans: [...spaces.values()].map((space) => scan(device, space, device.bindings.some((b) => b.space.id === space.id && !b.to && !b.contested))),
        inPlace: redirected(device, now),
        forNetworks: device.speaksForOthers.some((s) => s.how === "answers") ? [{ network: "198.51.100.0/24", transport: "udp", port: 53, protocol: "dns", addresses: 9 }] : [],
        ownPorts: own.get(device.id) ?? [],
        busy: device.services.filter((s) => s.source === "active" && s.port === 502).map(({ ip = "", port }) => ({ ip, port, since: new Date(now - 30 * hour), last: new Date(now - 6 * hour) })),
        vnc: vnc(device),
        cameras: cameras(device),
      };
    },
    async setOwnPort(id, transport, port, isOwn) {
      const device = find(id);
      const others = (own.get(device.id) ?? []).filter((p) => p.port !== port || p.transport !== transport);
      own.set(device.id, isOwn ? [...others, { transport, port, by: { id: "user_1", name: "alma" }, at: new Date() }] : others);
    },
    async allowVnc(id, allowed) {
      screens.set(find(id).id, { allowed, by: { id: "user_1", name: "alma" }, at: new Date() });
    },
    async allowCamera(id, allowed, retryOnly) {
      if (retryOnly) return; // the sample has no login findings
      watched.set(find(id).id, { allowed, by: { id: "user_1", name: "alma" }, at: new Date() });
    },
    async scanNow(id) {
      const device = find(id);
      if (chosen.get(id)?.off) throw new ConnectError("scanning is switched off for this device", Code.FailedPrecondition);
      const own = device.bindings.filter((b) => !b.to && !b.contested);
      if (own.length === 0) throw new ConnectError("this device has no address right now that's its own", Code.FailedPrecondition);
      if (own.every((b) => b.space.name === "guest")) throw new ConnectError("there's no worker for guest, so there's nobody who could scan it", Code.FailedPrecondition);
      asked.set(id, Date.now());
    },
    async scanAllPorts(id) {
      const device = find(id);
      if (chosen.get(id)?.off) throw new ConnectError("scanning is switched off for this device", Code.FailedPrecondition);
      const own = device.bindings.filter((b) => !b.to && !b.contested);
      if (own.length === 0) throw new ConnectError("this device has no address right now that's its own", Code.FailedPrecondition);
      if (own.every((b) => b.space.name === "guest")) throw new ConnectError("there's no worker for guest, so there's nobody who could scan it", Code.FailedPrecondition);
      asked.set(id, Date.now());
    },
    async allowAllPorts(id) {
      find(id);
    },
    async cancelScan(id) {
      if (!asked.delete(find(id).id)) throw new ConnectError("this device isn't being scanned, and nobody has asked for it", Code.FailedPrecondition);
    },
    async updateScans(id, settings) {
      chosen.set(find(id).id, { ...settings });
    },
  };
}
