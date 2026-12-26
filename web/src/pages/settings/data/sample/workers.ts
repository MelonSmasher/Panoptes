import { Code, ConnectError } from "@connectrpc/connect";
import type { CameraPictures, CreatedWorker, Named, Network, SettingsApi, SiteScans, Worker, WorkerSettings } from "../types";

const minute = 60_000;
const day = 24 * 60 * minute;

type WorkersApi = Pick<SettingsApi, "cameraPictures" | "allowCameraPictures" | "workers" | "scansBySite" | "createWorker" | "createWorkerToken" | "updateWorker" | "revokeWorker">;

interface Options {
  now: number;
  empty: boolean;
  /** How long it takes until somebody has run the command with a new token. */
  enrollAfter: number;
  network: Network;
}

/** Workers for the sample's address spaces, apart from the guests' one. */
export function sampleWorkers({ now, empty, enrollAfter, network }: Options): WorkersApi {
  const refuse = (message: string, code = Code.InvalidArgument) => new ConnectError(message, code);
  const ago = (ms: number) => new Date(now - ms);
  const space = (name: string): Named[] => network.spaces.filter((s) => s.name === name);
  const site = (name: string): Named[] => network.sites.filter((s) => s.name === name).map(({ id, name }) => ({ id, name }));
  const workers: Worker[] = empty
    ? []
    : [
        { id: "worker_office", name: "worker-office", spaces: space("main"), sites: [], state: "online", lastHeard: ago(9_000), enrolled: ago(31 * day), version: "0.3.0", scanning: 2 },
        { id: "worker_lab", name: "worker-lab", spaces: space("lab"), sites: site("Lab"), state: "offline", lastHeard: ago(3 * 60 * minute), enrolled: ago(12 * day), version: "0.3.0", scanning: 0 },
        { id: "worker_warehouse", name: "worker-warehouse", guardCanAllow: true, guardAddresses: { agent: "panoptes.example:8444", nats: ["panoptes.example:4222"] }, spaces: space("main"), sites: site("Warehouse"), state: "online", lastHeard: ago(12_000), enrolled: ago(5 * day), version: "0.3.0", scanning: 1 },
        { id: "worker_old", name: "worker-trial", spaces: space("main"), sites: [], state: "revoked", lastHeard: ago(40 * day), enrolled: ago(60 * day), revoked: ago(31 * day), version: "0.2.1", scanning: 0 },
      ];
  let made = 0;
  let cameras: CameraPictures = { allowed: false, unavailable: false };

  function find(id: string): Worker {
    const worker = workers.find((w) => w.id === id);
    if (!worker) throw refuse("there's no such worker", Code.NotFound);
    return worker;
  }
  function check({ name, spaceIds, siteIds = [] }: WorkerSettings, id?: string): { name: string; spaces: Named[]; sites: Named[] } {
    if (workers.some((w) => w.id !== id && w.name.toLowerCase() === name.toLowerCase())) throw refuse(`there's already a worker called ${name}`, Code.AlreadyExists);
    return { name, spaces: network.spaces.filter((s) => spaceIds.includes(s.id)), sites: network.sites.filter((s) => siteIds.includes(s.id)).map(({ id, name }) => ({ id, name })) };
  }
  function give(worker: Worker): CreatedWorker {
    const expires = new Date(Date.now() + 60 * minute);
    worker.tokenExpires = expires;
    return {
      worker: structuredClone(worker),
      secret: "panoptes1_c2FtcGxlLXRva2VuLXRoYXQtb3BlbnMtbm90aGluZ3NhbXBsZS10b2tlbi10aGF0LW9wZW5zLW5vdGhpbmc",
      serverUrl: "https://panoptes.example:8444",
      expires,
    };
  }

  return {
    cameraPictures: async () => cameras,
    async allowCameraPictures(allowed) {
      return (cameras = { allowed, unavailable: false, by: { id: "user_1", name: "alma" }, at: new Date() });
    },
    async workers() {
      for (const worker of workers) {
        const enrolled = worker.tokenExpires && new Date(worker.tokenExpires.getTime() - 60 * minute + enrollAfter);
        if (!enrolled || enrolled.getTime() > Date.now()) continue;
        Object.assign(worker, { state: "online", enrolled, lastHeard: new Date(), revoked: undefined, tokenExpires: undefined, version: "0.3.0", scanning: 0 });
      }
      const last = (w: Worker) => (w.state === "revoked" ? 1 : 0);
      return structuredClone(workers.toSorted((a, b) => last(a) - last(b) || a.name.localeCompare(b.name)));
    },
    async scansBySite(): Promise<SiteScans[]> {
      if (empty) return [];
      const does = { Office: ["worker_office", 171, 166, 3, 2, 12 * minute], Warehouse: ["worker_warehouse", 38, 37, 0, 1, 0], Lab: ["worker_lab", 23, 14, 9, 0, 170 * minute] } as Record<string, [string, number, number, number, number, number]>;
      return network.sites.map(({ id, name }) => {
        const [by, devices, scanned, waiting, underway, waits] = does[name] ?? ["", 0, 0, 0, 0, 0];
        const own = workers.filter((w) => w.sites.some((s) => s.id === id) && w.state !== "revoked");
        const silent = own.length > 0 && own.every((w) => w.state === "offline") ? own[0]!.lastHeard : undefined;
        const others = workers.filter((w) => w.sites.length === 0 && ["online", "offline"].includes(w.state));
        const standIn = others.some((w) => w.state === "online");
        const mine = own.length > 0 && !(standIn && silent && Date.now() - silent.getTime() > 60 * minute);
        const charge = mine ? own : others;
        const called = ({ id, name }: Worker) => ({ id, name });
        return {
          site: { id, name }, devices, scanned, waiting, underway, waitingSince: waiting > 0 ? ago(waits) : undefined, byWorker: scanned > 0 ? [{ worker: called(find(by)), devices: scanned }] : [],
          inCharge: charge.map(called), own: mine, ownSilentSince: silent, standIn, nobodyIn: [],
        };
      });
    },
    async createWorker(settings) {
      const worker: Worker = { id: `worker_new-${++made}`, ...check(settings), state: "not_enrolled", version: "", scanning: 0 };
      workers.push(worker);
      return give(worker);
    },
    createWorkerToken: async (id) => give(find(id)),
    async updateWorker(id, settings) {
      const worker = find(id);
      const siteIds = settings.siteIds ?? worker.sites.map((s) => s.id);
      return structuredClone(Object.assign(worker, check({ ...settings, siteIds }, id), settings.siteIds && { siteByItself: undefined, followsGuard: undefined, partly: undefined }));
    },
    async revokeWorker(id) {
      const worker = find(id);
      const enrolled = worker.state !== "not_enrolled";
      Object.assign(worker, { tokenExpires: undefined, scanning: 0, ...(enrolled && { state: "revoked", revoked: new Date() }) });
    },
  };
}
