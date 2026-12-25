import { Code, ConnectError } from "@connectrpc/connect";
import type { CameraPictures, CreatedWorker, Named, Network, SettingsApi, Worker, WorkerSettings } from "../types";

const minute = 60_000;
const day = 24 * 60 * minute;

type WorkersApi = Pick<SettingsApi, "cameraPictures" | "allowCameraPictures" | "workers" | "createWorker" | "createWorkerToken" | "updateWorker" | "revokeWorker">;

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
  const workers: Worker[] = empty
    ? []
    : [
        { id: "worker_office", name: "worker-office", spaces: space("main"), state: "online", lastHeard: ago(9_000), enrolled: ago(31 * day), version: "0.3.0", scanning: 2 },
        { id: "worker_lab", name: "worker-lab", spaces: space("lab"), state: "offline", lastHeard: ago(3 * 60 * minute), enrolled: ago(12 * day), version: "0.3.0", scanning: 0 },
        { id: "worker_old", name: "worker-trial", spaces: space("main"), state: "revoked", lastHeard: ago(40 * day), enrolled: ago(60 * day), revoked: ago(31 * day), version: "0.2.1", scanning: 0 },
      ];
  let made = 0;
  let cameras: CameraPictures = { allowed: false, unavailable: false };

  function find(id: string): Worker {
    const worker = workers.find((w) => w.id === id);
    if (!worker) throw refuse("there's no such worker", Code.NotFound);
    return worker;
  }
  function check({ name, spaceIds }: WorkerSettings, id?: string): { name: string; spaces: Named[] } {
    if (workers.some((w) => w.id !== id && w.name.toLowerCase() === name.toLowerCase())) throw refuse(`there's already a worker called ${name}`, Code.AlreadyExists);
    return { name, spaces: network.spaces.filter((s) => spaceIds.includes(s.id)) };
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
    async createWorker(settings) {
      const worker: Worker = { id: `worker_new-${++made}`, ...check(settings), state: "not_enrolled", version: "", scanning: 0 };
      workers.push(worker);
      return give(worker);
    },
    createWorkerToken: async (id) => give(find(id)),
    async updateWorker(id, settings) {
      return structuredClone(Object.assign(find(id), check(settings, id)));
    },
    async revokeWorker(id) {
      const worker = find(id);
      const enrolled = worker.state !== "not_enrolled";
      Object.assign(worker, { tokenExpires: undefined, scanning: 0, ...(enrolled && { state: "revoked", revoked: new Date() }) });
    },
  };
}
