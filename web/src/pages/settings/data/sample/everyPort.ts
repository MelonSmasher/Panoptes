import { Code, ConnectError } from "@connectrpc/connect";
import type { EveryPort, Network, SettingsApi } from "../types";

interface Options {
  /** This version has it. */
  available: boolean;
  empty: boolean;
  network: Network;
}

/** A plant's controller keeps its network out of it, and the guest network has no worker. */
export function sampleEveryPort({ available, empty, network }: Options): Pick<SettingsApi, "everyPort" | "setEveryPort" | "setRangeEveryPort"> {
  let [enabled, answered] = [false, false];
  const off = new Set<string>();
  const none = { total: 0, first: [] };
  const plc = { id: "dev_plc", name: "plc-dock" };
  const check = () => {
    if (!available) throw new ConnectError("this version can't scan every port of all devices yet", Code.FailedPrecondition);
  };
  return {
    async everyPort(brief): Promise<EveryPort> {
      const some = { available, enabled, answered, estimates: [], ranges: [], machines: none, printers: none, troubled: none, unscanned: none, neighbors: 0, settingDiffers: false };
      if (!available || brief) return some;
      const ranges = network.ranges.map(({ id, settings: { cidr }, space }) => ({ id, cidr, space, off: off.has(id), because: space.name === "lab" ? plc : undefined }));
      if (empty) return { ...some, ranges };
      const main = network.spaces.find((s) => s.name === "main")!;
      return {
        ...some,
        ranges,
        estimates: [{ space: main, devices: 214, routed: 214, silent: 2, days: 7, workers: 1, workersNeeded: 0, perHour: 83_480, mostPerHour: 108_000, measured: true }],
        machines: { total: 1, first: [plc] },
        printers: { total: 3, first: [{ id: "dev_04", name: "printer-hall" }, { id: "dev_05", name: "printer-office" }, { id: "dev_06", name: "" }] },
        troubled: { total: 1, first: [{ id: "dev_09", name: "plug-window" }] },
        unscanned: { total: 1, first: [{ id: "dev_10", name: "relay-shed" }] },
        neighbors: 6,
        standstill: enabled ? { whyNot: "range_not_scanned", because: { id: "dev_12", name: "lobby-tv" } } : undefined,
      };
    },
    async setEveryPort(on) {
      check();
      [enabled, answered] = [on, true];
    },
    async setRangeEveryPort(id, left) {
      check();
      if (left) off.add(id);
      else off.delete(id);
    },
  };
}
