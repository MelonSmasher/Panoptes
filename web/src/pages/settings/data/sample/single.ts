import { Code, ConnectError } from "@connectrpc/connect";
import type { DeviceReading } from "../../../search/data/types";
import type { SingleApi } from "../single";
import type { Eye, Named, Network, SingleKind, SingleLogin, SingleLoginDevice, SingleReading, SingleTarget, SnmpCredentials } from "../types";

const refuse = (message: string, code: Code) => new ConnectError(message, code);
const named = ({ id, name }: Named): Named => ({ id, name });

/** What each kind of device says when it's asked. */
export function sampleReadings(kind: SingleKind, at: Date): DeviceReading[] {
  const line = (object: string, label: string, value: string, more: Partial<DeviceReading> = {}): DeviceReading => ({ kind, object, label, value, at, sequence: 1n, stale: false, other: false, onBattery: false, ...more });
  const up = line("hrSystemUptime", "Running for", "12 days, 3 hours");
  if (kind === "ups") {
    return [line("upsOutputSource", "Power", "On mains"), line("upsEstimatedChargeRemaining", "Charge", "100%"), line("upsEstimatedMinutesRemaining", "Time left", "About 34 min"), line("upsBatteryStatus", "Battery", "Normal"), up];
  }
  if (kind === "storage") {
    return [line("hrStorageTable", "/volume1", "91% full", { percent: 91 }), line("hrStorageTable", "/volume2", "43% full", { percent: 43 }), line("hrStorageTable", "Memory", "63% used, with cache"), line("hrStorageTable", "/boot", "22% full", { percent: 22, other: true }), up];
  }
  return [
    ...([["Black", 40], ["Cyan", 12], ["Magenta", 66], ["Yellow", 71]] as const).map(([colour, percent]) => line("prtMarkerSuppliesTable", `${colour} toner`, `${percent}%`, { percent, measure: "toner" })),
    line("prtMarkerTable", "Impressions", "12,408"),
    line("prtGeneralTable", "Serial number", "BL42-90817"),
    up,
  ];
}

/**
 * Printers and the like that are read one by one. Any login works, apart from the user or community "wrong", and
 * battery backups with the user "old", which don't know the standard.
 */
export function sampleSingle({ now, empty, network, eyes }: { now: number; empty: boolean; network: Network; eyes: Eye[] }): SingleApi {
  let made = 0;
  const v3 = (user: string): SnmpCredentials => ({ version: "v3", user, auth: "sha1", authPassphrase: "", priv: "aes128", privPassphrase: "" });
  const logins: { id: string; name: string; access: SnmpCredentials }[] = empty ? [] : [{ id: "single_printers", name: "Printers", access: v3("panoptes") }, { id: "single_labels", name: "Label printers", access: { version: "v2c", community: "", byVrf: {} } }];
  const read = new Map<string, SingleReading>();
  const names = new Map([["dev_04", "prn-accounts"], ["dev_05", "prn-labels"], ["dev_03", "prn-front-desk"], ["dev_02", "tank"]]);

  function find(id: string) {
    const found = logins.find((l) => l.id === id);
    if (!found) throw refuse("there's no such device SNMP login", Code.NotFound);
    return found;
  }
  function free(name: string, id?: string) {
    if (logins.some((l) => l.name === name && l.id !== id)) throw refuse(`there's already a login called "${name}"`, Code.AlreadyExists);
    return name;
  }
  function approve({ deviceId, kind, spaceId, address, port, eyeId, loginId }: SingleTarget, more: Partial<SingleReading> = {}): SingleReading {
    const one: SingleReading = { kind, address, port, space: named(network.spaces.find((s) => s.id === spaceId)!), eye: named(eyes.find((e) => e.id === eyeId)!), login: named(find(loginId)), refused: false, waits: "", waitsHelp: "", stopped: "", refusedWhy: "", since: new Date(), ...more };
    read.set(deviceId, one);
    return one;
  }
  if (!empty) {
    const since = new Date(now - 40 * 86_400_000);
    approve({ deviceId: "dev_04", kind: "printer", spaceId: "aspace_main", address: "192.0.2.22", port: 161, eyeId: "eye_eye-office", loginId: "single_printers" }, { since, refused: true });
    approve({ deviceId: "dev_05", kind: "printer", spaceId: "aspace_main", address: "198.51.100.77", port: 161, eyeId: "eye_eye-warehouse", loginId: "single_labels" }, { since });
  }
  const shown = ({ id, name, access }: (typeof logins)[number]): SingleLogin => ({
    id,
    name,
    access: access.version === "v3" ? { version: "v3", user: access.user, auth: access.auth, priv: access.priv } : { version: "v2c", user: "", auth: "", priv: "" },
    warnings: access.version === "v3" ? [] : ["SNMPv2c isn't encrypted: whoever can listen in gets the community string, and with it everything that this device tells. Use SNMPv3 if the device can."],
    devices: [...read].filter(([, r]) => r.login.id === id).map(([device, r]): SingleLoginDevice => ({ id: device, name: names.get(device) ?? "", address: r.address, refused: r.refused })),
  });

  return {
    singleLogins: async () => logins.toSorted((a, b) => a.name.localeCompare(b.name)).map(shown),
    async createSingleLogin(name, access) {
      const one = { id: `single_new-${++made}`, name: free(name), access };
      logins.push(one);
      return shown(one);
    },
    async updateSingleLogin(id, name, access) {
      if (access && access.version !== find(id).access.version && [...read.values()].some((r) => r.login.id === id)) throw refuse("devices take this login, so it can't change between SNMPv2c and SNMPv3", Code.FailedPrecondition);
      const one = Object.assign(find(id), { name: free(name, id) }, access && { access });
      for (const r of read.values()) if (r.login.id === id) Object.assign(r, { login: named(one) }, access && { refused: false, since: new Date() });
      return shown(one);
    },
    async deleteSingleLogin(id) {
      logins.splice(logins.indexOf(find(id)), 1);
      for (const [device, r] of read) if (r.login.id === id) read.delete(device);
    },
    single: async (deviceId) => structuredClone({ reading: read.get(deviceId) }),
    async testSingle({ kind, loginId }) {
      const { access } = find(loginId);
      if (access.version === "v2c" && access.community === "wrong") return { problem: "timeout", message: "the device doesn't answer" };
      if (access.version === "v3" && access.user === "wrong") return { problem: "auth", message: "the device doesn't know this user" };
      const readings = sampleReadings(kind, new Date());
      if (kind !== "ups" || access.version !== "v3" || access.user !== "old") return { readings };
      return { readings: [{ ...readings[0]!, object: "poll", label: "UPS", value: "This device reports no standard UPS readings." }, readings.at(-1)!] };
    },
    async saveSingle(target) {
      approve(target);
      return find(target.loginId).access.version === "v2c" ? ["SNMPv2c sends the community string in clear text, so whoever can listen in gets it."] : [];
    },
    async stopSingle(deviceId) {
      read.delete(deviceId);
    },
  };
}
