import type { Connection, ConnectedAt, ConnectionsSource } from "./connections";
import { sampleDevices, samplePeople } from "./whoseSample";

const day = 86_400_000;

/** When some of the sample's devices were connected: a laptop that walks around, a computer in a room, and a storage box that never sleeps. */
export function sampleConnections(isNew: boolean): ConnectionsSource {
  const office = { id: "site_office", name: "Office" };
  const lab = { id: "site_lab", name: "Lab" };
  const sw = { id: "dev_sw_office", name: "sw-office" };
  const on = (port: string): ConnectedAt => ({ site: office, port: { device: sw, port } });
  const wifi = (id: string, name: string): ConnectedAt => ({ site: office, accessPoint: { id, name }, wifi: "Staff" });
  const lobby = wifi("dev_05", "ap-lobby");
  const library = wifi("", "ap-library");
  const desk = on("Gi1/0/9");
  const person = (name: string) => ({ account: `EXAMPLE\\${name}`, fullName: samplePeople[name]?.fullName });
  /** Some days ago, from one time of the day to another. */
  const time = (id: string, ago: number, from: string, to: string | undefined, places: ConnectedAt[], people: string[] = [], more: Partial<Connection> = {}): Connection => {
    const at = (clock: string) => {
      const [h, m] = clock.split(":").map(Number);
      const date = new Date(Date.now() - ago * day);
      date.setHours(h!, m, 0, 0);
      return date;
    };
    return { from: at(from), to: to ? at(to) : undefined, orEarlier: false, orLater: false, places, placeCount: places.length, people: people.map(person), device: { id, name: sampleDevices[id]?.name ?? "" }, ...more };
  };
  const hours = (n: number) => new Date(Date.now() - n * 3_600_000);
  const all: Connection[] = isNew
    ? []
    : [
        { ...time("dev_14", 0, "8:00", undefined, [desk], ["alma"]), from: hours(3.2) },
        time("dev_14", 1, "13:04", "17:22", [library, wifi("", "ap-stairs"), lobby, desk], ["alma"]),
        time("dev_14", 1, "8:01", "12:10", [desk], ["alma"], { pluggedIn: hours(27) }),
        time("dev_14", 2, "8:12", "16:40", [desk], ["alma"], { orLater: true }),
        time("dev_14", 4, "9:30", "9:32", [{ site: lab }]),
        time("dev_14", 5, "7:55", "15:20", [library], ["alma", "lee"]),
        ...Array.from({ length: 24 }, (_, i) => time("dev_14", 7 + i, "8:05", `16:${10 + i}`, [i % 3 ? desk : library], ["alma"])),
        { ...time("dev_15", 0, "8:00", undefined, [on("Gi1/0/10")], ["sam", "lee"]), from: hours(5) },
        time("dev_15", 1, "7:48", "18:05", [on("Gi1/0/10")], ["robin"], { pluggedIn: hours(5) }),
        time("dev_15", 2, "8:20", "17:31", [on("Gi1/0/10")], ["sam"], { pluggedIn: new Date(new Date(Date.now() - 2 * day).setHours(19, 2, 0, 0)) }),
        { ...time("dev_02", 0, "8:00", undefined, [on("Gi1/0/2")]), from: new Date(Date.now() - 20 * day + 60_000), orEarlier: true },
        { ...time("dev_1e", 3, "11:15", "19:02", [lobby], ["sam"]) },
      ];
  const answer = (list: Connection[], limit: number) => ({ list: list.toSorted((a, b) => b.from.getTime() - a.from.getTime()).slice(0, limit), more: list.length > limit, within: 5 });
  return {
    async device(id, limit) { return answer(all.filter((c) => c.device.id === id), limit); },
    async person({ name }, limit) { return answer(all.filter((c) => c.people.some((p) => p.account === name || p.fullName === name)), limit); },
  };
}
