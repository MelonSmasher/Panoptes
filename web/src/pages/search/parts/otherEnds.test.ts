import { expect, test } from "vitest";
import type { Neighbor } from "../data/network";
import { otherEnds } from "./otherEnds";

const far = (more: Partial<Neighbor> = {}): Neighbor => ({ protocol: "lldp", name: "SW_FAR_01.far.example", description: "", capabilities: ["bridge", "router"], port: "Te1/0/5", mac: "00:00:5e:00:53:71", ips: [], ...more });

test("a switch that nobody reads is at the other end by the name that it announces, with its port", () => {
  expect(otherEnds({ neighbors: [far()] })).toEqual([{ name: "SW_FAR_01.far.example", port: "Te1/0/5", id: undefined, read: false }]);
  expect(otherEnds({ neighbors: [far({ known: { id: "dev_far", name: "far" } })] })).toEqual([{ name: "SW_FAR_01.far.example", port: "Te1/0/5", id: "dev_far", read: false }]);
  expect(otherEnds({ neighbors: [far({ name: "" })] })[0]!.name).toBe("00:00:5e:00:53:71");
});

test("it's there once, however many protocols it speaks", () => {
  expect(otherEnds({ neighbors: [far({ port: "" }), far({ protocol: "cdp", name: "SW_FAR_01", mac: "", port: "TenGigabitEthernet1/0/5" })] })).toEqual([{ name: "SW_FAR_01.far.example", port: "TenGigabitEthernet1/0/5", id: undefined, read: false }]);
  expect(otherEnds({ neighbors: [far(), far({ mac: "00:00:5e:00:53:72" })] })).toHaveLength(2);
  expect(otherEnds({ neighbors: [far({ mac: "", name: "192.0.2.7" }), far({ mac: "", name: "192.0.2.8" })] })).toHaveLength(2);
});

test("one that's read goes by its own name, also if only it says so", () => {
  const device = { device: { id: "dev_b", name: "sw-b" }, port: "2" };
  expect(otherEnds({ neighbors: [far({ device, name: "b.example" })], leadsTo: device.device })).toEqual([{ name: "sw-b", port: "2", id: "dev_b", read: true }]);
  expect(otherEnds({ neighbors: [], leadsTo: device.device })).toEqual([{ name: "sw-b", port: "", id: "dev_b", read: true }]);
});

test("a phone, an access point and a computer aren't where a cable leads on", () => {
  for (const more of [{ capabilities: ["bridge", "telephone"] }, { capabilities: ["bridge", "wlan_access_point"] }, { capabilities: ["station_only"] }, { capabilities: [] }] as Partial<Neighbor>[]) {
    expect(otherEnds({ neighbors: [far(more)] })).toEqual([]);
  }
});
