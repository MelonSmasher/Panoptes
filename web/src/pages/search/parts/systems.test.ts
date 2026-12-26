import { expect, test } from "vitest";
import { nameFor } from "./names";
import { systems, withFamilies } from "./systems";

const [source] = Object.values(import.meta.glob<string>("../../../../../internal/classify/systems.go", { query: "?raw", import: "default", eager: true }));

test("the systems are the server's", () => {
  const server = [...source!.matchAll(/^\s*"([a-z0-9-]+)":\s*\{"([^"]+)",\s*"([a-z0-9-]*)"\}/gm)].map(([, key, name, within]) => [key, name, within]);
  expect(server.length).toBeGreaterThan(40);
  expect(Object.entries(systems).map(([key, { name, within }]) => [key, name, within ?? ""])).toEqual(server);
});

test("a system is found by its families, and called by its name", () => {
  expect(withFamilies("proxmox")).toEqual(["proxmox", "debian", "linux"]);
  expect([nameFor("os", "macos"), nameFor("os.probably", "ios-or-ipados"), nameFor("service.os", "macos"), nameFor("os", "new-one")]).toEqual(["macOS", "iOS or iPadOS", "macos", "new-one"]);
});

test("phone and access point systems have their product names in search", () => {
  expect(nameFor("os", "polycom-uc")).toBe("Polycom UC Software");
  expect(nameFor("os.probably", "cisco-phoneos")).toBe("Cisco PhoneOS");
  expect(nameFor("os", "hiveos")).toBe("HiveOS (IQ Engine)");
});

test("storage systems are found by what's behind them", () => {
  expect(withFamilies("onefs")).toEqual(["onefs", "freebsd", "bsd"]);
  expect(withFamilies("dd-os")).toEqual(["dd-os", "linux"]);
  expect([nameFor("os", "ontap"), nameFor("os", "purity-fa")]).toEqual(["ONTAP", "Purity//FA"]);
  expect([withFamilies("quts-hero"), withFamilies("sfos")]).toEqual([["quts-hero", "linux"], ["sfos", "linux"]]);
});
