import { expect, test } from "vitest";
import { nameFor } from "./names";
import { hypervisors } from "./virtual";

const [source] = Object.values(import.meta.glob<string>("../../../../../internal/classify/virtual.go", { query: "?raw", import: "default", eager: true }));

test("the hypervisors are the server's", () => {
  const list = /var hypervisors = map\[string\]string\{([^}]*)\}/.exec(source!)![1]!;
  expect(Object.entries(hypervisors)).toEqual([...list.matchAll(/"([^"]+)": "([^"]+)"/g)].map(([, key, name]) => [key, name]));
});

test("their values have names", () => {
  expect(["yes", "no", "hyper-v", "new-one"].map((v) => nameFor("virtual", v))).toEqual(["virtual machine, or probably one", "not known to be one", "Hyper-V", "new-one"]);
});
