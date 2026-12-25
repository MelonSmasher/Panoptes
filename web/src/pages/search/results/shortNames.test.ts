import { expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import { shortNames } from "./shortNames";

const parse = (query: string) => createSampleApi().parse(query);
const home = ["nas.home.example", "printer.home.example", "tv.home.example"];

test("the domain that most of the names share is left out, and nothing else", () => {
  expect(shortNames([...home, "scale.dc.example.net", "Living room"])).toEqual(["nas", "printer", "tv", "scale.dc.example.net", "Living room"]);
  // Domains don't care about capitals, and one can be a single word.
  expect(shortNames(["Nas.LAN", "printer.lan", "tv.lan"])).toEqual(["Nas", "printer", "tv"]);
  // The longest one that's still most of them.
  expect(shortNames(["a.office.example.com", "b.office.example.com", "c.office.example.com", "d.lab.example.com"])).toEqual(["a", "b", "c", "d.lab.example.com"]);
  expect(shortNames(["a.office.example.com", "b.office.example.com", "c.lab.example.com", "d.lab.example.com"])).toEqual(["a.office", "b.office", "c.lab", "d.lab"]);
});

test("without a domain that most of them share, all names are whole", () => {
  for (const names of [home.slice(0, 2), [...home, "a", "b", "c"], [], ["192.0.2.1", "192.0.2.2", "198.51.2.1"], ["one. two", "three. two", "four. two"]]) expect(shortNames(names)).toEqual(names);
});

test("two that would look the same keep it", () => {
  // One that calls itself like another one doesn't get to look like it.
  expect(shortNames([...home, "NAS"])).toEqual(["nas.home.example", "printer", "tv", "NAS"]);
  expect(shortNames([...home, "tv.home.example"])).toEqual(["nas", "printer", "tv.home.example", "tv.home.example"]);
});

test("what tells two devices with one name apart stays, and so does a name that's only the domain", () => {
  expect(shortNames(["iphone.home.example \u00b791:3f:a2", "iphone.home.example \u00b700:53:2d", ...home])).toEqual(["iphone \u00b791:3f:a2", "iphone \u00b700:53:2d", "nas", "printer", "tv"]);
  expect(shortNames([...home, "home.example"])).toEqual(["nas", "printer", "tv", "home.example"]);
});

test("whoever looks for the domain gets to see it", async () => {
  for (const query of ["home.example", "hostname:*.home.example", "home"]) expect(shortNames(home, await parse(query))).toEqual(home);
  for (const query of ["", "port:22", "nas", "site:home"]) expect(shortNames(home, await parse(query))).toEqual(["nas", "printer", "tv"]);
});
