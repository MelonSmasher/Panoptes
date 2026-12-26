import { expect, test } from "vitest";
import { fromTop, here } from "./base";

const at = (pathname: string, search = "") => ({ pathname, search });

test("at the top of a server, every address stays as it is", () => {
  expect(fromTop("/map/site_office", "")).toBe("/map/site_office");
  expect(here(at("/", "?q=port%3A22"), "")).toEqual(at("/", "?q=port%3A22"));
  expect(here(at("/settings/account"), "")).toEqual(at("/settings/account"));
});

test("in a folder, the app's own addresses get it in front, and lose it again", () => {
  expect(fromTop("/confirmed?trip=1", "/folder/demo")).toBe("/folder/demo/confirmed?trip=1");
  expect(here(at("/folder/demo/confirmed", "?trip=1"), "/folder/demo")).toEqual(at("/confirmed", "?trip=1"));
  expect(here(at("/folder/demo/"), "/folder/demo")).toEqual(at("/"));
  expect(here(at("/folder/demo"), "/folder/demo")).toEqual(at("/"));
});

test("another site's address, and a folder that only begins the same, are left alone", () => {
  for (const other of ["https://login.example.com/", "//login.example.com/", "/\\login.example.com/"]) expect(fromTop(other, "/folder/demo")).toBe(other);
  expect(here(at("/folder/demolition"), "/folder/demo")).toEqual(at("/folder/demolition"));
});
