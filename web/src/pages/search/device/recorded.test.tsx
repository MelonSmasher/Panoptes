// The page with what the server really answers. internal/api records it, and fails if that isn't what it says any more.
import { fromJson } from "@bufbuild/protobuf";
import { createRouterTransport } from "@connectrpc/connect";
import { cleanup, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { GetSingleSnmpResponseSchema, InfrastructureService, ListSingleSnmpLoginsResponseSchema } from "../../../gen/panoptes/api/v1/infrastructure_pb";
import { createSampleSettings } from "../../settings/data/sample";
import { singleApi } from "../../settings/data/single";
import recorded from "../../settings/data/recorded/single.json";
import { renderSettings } from "../../settings/testing";
import { createSampleApi } from "../data/sample";
import { renderSearch } from "../testing";

vi.mock("../../settings/single/shown", () => ({ singleDevicesShown: true }));

const device = await createSampleApi().device("dev_03");
const at = (ip: string) => ({ ...device, bindings: [{ ...device.bindings[0]!, ip, space: { id: "lan", name: "LAN" } }] });

const server = (name: Exclude<keyof typeof recorded, "logins">) =>
  singleApi(
    createRouterTransport(({ service }) => {
      service(InfrastructureService, {
        getSingleSnmp: () => fromJson(GetSingleSnmpResponseSchema, recorded[name]),
        listSingleSnmpLogins: () => fromJson(ListSingleSnmpLoginsResponseSchema, recorded.logins),
      });
    }),
  );

test.each([
  ["never", "10.0.0.81", /^See here how much is left/],
  ["saved", "10.0.0.81", "The first reading can take 15 minutes."],
  ["saved", "10.0.0.99", "Is this still it?"],
  ["stopped", "10.0.0.81", "Hostguard doesn't cover interface eth1"],
  ["offline", "10.0.0.81", /is offline, since March 1/],
  ["refused", "10.0.0.81", "The printer refuses the login."],
  ["ended", "10.0.0.83", "Another device has its address now, so it isn't read any more."],
] as const)("the server's answer %s, for a printer at %s", async (name, ip, words) => {
  renderSearch("/device/dev_03", { device: async () => at(ip) }, undefined, {}, {}, { ...createSampleSettings(), ...server(name) });
  expect(await screen.findByText(words)).toBeTruthy();
  cleanup();
});

test("the server's list of logins", async () => {
  renderSettings("/settings/snmp-logins", { api: server("logins" as never) });
  expect(await screen.findByRole("heading", { name: "Printers" })).toBeTruthy();
  expect(screen.getByText(/The device refuses it/)).toBeTruthy();
  expect(screen.getByRole("list", { name: "Read with it" }).textContent).toContain("10.0.0.81");
});
