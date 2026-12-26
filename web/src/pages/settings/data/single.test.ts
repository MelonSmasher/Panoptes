import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { InfrastructureService, SingleDeviceKind } from "../../../gen/panoptes/api/v1/infrastructure_pb";
import { singleApi } from "./single";
import type { SingleTarget } from "./types";

const at = new Date("2026-03-01T12:00:00Z");
const target: SingleTarget = { deviceId: "d1", kind: "ups", spaceId: "a1", address: "192.0.2.50", port: 1161, eyeId: "e1", loginId: "l1" };

test("how a device is read, a test, and logins", async () => {
  const seen: unknown[] = [];
  const access = { version: "v3", username: "u", authProtocol: "sha1", privProtocol: "aes128" };
  const login = { loginId: "l1", name: "UPSes", access, deviceCount: 1, devices: [{ deviceId: "d1", name: "ups", address: "192.0.2.50", authFailed: true, waitsSinceRestore: true }] };
  let code = "";
  const api = singleApi(
    createRouterTransport(({ service }) => {
      service(InfrastructureService, {
        listSingleSnmpLogins: () => ({ logins: [login] }),
        updateSingleSnmpLogin: ({ access }) => (seen.push(access?.kind.case), { login }),
        getSingleSnmp: ({ deviceId }) =>
          deviceId === "d1"
            ? { approval: { deviceId, kind: SingleDeviceKind.UPS, addressSpace: { id: "a1", name: "main" }, address: "192.0.2.50", port: 161, eye: { id: "e1", name: "eye" }, login: { id: "l1", name: "UPSes" }, authFailed: true, waits: "w", waitsHelp: "h", stopped: "s", eyeOfflineSince: timestampFromDate(at), refusedSince: timestampFromDate(at), refusedWhy: "r", otherIdentitySince: timestampFromDate(at), issuedAt: timestampFromDate(at) } }
            : { ended: { kind: SingleDeviceKind.STORAGE, address: "192.0.2.9", why: deviceId === "d2" ? "address_taken" : "newer", endedAt: timestampFromDate(at) } },
        saveSingleSnmp: () => ({ approval: { deviceId: "d1" }, warnings: ["w"] }),
        testSingleSnmp: ({ target }) => (seen.push({ ...target, $typeName: undefined }), code ? { failureCode: code, failureMessage: "m" } : { ok: true, readings: [{ kind: "ups", label: "Charge", value: "98%", observedAt: timestampFromDate(at), mibObject: "upsEstimatedChargeRemaining", sequence: 1n }] }),
      });
    }),
  );
  expect(await api.singleLogins()).toEqual([{ id: "l1", name: "UPSes", access: { version: "v3", user: "u", auth: "sha1", priv: "aes128" }, warnings: [], devices: [{ id: "d1", name: "ups", address: "192.0.2.50", refused: true, restored: true }] }]);
  expect((await api.updateSingleLogin("l1", "UPSes")).devices).toHaveLength(1);
  expect((await api.single("d1")).reading).toEqual({ kind: "ups", space: { id: "a1", name: "main" }, address: "192.0.2.50", port: 161, eye: { id: "e1", name: "eye" }, login: { id: "l1", name: "UPSes" }, refused: true, waits: "w", waitsHelp: "h", stopped: "s", eyeOffline: at, refusedSince: at, refusedWhy: "r", otherSince: at, since: at });
  expect(await api.single("d2")).toEqual({ reading: undefined, ended: { kind: "storage", address: "192.0.2.9", why: "address_taken", at } });
  expect((await api.single("d3")).ended?.why).toBe("");
  expect(await api.testSingle(target)).toEqual({ readings: [{ kind: "ups", object: "upsEstimatedChargeRemaining", sequence: 1n, onBattery: false, percent: undefined, label: "Charge", value: "98%", at, stale: false, other: false, diskToken: undefined, hidden: false, measure: "" }] });
  expect(await api.saveSingle(target)).toEqual(["w"]);
  code = "timeout";
  expect(await api.testSingle(target)).toEqual({ problem: "timeout", message: "m" });
  code = "newer";
  expect(await api.testSingle(target)).toMatchObject({ problem: "error" });
  expect(seen).toMatchObject([undefined, { deviceId: "d1", kind: SingleDeviceKind.UPS, addressSpaceId: "a1", address: "192.0.2.50", port: 1161, eyeId: "e1", loginId: "l1" }, {}, {}]);
});
