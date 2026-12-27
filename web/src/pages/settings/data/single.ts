import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import {
  InfrastructureService,
  SingleDeviceKind,
  type SingleSnmpApproval,
  type SingleSnmpLogin,
  type SingleSnmpLogin_Device,
} from "../../../gen/panoptes/api/v1/infrastructure_pb";
import { reading } from "../../search/data/server";
import { named, shown, writeAccess } from "./switches";
import type * as t from "./types";

export type SingleApi = Pick<t.SettingsApi, "singleLogins" | "createSingleLogin" | "updateSingleLogin" | "deleteSingleLogin" | "single" | "testSingle" | "saveSingle" | "stopSingle">;

/** Asks the server about printers, battery backups and storage boxes that are read one by one. */
export function singleApi(transport: Transport): SingleApi {
  const api = createClient(InfrastructureService, transport);
  return {
    singleLogins: async (signal) => (await api.listSingleSnmpLogins({}, { signal })).logins.map(login),
    createSingleLogin: async (name, access) => login((await api.createSingleSnmpLogin({ name, access: writeAccess(access) })).login),
    updateSingleLogin: async (loginId, name, access, revision) => login((await api.updateSingleSnmpLogin({ loginId, name, access: access && writeAccess(access), revision })).login),
    async deleteSingleLogin(loginId) {
      await api.deleteSingleSnmpLogin({ loginId });
    },
    async single(deviceId, signal) {
      const { approval, ended } = await api.getSingleSnmp({ deviceId }, { signal });
      return {
        reading: approval && approved(approval),
        ended: ended && { kind: kindOf(ended.kind), address: ended.address, why: ends.find((e) => e === ended.why) ?? "", at: ended.endedAt ? timestampDate(ended.endedAt) : new Date(0) },
      };
    },
    async testSingle(target) {
      const { ok, failureCode, failureMessage, readings } = await api.testSingleSnmp({ target: write(target) });
      return ok ? { readings: readings.map(reading) } : { problem: problems.find((p) => p === failureCode) ?? "error", message: failureMessage };
    },
    async saveSingle(target) {
      await api.saveSingleSnmp({ target: write(target) });
    },
    async stopSingle(deviceId) {
      await api.stopSingleSnmp({ deviceId });
    },
  };
}

const ends = ["address_taken", "other_mac", "contested", "eye", "switch", "changed", "other_device", "login"] as const;

const problems = ["auth", "timeout", "no_route", "other_device", "error"] as const;

const kinds: Record<t.SingleKind, SingleDeviceKind> = { printer: SingleDeviceKind.PRINTER, ups: SingleDeviceKind.UPS, storage: SingleDeviceKind.STORAGE };

const kindOf = (kind: SingleDeviceKind): t.SingleKind => (kind === SingleDeviceKind.UPS ? "ups" : kind === SingleDeviceKind.STORAGE ? "storage" : "printer");

const write = ({ kind, spaceId, ...rest }: t.SingleTarget) => ({ ...rest, kind: kinds[kind], addressSpaceId: spaceId });

const taker = ({ deviceId, name, address, authFailed, waitsSinceRestore }: SingleSnmpLogin_Device): t.SingleLoginDevice => ({ id: deviceId, name, address, refused: authFailed, restored: waitsSinceRestore });

function login(from?: SingleSnmpLogin): t.SingleLogin {
  if (!from) throw new Error("the server's answer is missing what it's about");
  return { id: from.loginId, revision: from.revision || undefined, name: from.name, access: shown(from.access), devices: from.devices.map(taker) };
}

function approved(from?: SingleSnmpApproval): t.SingleReading {
  if (!from) throw new Error("the server's answer is missing what it's about");
  return {
    kind: kindOf(from.kind),
    space: named(from.addressSpace),
    address: from.address,
    port: from.port,
    eye: named(from.eye),
    login: named(from.login),
    refused: from.authFailed,
    waits: from.waits,
    waitsHelp: from.waitsHelp,
    stopped: from.stopped,
    eyeOffline: from.eyeOfflineSince && timestampDate(from.eyeOfflineSince),
    refusedSince: from.refusedSince && timestampDate(from.refusedSince),
    refusedWhy: from.refusedWhy,
    otherSince: from.otherIdentitySince && timestampDate(from.otherIdentitySince),
    since: from.issuedAt ? timestampDate(from.issuedAt) : new Date(0),
  };
}
