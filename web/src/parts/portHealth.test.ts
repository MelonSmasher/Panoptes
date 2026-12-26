import { create } from "@bufbuild/protobuf";
import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { expect, test } from "vitest";
import { PortErrorsSchema } from "../gen/panoptes/api/v1/device_pb";
import { errorsSaid, portErrors, powerSaid, unitsSaid } from "./portHealth";

test("says how many errors a port had", () => {
  expect(errorsSaid({ count: 0, damaged: 0 })).toBe("None since yesterday");
  expect(errorsSaid({ count: 1, damaged: 0 })).toBe("1 error since yesterday");
  expect(errorsSaid({ count: 1240, damaged: 1100 })).toBe("1,240 errors since yesterday, 1,100 from damaged frames");
  expect(errorsSaid({ count: 1, damaged: 1 })).toBe("1 error since yesterday, from damaged frames");
});

test("says for how long they've been counted, if that's not since yesterday", () => {
  const since = (hours: number) => portErrors(create(PortErrorsSchema, { count: 3n, since: timestampFromDate(new Date(Date.now() - hours * 3_600_000)) }))!;
  expect(errorsSaid(since(3))).toBe("3 errors in 3 hours");
  expect(errorsSaid({ ...since(0.2), count: 0 })).toBe("None in 1 hour");
  expect(errorsSaid(since(24))).toBe("3 errors since yesterday");
  expect(portErrors(undefined)).toBeUndefined();
});

test("says what power somebody gets, and nothing if there's nobody", () => {
  expect(powerSaid({ state: "delivering", class: 3, milliwatts: 6200 })).toBe("Gets 6.2 W, class 3");
  expect(powerSaid({ state: "delivering", class: 0, milliwatts: 12_340 })).toBe("Gets 12.3 W, class 0");
  expect(powerSaid({ state: "delivering", class: 2, asks: 6400 })).toBe("Gets power, class 2, and asks for 6.4 W");
  expect(powerSaid({ state: "delivering", milliwatts: 0 })).toBe("Gets power");
  expect(powerSaid({ state: "", milliwatts: 4500 })).toBe("Gets 4.5 W");
  expect(powerSaid({ state: "fault" })).toBe("Gets none, because the port has a fault");
  for (const state of ["searching", "disabled", "test", ""]) expect(powerSaid({ state, milliwatts: 0 })).toBeUndefined();
});

test("says how much power a switch gives, and each switch of a stack", () => {
  expect(unitsSaid([{ unit: 1, used: 210, capacity: 740 }])).toBe("Gives 210 of 740 W");
  expect(unitsSaid([{ unit: 1, used: 210, capacity: 740 }, { unit: 2, used: 700, capacity: 740 }])).toBe("Gives 910 of 1,480 W: unit 1 210 of 740 W, unit 2 700 of 740 W");
});
