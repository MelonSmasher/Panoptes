import { expect, test } from "vitest";
import { needsOf } from "./needs";

test.each([
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ""],
  ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Whoever uses it needs an account on the device."],
  ["CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Whoever uses it needs an account on the device."],
  ["CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "Whoever uses it needs an administrator's account on the device."],
  ["CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Whoever uses it has to be in the same network."],
  ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Whoever uses it has to be on the device already, and needs an account on the device."],
  ["CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Whoever uses it has to be right at the device."],
  ["AV:N/AC:L/Au:S/C:P/I:P/A:P", "Whoever uses it needs an account on the device."],
  ["AV:N/AC:L/Au:N/C:P/I:P/A:P", ""],
  ["", ""],
  ["constructor/AV:constructor", ""],
])("%s", (vector, want) => expect(needsOf(vector)).toBe(want));
