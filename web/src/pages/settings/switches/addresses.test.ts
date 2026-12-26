import { expect, test } from "vitest";
import { inNetwork, isAddress } from "./addresses";

test.each([
  ["192.0.2.7", "192.0.2.0/24", true],
  [" 192.0.2.255 ", "192.0.2.0/24", true],
  ["192.0.3.0", "192.0.2.0/24", false],
  ["192.0.3.0", "192.0.2.0/23", true],
  ["203.0.113.200", "203.0.113.128/25", true],
  ["203.0.113.127", "203.0.113.128/25", false],
  ["192.0.2.7", "192.0.2.7/32", true],
  ["192.0.2.7", "0.0.0.0/0", true],
  ["192.0.2.7", "2001:db8::/64", false],
  ["2001:db8::7", "192.0.2.0/24", false],
  ["192.0.2.300", "192.0.2.0/24", false],
  ["", "192.0.2.0/24", false],
  ["2001:db8::7", "2001:db8::/64", true],
  ["2001:DB8:0:0:1::7", "2001:db8::/64", true],
  ["2001:db8:0:1::7", "2001:db8::/64", false],
  ["2001:db8:0:1::7", "2001:db8::/63", true],
  ["fe80::1", "::/0", true],
  ["2001:db8::7", "2001:db8::7/128", true],
  ["2001:db8::8", "2001:db8::7/128", false],
  ["2001:db8:::7", "2001:db8::/64", false],
  ["2001:db8::x", "2001:db8::/64", false],
])("whether %s is in %s", (address, cidr, is) => expect(inNetwork(address, cidr)).toBe(is));

test("half an address isn't one yet", () => expect(["192.0.2", "192.0.2.", "192.0.2.1"].map(isAddress)).toEqual([false, false, true]));
