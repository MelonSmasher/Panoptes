import { expect, test } from "vitest";
import { parseQuery } from "../data/sample/parse";
import { headline } from "./words";

test.each([
  ["support:ended", "devices whose support has ended"],
  ["support:ending", "devices whose regular support ends in the next six months"],
  ["support:paid", "devices where regular support has ended and paid updates for businesses remain"],
  ["", "devices"],
  // Mostly only the address says so, and that they're in there has to be said.
  ["reverse_proxy:yes", "devices that are or probably are reverse proxies"],
  ["reverse_proxy:traefik", "devices that are or probably are reverse proxies running Traefik"],
  ["reverse_proxy:no", "devices that aren't known to be reverse proxies"],
  ["virtual:yes", "devices that are or probably are virtual machines"],
  ["virtual:vmware", "devices that are or probably are virtual machines on VMware"],
  ["virtual:no", "devices that aren't known to be virtual machines"],
  ["port:3389", "devices with port 3389 open"],
  ["port.speed:10", "devices on a switch port at 10 Mbit/s"],
  ["port.speed:2.5G", "devices on a switch port at 2.5 Gbit/s"],
  ["port.duplex:half", "devices on a switch port in half duplex"],
  ["port.errors:100", "devices on a switch port with 100 errors in 7 days"],
  ["port.description:lobby", "devices with lobby written on their switch port"],
  ["port:3389 site:Office", "devices at Office with port 3389 open"],
  ['vendor:"Meridian Telecom"', "devices whose MAC address is registered to Meridian Telecom"],
  ["new:true", "devices that turned up in the last 24 hours"],
  ["device.type:webcam", "cameras"],
  ['type:"IP camera"', "cameras"],
  ['device.type:"VoIP phone" site:Office', "desk phones at Office"],
  ["protocol:rdp", "devices that speak Remote Desktop"],
  ['protocol:"remote desktop"', "devices that speak Remote Desktop"],
  ["protocol:https", "devices that speak Web over TLS"],
  ['os:"Red Hat"', "devices that run Red Hat Enterprise Linux"],
  // Nobody knows whether they're gone.
  ["status:stale", "devices not seen lately"],
  ["status:active", "devices that are here, as far as anybody knows"],
  // A search finds those with a version that may have it, too.
  ["vuln:CVE-2999-10004", "devices that may have CVE-2999-10004"],
  ["vuln.kev:true", "devices that may have a vulnerability that's exploited elsewhere"],
  ["vuln.kev:true vuln.confidence:likely", "devices that likely have a vulnerability that's exploited elsewhere"],
  ["vuln.confidence:likely", "devices match"],
  // Both are about the same service, which these words couldn't say.
  ["port:22 vuln:CVE-2999-10004", "devices match"],
  ["-vuln.kev:true", "devices match"],
  // What takes more words than that isn't cut short: it's in the search field above.
  ["port:22,445", "devices match"],
  ["port:22 OR port:23", "devices match"],
  ["-port:22", "devices match"],
  ["port:>1000", "devices match"],
  ["somewhere", "devices match"],
  ["site:Office vendor:Northgate port:22 tag:network", "devices match"],
])("%s", (query, words) => {
  expect(headline(parseQuery(query).parsed, 9)).toBe(words);
});

test("one device", () => {
  expect(headline(parseQuery("reverse_proxy:haproxy").parsed, 1)).toBe("device that is or probably is a reverse proxy running HAProxy");
  expect(headline(parseQuery("virtual:yes").parsed, 1)).toBe("device that is or probably is a virtual machine");
  expect(headline(parseQuery("virtual:hyper-v").parsed, 1)).toBe("device that is or probably is a virtual machine on Hyper-V");
  expect(headline(parseQuery("virtual:no").parsed, 1)).toBe("device that isn't known to be a virtual machine");
  expect(headline(parseQuery("vendor.probably:Northgate").parsed, 1)).toBe("device probably made by Northgate");
  expect(headline(parseQuery("port:22,23").parsed, 1)).toBe("device matches");
  expect(headline(parseQuery("device.type:webcam new:true").parsed, 1)).toBe("camera that turned up in the last 24 hours");
  expect(headline(parseQuery("new:true").parsed, 1)).toBe("device that turned up in the last 24 hours");
  expect(headline(parseQuery("vuln:CVE-2999-10004 vuln.confidence:likely").parsed, 1)).toBe("device that likely has CVE-2999-10004");
  expect(headline(parseQuery("protocol:rdp").parsed, 1)).toBe("device that speaks Remote Desktop");
  expect(headline(parseQuery("randomized:true site:Office").parsed, 1)).toBe("device with a randomized MAC address at Office");
});
