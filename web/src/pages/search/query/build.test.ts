import { describe, expect, test } from "vitest";
import { forEachSeed } from "../../../test/random";
import { addTerm, hasTerm, narrow, searchPath, termFor, writeValue } from "./build";
import { tokenize, typingAt } from "./tokens";

describe("writeValue", () => {
  test.each([
    ["22", "22"],
    ["Office", "Office"],
    ["_ipp._tcp", "_ipp._tcp"],
    ["2001:db8::1", "2001:db8::1"],
    ["принтер", "принтер"],
    ["Acme, Inc.", '"Acme, Inc."'],
    ["two words", '"two words"'],
    ['5" drive', '"5\\" drive"'],
    ["back\\slash", '"back\\\\slash"'],
    ["1,3,6,15", '"1,3,6,15"'],
    ["-dash", '"-dash"'],
    [">5", '">5"'],
    ["two\nlines", '"two\\u000alines"'],
    ["two\r\nlines", '"two\\u000d\\u000alines"'],
    ["\\u000a", '"\\\\u000a"'],
    ["", '""'],
  ])("writes %s", (value, want) => {
    expect(writeValue(value)).toBe(want);
  });

  test("any value stays one value, and reads back as it was", () => {
    const pieces = ["a", "é", "7", " ", ",", '"', "\\", ":", "(", ")", "-", "<", ">", "OR", "\n", "\u202e", "\u{1f5a8}"];
    forEachSeed((random) => {
      const value = Array.from({ length: 1 + random.below(10) }, () => random.pick(pieces)).join("");
      const term = termFor("vendor", value);
      expect(tokenize(term).map((t) => t.kind)).toEqual(["name", "value"]);
      expect(typingAt(term, term.length).prefix).toBe(value);
    });
  });
});

test("addTerm puts a term at the end", () => {
  expect(addTerm("", "port:22")).toBe("port:22");
  expect(addTerm("  a OR b ", "port:22")).toBe("a OR b port:22");
});

describe("hasTerm", () => {
  test.each([
    ["port:22 vendor:acme", "port:22", true],
    ["VENDOR:Acme", "vendor:acme", true],
    ['vendor:"Acme, Inc."', 'vendor:"Acme, Inc."', true],
    ["port:22,80", "port:22", false],
    ["port:2222", "port:22", false],
    ["-port:22", "port:22", false],
    ["port:22 OR port:80", "port:80", false],
    ["port:22 OR port:80 port:443", "port:443", true],
    ["(port:22 x) y", "port:22", false],
    ["(a b) port:22", "port:22", true],
    // A type goes by many words, and so does its filter.
    ["port:22 type:cameras", "device.type:webcam", true],
    ['DEVICE:"Access Point"', "device.type:WAP", true],
    ['type:"desk phone"', 'device.type:"VoIP phone"', true],
    ["type:camera,printer", "device.type:webcam", false],
    ["-type:camera", "device.type:webcam", false],
    ["tag:camera", "tag:webcam", false],
    ['protocol:"Remote Desktop"', "protocol:rdp", true],
    ["protocol:mail", "protocol:imap", false], // it's others too
    ["port:22", "PORT:22", true],
    ["NOT port:22", "port:22", false],
    // A longer version can be in there, too.
    ["version:1.18", termFor("version", "1.18"), false],
    ['version:"1.18"', termFor("version", "1.18"), true],
  ])("%s has %s: %s", (query, term, want) => {
    expect(hasTerm(query, term)).toBe(want);
  });
});

describe("narrow", () => {
  test.each([
    ["adds a term", "ssh", "port", "22", "ssh port:22"],
    ["takes the place of a list that has the value", "a port:22,445 b", "port", "445", "a port:445 b"],
    ["finds the value in quotes too", 'vendor:"Acme, Inc.",other', "vendor", "Acme, Inc.", 'vendor:"Acme, Inc."'],
    ["finds a type by any word for it", 'x type:"IP camera",printers', "device.type", "webcam", "x device.type:webcam"],
    ["takes the place of a version that it begins with", "product:openssh version:9", "version", "9.6", 'product:openssh version:"9.6"'],
    ["takes the place of a list with one", "version:8,9.* x", "version", "9.6p1", 'version:"9.6p1" x'],
    ["keeps a version that it doesn't begin with", "version:9.6", "version", "9.60", 'version:9.6 version:"9.60"'],
    ["keeps a whole version", 'version:"9"', "version", "9.6", 'version:"9" version:"9.6"'],
    ["keeps an excluded version", "-version:9", "version", "9.6", '-version:9 version:"9.6"'],
    ["keeps a list without the value", "port:22,445", "port", "80", "port:22,445 port:80"],
    ["keeps an excluded list", "-port:22,445", "port", "22", "-port:22,445 port:22"],
    ["keeps a list that is only one way to match", "port:22,445 OR x", "port", "22", "port:22,445 OR x port:22"],
    ["keeps a range", "port:>20,<30", "port", "22", "port:>20,<30 port:22"],
  ])("%s", (_, query, filter, value, want) => {
    expect(narrow(query, filter, value)).toBe(want);
  });
});

test("searchPath keeps the whole query in the address", () => {
  expect(searchPath('a&b="c" #d')).toBe("/?q=a%26b%3D%22c%22+%23d");
  expect(searchPath("x", 3)).toBe("/?q=x&page=3");
  expect(searchPath("")).toBe("/?q=");
});
