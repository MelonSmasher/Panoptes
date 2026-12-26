import { describe, expect, test } from "vitest";
import { forEachSeed } from "../../../test/random";
import { tokenize, typingAt } from "./tokens";

const read = (query: string) => tokenize(query).map((t) => `${t.kind} ${query.slice(t.start, t.end)}`);

describe("tokenize", () => {
  test.each([
    ["port:22", ["name port:", "value 22"]],
    ["-port:22", ["minus -", "name port:", "value 22"]],
    ["port:22,2222", ["name port:", "value 22", "comma ,", "value 2222"]],
    ["port:>1024,<=6000", ["name port:", "comparison >", "value 1024", "comma ,", "comparison <=", "value 6000"]],
    ['vendor:"Acme, Inc." x', ["name vendor:", 'value "Acme, Inc."', "text x"]],
    ['mdns.name:"a \\" b"', ["name mdns.name:", 'value "a \\" b"']],
    ['vendor:"half', ["name vendor:", 'value "half']],
    ['"two words" -x', ['text "two words"', "minus -", "text x"]],
    ["a OR (b AND c)", ["text a", "operator OR", "paren (", "text b", "operator AND", "text c", "paren )"]],
    ["ORDER or and", ["text ORDER", "text or", "text and"]],
    ["2001:db8::1 -::1/128", ["text 2001:db8::1", "minus -", "text ::1/128"]],
    ["00:00:5e:00:53:01", ["text 00:00:5e:00:53:01"]],
    ["53:01 -·0:53:01,00:5e", ["text 53:01", "minus -", "text ·0:53:01,00:5e"]],
    ["mac:·53:01", ["name mac:", "value ·53:01"]],
    ["net:2001:db8::/32", ["name net:", "value 2001:db8::/32"]],
    ["mdns.service:_ipp._tcp", ["name mdns.service:", "value _ipp._tcp"]],
    ["- a", ["text -", "text a"]],
    ["NOT port:22", ["operator NOT", "name port:", "value 22"]],
    ["title:“Staff Login” x", ["name title:", "value “Staff Login”", "text x"]],
    ["'two words' o'brien 'half", ["text 'two words'", "text o'brien", "text 'half"]],
    ["title:'Bob's Burgers' ‘two words’ x", ["name title:", "value 'Bob's Burgers'", "text ‘two words’", "text x"]],
    ["port:", ["name port:"]],
    ["", []],
  ])("reads %s", (query, want) => {
    expect(read(query)).toEqual(want);
  });

  test("says which filter a value belongs to, in lower case", () => {
    expect(tokenize("Port:22").map((t) => t.filter)).toEqual(["port", "port"]);
  });

  test("covers any text, in order, leaving out only spaces between terms", () => {
    const pieces = ["port", ":", '"', "\\", "-", "(", ")", " ", "\t", ",", "<", ">=", "OR", "AND", "a", "2001:db8::1", "é", "\u{1f5a8}", "\ud800", "\n"];
    forEachSeed((random) => {
      const query = Array.from({ length: random.below(14) }, () => random.pick(pieces)).join("");
      let at = 0;
      for (const { start, end } of tokenize(query)) {
        expect(query.slice(at, start).trim()).toBe("");
        expect(end).toBeGreaterThan(start);
        at = end;
      }
      expect(query.slice(at).trim()).toBe("");
    });
  });
});

describe("typingAt", () => {
  const at = (marked: string) => typingAt(marked.replace("|", ""), marked.indexOf("|"));

  test.each([
    ["ven|", { from: 0, prefix: "ven" }],
    ["port:22 -mdns.s|", { from: 9, prefix: "mdns.s" }],
    ["vendor:|", { filter: "vendor", from: 7, prefix: "" }],
    ["vendor:co|", { filter: "vendor", from: 7, prefix: "co" }],
    ['vendor:"Osprey V|', { filter: "vendor", from: 7, prefix: "Osprey V" }],
    ['vendor:"two\\u000Alines|', { filter: "vendor", from: 7, prefix: "two\nlines" }],
    ['vendor:"C:\\\\users\\u0000\\ud800|', { filter: "vendor", from: 7, prefix: "C:\\users\\u0000\\ud800" }],
    ["status:active,st|", { filter: "status", from: 14, prefix: "st" }],
    ["status:active,|", { filter: "status", from: 14, prefix: "" }],
    ["port:22 |", { from: 8, prefix: "" }],
    ["po|rt:22", { from: 0, prefix: "po" }],
  ])("at %s", (marked, want) => {
    expect(at(marked)).toEqual({ filter: undefined, ...want });
  });
});
