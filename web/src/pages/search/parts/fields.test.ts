import { expect, test } from "vitest";
import { sortFields } from "./fields";

test("sorts fields by what they're good for, with every value of a filter once", () => {
  const field = (filter: string, value: string) => ({ filter, value });
  expect(
    sortFields([
      field("product", "nginx"),
      field("cpe", "a"),
      field("hash", "-5"),
      field("http.component", "React"),
      field("http.component", "jQuery"),
      field("http.component", "React"),
      field("ssl.version", "tlsv1.2"),
      field("ssl.version", "tlsv1.3"),
      field("ssl.jarm", "00"),
      field("something.new", "x"),
    ]),
  ).toEqual({
    about: [
      { filter: "cpe", values: ["a"] },
      { filter: "http.component", values: ["React", "jQuery"] },
      { filter: "something.new", values: ["x"] },
    ],
    tls: [{ filter: "ssl.version", values: ["tlsv1.2", "tlsv1.3"] }],
    fingerprints: [
      { filter: "hash", values: ["-5"] },
      { filter: "ssl.jarm", values: ["00"] },
    ],
  });
});
