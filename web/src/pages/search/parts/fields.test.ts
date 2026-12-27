import { expect, test } from "vitest";
import { sortFields } from "./fields";

test("sorts fields by what they're good for, with every value of a filter once", () => {
  const field = (filter: string, value: string) => ({ filter, value });
  expect(
    sortFields([
      field("product", "nginx"),
      field("cpe", "a"),
      field("hash", "-5"),
      field("http.component", "React"), // it's shown by its kind, with its logo
      field("ssh.type", "ssh-rsa"),
      field("ssh.type", "ssh-ed25519"),
      field("ssh.type", "ssh-rsa"),
      field("ssl.version", "tlsv1.2"),
      field("ssl.version", "tlsv1.3"),
      field("ssl.jarm", "00"),
      field("something.new", "x"),
    ]),
  ).toEqual({
    about: [
      { filter: "cpe", values: ["a"] },
      { filter: "ssh.type", values: ["ssh-rsa", "ssh-ed25519"] },
      { filter: "something.new", values: ["x"] },
    ],
    tls: [{ filter: "ssl.version", values: ["tlsv1.2", "tlsv1.3"] }],
    fingerprints: [
      { filter: "hash", values: ["-5"] },
      { filter: "ssl.jarm", values: ["00"] },
    ],
  });
});
