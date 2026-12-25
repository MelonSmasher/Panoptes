import { expect, test } from "vitest";
import { forEachSeed } from "../../../test/random";
import { enrollCommand, guardCommand, shellArgument, usualServer } from "./commands";

test("the guard covers each interface, or none", () => {
  expect(guardCommand(["vlan10", "eth0.30"])).toBe("sudo ./install.sh --vlan vlan10 --vlan eth0.30");
  expect(guardCommand([])).toBe("sudo ./install.sh --no-vlans");
});

test("enrolling says where, with what, and under which name", () => {
  expect(enrollCommand({ serverUrl: "https://panoptes.example:8444", secret: "panoptes1_ab-c_", name: "eye-office" })).toBe(
    [
      "docker compose -f eye.yaml run --rm eye enroll \\",
      "  --server https://panoptes.example:8444 \\",
      "  --token panoptes1_ab-c_ \\",
      "  --name eye-office",
    ].join("\n"),
  );
  // An eye that's there already keeps its name, and gives up its old keys.
  expect(enrollCommand({ serverUrl: "", secret: "s" })).toMatch(/ --token s \\\n {2}--replace$/);
  expect(enrollCommand({ serverUrl: "", secret: "s" })).toContain(usualServer);
});

/** Reads one argument as a POSIX shell does: plain characters, single quotes and backslashes. */
function shellReads(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "'") {
      const end = text.indexOf("'", i + 1);
      out += text.slice(i + 1, end);
      i = end;
    } else if (text[i] === "\\") out += text[++i];
    else if (/[\w@%+=:,./-]/.test(text[i]!)) out += text[i];
    else throw new Error(`the shell would do something with ${text[i]} in ${text}`);
  }
  return out;
}

test("a name can't be anything but a name to the shell", () => {
  expect(shellArgument("it's; rm -rf ~ $(id) `id`")).toBe("'it'\\''s; rm -rf ~ $(id) `id`'");
  forEachSeed(({ below, pick }) => {
    const name = Array.from({ length: 1 + below(12) }, () => pick(["'", '"', "\\", "$", "`", " ", ";", "&", "|", "a", "é", "-", "(", "!", "*", "~", "#"])).join("");
    expect(shellReads(shellArgument(name))).toBe(name);
  });
});
