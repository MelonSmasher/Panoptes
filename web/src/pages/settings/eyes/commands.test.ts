import { expect, test } from "vitest";
import { forEachSeed } from "../../../test/random";
import { allowCommand, enrollCommand, getFiles, guardCommand, isInterface, shellArgument, usualServer } from "./commands";

test("the guard covers each interface, or none", () => {
  expect(guardCommand(["vlan10", "eth0.30"])).toBe("sudo ./install.sh --vlan vlan10 --vlan eth0.30");
  expect(guardCommand([])).toBe("sudo ./install.sh --no-vlans");
});

test("enrolling says where, with what, and under which name", () => {
  expect(enrollCommand({ serverUrl: "https://panoptes.example:8444", secret: "panoptes1_ab-c_", name: "eye-office" })).toBe(
    [
      "echo panoptes1_ab-c_ | docker compose -f eye.yaml run --rm -T eye enroll \\",
      "  --server https://panoptes.example:8444 --token - \\",
      "  --name eye-office",
    ].join("\n"),
  );
  // An eye that's there already keeps its name, and gives up its old keys.
  expect(enrollCommand({ serverUrl: "", secret: "s" })).toMatch(/^echo s \| .* --token - \\\n {2}--replace$/s);
  expect(enrollCommand({ serverUrl: "", secret: "s" })).toContain(usualServer);
});

test("the guard is told what to let in, and an older one is brought up to date first", () => {
  expect(allowCommand({ interface: "eno2", canAllow: true })).toBe("sudo panoptes-hostguard allow --interface eno2");
  expect(allowCommand({ networks: ["203.0.113.0/25"], canAllow: true })).toBe("sudo panoptes-hostguard allow --network 203.0.113.0/25");
  const addresses = { agent: "192.0.2.10:8444", nats: ["192.0.2.10:4222", "[2001:db8::1]:4222"] };
  expect(allowCommand({ only: true, networks: ["203.0.113.0/25", "198.51.100.0/24"], addresses, canAllow: true })).toBe(
    ["sudo panoptes-hostguard allow --only", "--network 203.0.113.0/25", "--network 198.51.100.0/24", "--agent 192.0.2.10:8444", "--nats 192.0.2.10:4222", "--nats '[2001:db8::1]:4222'"].join(" \\\n  "),
  );
  expect(allowCommand({ interface: "eno2", canAllow: false })).toBe(`${getFiles} &&\n  sudo ./install.sh && sudo panoptes-hostguard allow --interface eno2`);
});

test("an address that turns text around is spelled out in the command", () => {
  const command = allowCommand({ networks: ["203.0.113.0/25"], addresses: { agent: "panoptes.example:8444\u202e", nats: ["panoptes.example:4222\u202e"] }, canAllow: true });
  expect(command).toContain("--agent 'panoptes.example:8444\\u202e'");
  expect(command).toContain("--nats 'panoptes.example:4222\\u202e'");
  expect(command).not.toContain("\u202e");
});

test("getting the files again starts over, and stops at the first thing that fails", () => {
  const [first, ...rest] = getFiles.split("\n");
  expect(first).toBe("docker rm -f eye-host 2>/dev/null");
  expect(rest.join(" ").split("&&").map((c) => c.trim().split(" ").slice(0, 2).join(" "))).toEqual(["docker create", "docker cp", "docker rm", "cd ~/eye-host"]);
});

test("only a name that the guard takes gets into a command for root", () => {
  for (const name of ["eno1", "eth0.30", "br-lan_2", "9x"]) expect(isInterface(name)).toBe(true);
  for (const name of ["", "a b", 'a"', "a/b", "$(id)", "a'b", "a\nb", "sixteen-letters-", ".x", "-x", "_x", "lo", "all", "default"]) expect(isInterface(name)).toBe(false);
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
