import { expect, test } from "vitest";
import { enrollCommand, startCommand, stopCommand } from "./commands";

test("a worker enrolls with its token, and gives up old keys only if it has some", () => {
  const command = enrollCommand("other", { serverUrl: "https://192.0.2.10:8444", secret: "panoptes1_abc", replace: false });
  expect(command).toBe(
    "echo panoptes1_abc | docker compose -f enrichment.yaml run --rm -T worker enroll \\\n  --server https://192.0.2.10:8444 --token -",
  );
  expect(enrollCommand("other", { serverUrl: "", secret: "x", replace: true })).toMatch(/--server https:\/\/SERVER:8444 [^]*--replace$/);
});

test("next to the central services, it goes with their settings, and stopping it leaves them alone", () => {
  expect(enrollCommand("central", { serverUrl: "https://192.0.2.10:8444", secret: "x", replace: false })).toMatch(/^echo x \| docker compose -f deploy\/compose\/compose\.yaml run --rm -T worker enroll /);
  expect(startCommand("central")).toBe("deploy/compose/setup.sh --worker && docker compose -f deploy/compose/compose.yaml up -d --wait");
  expect(startCommand("other")).toBe("docker compose -f enrichment.yaml --profile worker up -d");
  for (const place of ["central", "other"] as const) expect(stopCommand(place)).toMatch(/ stop worker$/);
});
