import { expect, test } from "vitest";
import { enrollCommand } from "./commands";

test("a worker enrolls with its token, and gives up old keys only if it has some", () => {
  const command = enrollCommand({ serverUrl: "https://192.0.2.10:8444", secret: "panoptes1_abc", replace: false });
  expect(command).toBe(
    "docker compose -f enrichment.yaml run --rm worker enroll \\\n  --server https://192.0.2.10:8444 \\\n  --token panoptes1_abc",
  );
  expect(enrollCommand({ serverUrl: "", secret: "x", replace: true })).toMatch(/--server https:\/\/SERVER:8444 [^]*--replace$/);
});
