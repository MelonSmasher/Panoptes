import { create } from "@bufbuild/protobuf";
import { Code, ConnectError, createClient, createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { ConfirmationNeeded_With, ConfirmationNeededSchema } from "../gen/panoptes/api/v1/session_pb";
import { InfrastructureService } from "../gen/panoptes/api/v1/infrastructure_pb";
import { ScanService } from "../gen/panoptes/api/v1/scan_pb";
import { confirming, type Question } from "./confirming";

test("allowing pictures says what a picture can show, and then goes on", async () => {
  let confirmed = false;
  const answer = () => {
    if (confirmed) return {};
    throw new ConnectError("allowing pictures", Code.FailedPrecondition, undefined, [
      { desc: ConfirmationNeededSchema, value: create(ConfirmationNeededSchema, { with: ConfirmationNeeded_With.PASSWORD }) },
    ]);
  };
  const asked: Question[] = [];
  const server = createRouterTransport(({ service }) =>
    service(ScanService, { allowVncPictures: answer, allowCameraPictures: answer, updatePictureSettings: answer }),
  );
  const scans = createClient(ScanService, confirming(server, async (question) => (asked.push(question), (confirmed = true))));
  for (const [allow, says] of [
    [() => scans.allowVncPictures({ deviceId: "dev", allowed: true }), /password, and it's taken again each day, so this takes your password once more/],
    [() => scans.allowCameraPictures({ deviceId: "dev", allowed: true }), /a room with people in it/],
    [() => scans.updatePictureSettings({ camerasAllowed: true }), /all cameras/],
  ] as const) {
    confirmed = false;
    await allow();
    expect(asked.at(-1)).toMatchObject({ act: "Allow pictures", why: expect.stringMatching(says) });
  }
  expect(asked).toHaveLength(3);
});

test("entering other credentials for a login says where they go", async () => {
  let confirmed = false;
  const server = createRouterTransport(({ service }) =>
    service(InfrastructureService, {
      updateSnmpLogin() {
        if (confirmed) return {};
        throw new ConnectError("changing the credentials of a login", Code.FailedPrecondition, undefined, [
          { desc: ConfirmationNeededSchema, value: create(ConfirmationNeededSchema, { with: ConfirmationNeeded_With.PASSWORD }) },
        ]);
      },
    }),
  );
  const asked: Question[] = [];
  await createClient(InfrastructureService, confirming(server, async (question) => (asked.push(question), (confirmed = true)))).updateSnmpLogin({ loginId: "l", name: "Office" });
  expect(asked).toEqual([expect.objectContaining({ act: "Save the login", why: expect.stringContaining("every device that takes this login") })]);
});
