import { timestampDate } from "@bufbuild/protobuf/wkt";
import { SpeaksForOthers_How, type SpeaksForOthers as ApiSpeaker } from "../../../gen/panoptes/api/v1/device_pb";
import type { Named, SpeaksForOthers } from "./types";

const named = (from?: { id: string; name: string }): Named => ({ id: from?.id ?? "", name: from?.name ?? "" });

/** Both the device's page and the eye's have these. */
export const speaker = ({ how, device, mac, eye, range, interface: iface, addresses, lastAt }: ApiSpeaker): SpeaksForOthers => ({
  how: how === SpeaksForOthers_How.REPEATS ? "repeats" : "answers",
  device: device && named(device),
  mac,
  eye: named(eye),
  where: range || iface,
  addresses,
  last: lastAt ? timestampDate(lastAt) : new Date(0),
});
