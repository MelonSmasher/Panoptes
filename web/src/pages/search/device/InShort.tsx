import { Untrusted } from "../../../text/Untrusted";
import type { Device } from "../data/types";
import { lineOf } from "../parts/line";
import { kindName } from "../parts/names";
import { unsure } from "./KindOfDevice";
import { batteryBackup } from "./single";
import { useWhoseInShort } from "./Whose";

/** What it is, in the words that the results have for it. If only its type is known, it says how sure that is. */
function whatItIs(device: Device): string {
  const { kind: { type, confidence }, facts, edits } = device;
  const known = batteryBackup(device);
  const line = lineOf({ type: type || undefined, facts }, known);
  if (known) return line;
  const onlyType = type !== "" && line.toLowerCase() === kindName(type).toLowerCase();
  return onlyType && !edits.type && unsure(confidence) ? `Probably ${kindName(type)}` : line;
}

/** The second thing that somebody wants to know, after whether anything is wrong with it: what it is, and then whose. */
export function InShort({ device }: { device: Device }) {
  const what = whatItIs(device);
  const whose = useWhoseInShort(device.id);
  if (!what && !whose) return null;
  return (
    <p className="device__is">
      {what && (
        <strong>
          <Untrusted text={what} />
          {whose && "."}
        </strong>
      )}
      {what && whose && " "}
      {whose && <span className="device__whose">{whose}</span>}
    </p>
  );
}
