import { Untrusted } from "../../../text/Untrusted";
import type { Device } from "../data/types";
import { lineOf } from "../parts/line";
import { kindName } from "../parts/names";
import { unsure } from "./KindOfDevice";

/** What it is, in the words that the results have for it. If only its type is known, it says how sure that is. */
function whatItIs({ kind: { type, confidence }, facts, edits }: Device): string {
  const line = lineOf({ type: type || undefined, facts });
  const onlyType = type !== "" && line.toLowerCase() === kindName(type).toLowerCase();
  return onlyType && !edits.type && unsure(confidence) ? `Probably ${kindName(type)}` : line;
}

/** The second thing that somebody wants to know, after whether anything is wrong with it. */
export function InShort({ device }: { device: Device }) {
  const what = whatItIs(device);
  if (!what) return null;
  return (
    <p className="device__is">
      <strong>
        <Untrusted text={what} />
      </strong>
    </p>
  );
}
