import { Untrusted } from "../../../text/Untrusted";
import type { Facts, Kind } from "../data/types";
import { kindName } from "../parts/names";
import { Pivot } from "../parts/Pivot";
import { maybe, type Said } from "../parts/said";
import { isMachine, isVirtual } from "../parts/virtual";
import { VirtualMachine } from "../parts/VirtualMachine";

/** From here on, it's said without "probably". The server goes by the same number. */
const certain = 90;

/**
 * Whether people have to hear that it isn't certain. Somebody gave each sign its weight by hand, so a percentage
 * would claim to be measured.
 */
export const unsure = (confidence: number): boolean => Math.round(confidence * 100) < certain; // 0.9 can arrive as a little less

/** What kind of device it is, with its product line before it, and what makes the rules think so. */
export function KindOfDevice({ kind, chosen, line, virtual, known }: { kind: Kind; chosen: boolean; /** What to call its type, if that's certain and says more than its usual name. */ known?: string; /** The product line, such as UniFi. */ line?: Said; virtual?: Facts["virtual"] }) {
  const { type, workedOut, confidence } = kind;
  // What makes it a virtual machine is a reason for what it is, so it's in the same place.
  const reasons = [...(virtual?.reasons ?? []), ...kind.reasons.map((r) => ({ ...r, type: kindName(r.type) }))];
  const machine = isVirtual(virtual) && isMachine(type, virtual);
  if (!type && reasons.length === 0 && !machine) return <span className="facts__plain">Not known</span>;
  return (
    <>
      <div>
        {/* That says more than that it's a computer. */}
        {machine && <VirtualMachine of={virtual} starts />}
        {!machine && !chosen && !known && type && unsure(confidence) && <span className="facts__plain">Probably </span>}
        {line && type && !line.probably && <><Untrusted text={line.words} /> </>}
        {!machine && (type ? <Pivot filter="device.type" value={type} label={known} /> : "Not known")}
        {line?.probably && type && <span className="facts__aside">, <Untrusted text={maybe(line)} /></span>}
        {chosen && (
          <span className="facts__aside">
            {" "}
            {workedOut ? (
              <>
                set by hand. Panoptes takes it for {unsure(confidence) && "probably "}
                <Untrusted text={kindName(workedOut)} />
              </>
            ) : (
              "set by hand"
            )}
          </span>
        )}
      </div>
      {!machine && isVirtual(virtual) && <div><VirtualMachine of={virtual} starts /></div>}
      {virtual?.from === "person" && <div className="facts__aside">Somebody here has said that it's {isVirtual(virtual) ? "a" : "no"} virtual machine.</div>}
      {reasons.length > 0 && (
        <details>
          <summary>Why</summary>
          <Reasons reasons={reasons} />
        </details>
      )}
    </>
  );
}

/** The rules that fitted, each with what it says, why it's right, and what it saw. */
export function Reasons({ reasons, namesInText = false }: Pick<Kind, "reasons"> & { namesInText?: boolean }) {
  return (
    <ul className="kind__reasons">
      {reasons.map((r, i) => (
        <li key={i}>
          {(!namesInText || !r.why || r.overruled) && (
            <><Untrusted text={r.type} />{r.overruled && " (ruled out by another sign)"}: </>
          )}
          {r.why && <Untrusted text={r.why} />} Seen: <Untrusted text={r.because.join(", ")} />
        </li>
      ))}
    </ul>
  );
}
