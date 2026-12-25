import { Untrusted } from "../text/Untrusted";
import "./devicename.css";

/**
 * What the server puts behind a name that many devices have, to tell them apart: the end of the MAC address, or an IP
 * address, and the address space if two devices have the same one. A device can't fake it, because it would get the real one
 * behind that.
 */
const apart = /^(.+) (·[0-9a-f.:]{3,}(?: \(.*\))?)$/su;

/** The name that a device shares with others, and what tells it apart from them. */
export function split(name: string): [name: string, end?: string] {
  const [, plain, end] = apart.exec(name) ?? [];
  return plain && end ? [plain, end] : [name];
}

/** A device's name. The end that tells it from others with the same name is quieter, and never breaks. */
export function DeviceName({ text, name }: { text: string; name?: boolean }) {
  const [plain, end] = split(text);
  if (!end) return <Untrusted text={text} name={name} />;
  return (
    <>
      <Untrusted text={plain} name={name} />{" "}
      <span className="devicename__end">
        <Untrusted text={end} />
      </span>
    </>
  );
}
