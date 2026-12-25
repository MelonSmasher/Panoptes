import { split } from "../../../parts/DeviceName";
import { Untrusted } from "../../../text/Untrusted";

/** A device's name where there may be too little room for it. What's cut off is never what tells it apart from others. */
export function NameInLine({ name }: { name: string }) {
  const [first, end] = split(name);
  if (!end) return <Untrusted text={name} />;
  // The address space behind it can be long.
  const at = end.indexOf(" (");
  const [digits, space] = at < 0 ? [end] : [end.slice(0, at), end.slice(at)];
  return (
    <span className="name-in-line">
      <span className="name-in-line__cut">
        <Untrusted text={first} />
      </span>
      <span className="name-in-line__end">
        {" "}
        <Untrusted text={digits} />
      </span>
      {space && (
        <span className="name-in-line__cut">
          <Untrusted text={space} />
        </span>
      )}
    </span>
  );
}
