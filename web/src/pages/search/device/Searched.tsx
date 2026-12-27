import { Link, useLocation } from "react-router";
import { whenWords } from "../../../parts/dates";
import type { Device } from "../data/types";
import type { SearchedFor } from "../parts/searchedFor";

/** Says why somebody who has typed an address is on this page, and since when the device has had that, if it was seen there. */
export function Searched({ device }: { device: Device }) {
  const { searched, named } = (useLocation().state ?? {}) as SearchedFor;
  const held = device.bindings.find((b) => b.ip === searched && !b.to);
  if (!searched || !(held || named)) return null;
  return (
    <p className="device__searched">
      You searched for <span className="mono">{searched}</span>. {held ? <>This device has had it since {whenWords(held.from).replace(/^(at|on) /, "")}.</> : "This switch has it on an interface."}{" "}
      <Link to={`/address/${encodeURIComponent(searched)}`}>Who had it before</Link>
    </p>
  );
}
