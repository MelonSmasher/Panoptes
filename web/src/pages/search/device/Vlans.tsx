import { useState } from "react";
import { Untrusted } from "../../../text/Untrusted";
import type { SwitchVlan } from "../data/network";

/** With so many, there's nothing to leave out. */
const few = 12;

/** The VLANs that a switch knows, with its own addresses in them. If there are many, those without one only come once somebody asks. */
export function Vlans({ vlans }: { vlans: SwitchVlan[] }) {
  const [all, setAll] = useState(false);
  if (vlans.length === 0) return null;
  const its = vlans.filter((v) => v.addresses.length > 0);
  const shown = all || vlans.length <= few ? vlans : its.length > 0 ? its : vlans.slice(0, few);
  return (
    <section className="its-vlans">
      <h3>Its VLANs</h3>
      <ul>
        {shown.map(({ id, name, addresses }) => (
          <li key={id}>
            <span className="its-vlans__id">{id}</span>
            <span className="its-vlans__name">{name ? <Untrusted text={name} /> : <span className="quiet">No name</span>}</span>
            {addresses.length > 0 && (
              <span className="its-vlans__addresses">
                {addresses.map(({ address, down }) => (
                  <span key={address}>
                    <Untrusted text={address} />
                    {down && <span className="quiet"> down</span>}
                  </span>
                ))}
              </span>
            )}
          </li>
        ))}
      </ul>
      {shown.length < vlans.length && (
        <button className="word" type="button" onClick={() => setAll(true)}>
          Show all {vlans.length.toLocaleString("en")} VLANs
        </button>
      )}
    </section>
  );
}
