import { useState } from "react";
import type { usePull } from "../../map/Pulled";
import { OffButton, VlanOffAnswer } from "../../map/VlanOff";
import { Untrusted } from "../../../text/Untrusted";
import type { SwitchVlan } from "../data/network";

/** More than these, and a few, only come once somebody asks. */
const most = 10;

/** The VLANs that a switch knows, with its own addresses in them. Of many, it's first those with an address. */
export function Vlans({ id: device, vlans, pull }: { id: string; vlans: SwitchVlan[]; pull: ReturnType<typeof usePull> }) {
  const [all, setAll] = useState(false);
  if (vlans.length === 0) return null;
  const its = vlans.filter((v) => v.addresses.length > 0);
  const shown = all || vlans.length <= most + 3 ? vlans : (its.length > 0 ? its : vlans).slice(0, most);
  return (
    <section className="its-vlans">
      <h3>Its VLANs</h3>
      {pull.vlan !== undefined && <VlanOffAnswer pick={{ deviceId: device, vlan: pull.vlan }} close={pull.close} />}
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
            <OffButton vlan={id} pull={pull} label={`What if VLAN ${id} is off?`}>
              What if VLAN {id} is off?
            </OffButton>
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
