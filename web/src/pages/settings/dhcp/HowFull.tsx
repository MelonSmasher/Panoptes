import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { useLeases } from "../../../api/dhcpLeases";
import { DhcpFill } from "../../../parts/DhcpFill";
import { Part } from "../../../parts/Section";
import { Untrusted } from "../../../text/Untrusted";

const some = 10;

/** How full each network is that DHCP gives out addresses in. The fullest come first. */
export function HowFull() {
  const api = useLeases();
  const [all, setAll] = useState(false);
  const { data } = useQuery({ queryKey: ["dhcp-leases", "networks", ""], queryFn: ({ signal }) => api.networks({ days: 30 }, signal), refetchInterval: 60_000 });
  if (!data || data.networks.length === 0) return null;
  const { networks, total } = data;
  const spaces = new Set(networks.map((n) => n.space.id)).size;
  return (
    <Part title="How full each network is">
      <ul className="fills">
        {networks.slice(0, all ? undefined : some).map((n) => (
          <li key={`${n.space.id} ${n.network}`}>
            <DhcpFill
              of={n}
              days={30}
              name={
                <>
                  {n.rangeId ? <Link className="mono" to={`/range/${n.rangeId}`}>{n.network}</Link> : <span className="mono">{n.network}</span>}
                  {spaces > 1 && <span className="quiet"> <Untrusted text={n.space.name} /></span>}
                </>
              }
            />
          </li>
        ))}
      </ul>
      {!all && networks.length > some && (
        <button className="word" type="button" onClick={() => setAll(true)}>
          Show all {networks.length.toLocaleString("en")}
        </button>
      )}
      {all && total > networks.length && <p className="quiet">And {(total - networks.length).toLocaleString("en")} more that are emptier.</p>}
    </Part>
  );
}
