import { Link } from "react-router";
import type { DhcpGiven, GivenAddress } from "../../../api/dhcpLeases";
import { list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { longDay } from "../../trends/days";

/** Which DNS servers and gateway the devices in a network are given. Servers that don't say the same each have their own. */
export function Given({ of }: { of: DhcpGiven[] }) {
  return of.map(({ dns, gateways, someDiffer, servers, heardFrom, said }, i) => {
    const heard = servers.length === 0;
    return (
      <dl key={i} className="facts range__given">
        <Row name="DNS" of={dns} heard={heard} />
        <Row name="Gateway" of={gateways} heard={heard} />
        {(of.length > 1 || someDiffer || heard) && (
          <dd className="facts__aside">
            {of.length > 1 && <div><Untrusted text={list(heard ? heardFrom : servers)} /></div>}
            {someDiffer && <div>Some devices get others</div>}
            {heard && <div>Heard on {longDay(said.toISOString().slice(0, 10))}</div>}
          </dd>
        )}
      </dl>
    );
  });
}

/** Eyes don't hear everything, so what's missing from them isn't none. */
function Row({ name, of, heard }: { name: string; of: GivenAddress[]; heard: boolean }) {
  if (heard && of.length === 0) return null;
  return (
    <>
      <dt>{name}</dt>
      <dd>
        {of.length === 0 && "None"}
        {of.map(({ ip, device }, i) => (
          <span key={ip} className="mono">
            {i > 0 && ", "}
            {device ? <Link to={`/device/${encodeURIComponent(device)}`}>{ip}</Link> : ip}
          </span>
        ))}
      </dd>
    </>
  );
}
