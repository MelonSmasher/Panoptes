import { useQuery } from "@tanstack/react-query";
import { useId } from "react";
import { Link } from "react-router";
import { useSignIns, type Refusal } from "../api/networkSignIns";
import { useSession } from "../auth/SessionGate";
import { Untrusted } from "../text/Untrusted";
import { Ago } from "../pages/search/parts/Ago";
import { PersonLink } from "./PersonLink";
import { On, Place, why } from "./refusals";
import { Table } from "./Table";
import "./refusedlately.css";

/** How many are shown before the way to all of them. */
const few = 5;

/** Those for the same reason and on the same device, or of the same person, are one line: how many times, when last, and where. */
function together(refusals: Refusal[], byDevice: boolean): { last: Refusal; times: number; places: number }[] {
  const groups = Map.groupBy(refusals, (r) => JSON.stringify([why(r), ...(byDevice ? [r.device?.id ?? r.mac] : [r.kind, r.accountId || r.account])]));
  return [...groups.values()].map((all) => ({
    last: all.reduce((a, b) => (b.last > a.last ? b : a)),
    times: all.reduce((sum, r) => sum + r.times, 0),
    places: new Set(all.map((r) => JSON.stringify([r.at, r.port && r.wifi, r.portNumber]))).size,
  }));
}

/** When, where and why a person, or whoever was on a device, wasn't let into the network. Nothing if that hasn't happened. */
export function RefusedLately({ deviceId, accountId }: { deviceId?: string; accountId?: string }) {
  const api = useSignIns();
  const admin = useSession().session.role === "admin";
  const id = useId();
  const filter = { deviceId, accountId };
  const { data } = useQuery({
    queryKey: ["network-signins", "refused", "lately", filter],
    queryFn: ({ signal }) => api.refused(filter, "", signal),
    enabled: admin && Boolean(deviceId || accountId),
    refetchInterval: 60_000,
  });
  if (!data?.refusals.length) return null;
  const lines = together(data.refusals, !deviceId);
  return (
    <section className="refused" aria-labelledby={id}>
      <h2 id={id}>Refused sign-ins</h2>
      <Table label="Refused sign-ins" columns={["Why", deviceId ? "Who" : "Device", "Where", "Times", "Last"]}>
        {lines.slice(0, few).map(({ last, times, places }) => (
          <tr key={last.id}>
            <th scope="row">{why(last)}</th>
            <td>{deviceId ? <Who of={last} /> : <On of={last} />}</td>
            <td>
              <Place of={last} />
              {places > 1 && <span className="quiet"> and {places - 1} more</span>}
            </td>
            <td className="num" data-label="Times">{times.toLocaleString("en")}</td>
            <td data-label="Last"><Ago date={last.last} /></td>
          </tr>
        ))}
      </Table>
      {(data.refusals.length > Math.min(lines.length, few) || data.next) && (
        <p>
          <Link to={`/monitor/refused?${new URLSearchParams(deviceId ? { device: deviceId } : { person: accountId! })}`}>See them all</Link>
        </p>
      )}
    </section>
  );
}

const Who = ({ of: { kind, account, fullName } }: { of: Refusal }) => (kind === "person" ? <PersonLink name={account} fullName={fullName} /> : kind === "unknown" ? <>An unknown name</> : <>The computer <Untrusted text={account} /></>);
