import { useQuery } from "@tanstack/react-query";
import { useId } from "react";
import { Link } from "react-router";
import { useSignIns, type Refusal } from "../api/networkSignIns";
import { useSession } from "../auth/SessionGate";
import { Untrusted } from "../text/Untrusted";
import { Ago } from "../pages/search/parts/Ago";
import { PersonLink } from "./PersonLink";
import { often, On, Where, why } from "./refusals";
import "./refusedlately.css";

/** How many are shown before the way to all of them. */
const few = 5;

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
  const { refusals } = data;
  return (
    <section className="refused" aria-labelledby={id}>
      <h2 id={id}>Refused sign-ins</h2>
      <ol>
        {refusals.slice(0, few).map((r) => (
          <li key={r.id}>
            <p>
              <strong>{why(r)}</strong> <span className="refused__when"><Ago date={r.last} />{r.times > 1 && `, ${often(r.times).toLowerCase()} that day`}</span>
            </p>
            <p className="quiet">
              {deviceId ? <Who of={r} /> : <>On <On of={r} /></>}, <Where of={r} />
            </p>
          </li>
        ))}
      </ol>
      {refusals.length > few && (
        <p>
          <Link to={`/monitor/refused?${new URLSearchParams(deviceId ? { device: deviceId } : { person: accountId! })}`}>See them all</Link>
        </p>
      )}
    </section>
  );
}

const Who = ({ of: { kind, account, fullName } }: { of: Refusal }) => (kind === "person" ? <PersonLink name={account} fullName={fullName} /> : kind === "unknown" ? <>An unknown name</> : <>The computer <Untrusted text={account} /></>);
