import { Code, ConnectError } from "@connectrpc/connect";
import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { allTimes, fewTimes, personConnectionsQuery, useConnections } from "../../api/connections";
import { dayOf, useWhose, type HasDevice, type Person } from "../../api/whose";
import { useSession } from "../../auth/SessionGate";
import { DeviceName } from "../../parts/DeviceName";
import { RefusedLately } from "../../parts/RefusedLately";
import { ErrorNotice, Notice } from "../../shell/Notice";
import { TopBar } from "../../shell/TopBar";
import { useTitle } from "../../shell/useTitle";
import { Untrusted } from "../../text/Untrusted";
import { Name } from "../search/device/Name";
import { Ago } from "../search/parts/Ago";
import { kindName } from "../search/parts/names";
import { OnTheNetwork } from "../search/parts/OnTheNetwork";
import { searchPath, termFor, writeValue } from "../search/query/build";
import { QueryBar } from "../search/query/QueryBar";
import "../search/device/device.css";
import "./person.css";

/** An account that signs in to the network, or a name that somebody has said by hand, and its devices. */
export default function PersonPage() {
  const name = useSearchParams()[0].get("name")?.trim() ?? "";
  const api = useWhose();
  const admin = useSession().session.role === "admin";
  const { data, error, refetch, fetchNextPage, isFetchingNextPage } = useInfiniteQuery({
    queryKey: ["network-signins", "person", name],
    queryFn: ({ pageParam, signal }) => api.person(name, pageParam, signal),
    initialPageParam: 1,
    getNextPageParam: (_, pages) => pages.length + 1,
    enabled: admin && name !== "",
    refetchInterval: (query) => ((query.state.data?.pages.length ?? 0) > 1 ? false : 60_000),
  });
  const person = data && { ...data.pages.at(-1)!, devices: data.pages.flatMap((page) => page.devices) };
  useTitle(person ? person.fullName || person.name : name || "Person");
  const nobody = !name || (error && ConnectError.from(error).code === Code.NotFound);
  return (
    <>
      <TopBar>
        <QueryBar />
      </TopBar>
      {!admin ? (
        <Notice heading="h1" title="Only administrators see who has which device" actions={<Link to="/">Search your devices</Link>} />
      ) : nobody ? (
        <Notice heading="h1" title="Nobody is called that here" actions={<Link to="/">Search your devices</Link>}>
          <p>No account with that name has signed in to the network.</p>
        </Notice>
      ) : error ? (
        <>
          <h1 className="visually-hidden">Person</h1>
          <ErrorNotice error={error} onRetry={() => void refetch()} />
        </>
      ) : !person ? (
        <p role="status">Looking for their devices…</p>
      ) : (
        <Loaded person={person} asked={name} waits={isFetchingNextPage} onMore={() => void fetchNextPage()} />
      )}
    </>
  );
}

/** asked is the name that led here. The account can have another one by now. */
function Loaded({ person: { name, fullName, department, goneAt, accountId, counts, decided, devices, total, totalOthers, last, othersHadIt }, asked, waits, onMore }: { person: Person; asked: string; waits: boolean; onMore: () => void }) {
  const theirs = devices.filter((d) => d.theirs);
  const others = devices.filter((d) => !d.theirs);
  // A device can be somebody's by their account, or by their name if somebody typed that before they ever signed in.
  const search = termFor("person.id", accountId || name) + (accountId && `,${writeValue(name)}`);
  const more = (shown: number, of: number) =>
    shown < of && (
      <p className="somebody__more">
        <span className="quiet">{shown.toLocaleString("en")} of {of.toLocaleString("en")}</span>{" "}
        <button className="word" type="button" disabled={waits} onClick={onMore}>Show more</button>
      </p>
    );
  return (
    <article className="somebody">
      <header className="device__head">
        <Name name={fullName || name} />
        {last ? (
          <p className="device__now">
            Last signed in <Ago date={last.last!} />
            <span className="quiet">
              on <DeviceLink of={last} />
              {last.site && <> at <Untrusted text={last.site.name} /></>}
            </span>
          </p>
        ) : (
          <p className="device__now">{accountId ? "Hasn't signed in on any device that's still here" : <span className="quiet">Entered by hand, and no account</span>}</p>
        )}
        {(fullName || department || goneAt) && (
          <p className="somebody__who">
            {fullName && <Untrusted text={name} />}
            {department && (
              <Link to={searchPath(termFor("department", department))}>
                <Untrusted text={department} />
              </Link>
            )}
            {goneAt && <span className="quiet">Not in the directory any more</span>}
          </p>
        )}
        {counts === false && (
          <p className="device__know">
            <strong>This account is left out.</strong>{" "}
            {decided && <><Untrusted text={decided.by || "Somebody"} /> said so <Ago date={decided.at} />. </>}
            <Link to="/settings/whose">See the settings</Link>
          </p>
        )}
        {othersHadIt && (
          <p className="device__know">
            Others have had the name <strong><Untrusted text={asked} /></strong> before.
          </p>
        )}
      </header>
      {accountId && <RefusedLately accountId={accountId} />}
      <Part title="Their devices" empty="No device is known to be theirs." devices={theirs}>
        {theirs.length > 0 && (
          <p className="somebody__search">
            <Link to={searchPath(search)}>Show in the search</Link> <span className="quiet">only those seen lately</span>
          </p>
        )}
      </Part>
      {more(theirs.length, total)}
      {others.length > 0 && <Part title="Also signed in on" devices={others} />}
      {more(others.length, totalOthers)}
      <Times accountId={accountId} name={name} />
    </article>
  );
}

/** When they were on the network, over all of their devices. */
function Times(of: { accountId: string; name: string }) {
  const [limit, setLimit] = useState(fewTimes);
  const { data, isPlaceholderData } = useQuery({ ...personConnectionsQuery(useConnections(), of, limit), placeholderData: keepPreviousData });
  if (!data || data.list.length === 0) return null;
  return (
    <div className="somebody__part">
      <OnTheNetwork of={data} devices waits={isPlaceholderData} onMore={() => setLimit(allTimes)} />
    </div>
  );
}

function Part({ title, devices, empty, children }: { title: string; devices: HasDevice[]; empty?: string; children?: ReactNode }) {
  const id = useId();
  return (
    <section className="somebody__part" aria-labelledby={id}>
      <div className="somebody__title">
        <h2 id={id}>{title}</h2>
        {children}
      </div>
      {devices.length === 0 ? (
        <p>{empty}</p>
      ) : (
        <ul>
          {devices.map((d) => (
            <li key={d.device.id} className={d.hidden ? "somebody__device somebody__device--gone" : "somebody__device"}>
              <p className="somebody__name loud">
                <DeviceLink of={d} />
              </p>
              <div className="somebody__about">
              <p>
                {whose(d)}
                {d.byHand && (
                  <span className="quiet">
                    {" "}
                    <Untrusted text={d.byHand.by || "Somebody"} /> said so <Ago date={d.byHand.at} />.
                  </span>
                )}
              </p>{" "}
              <p className="quiet">
                {[d.type && kindName(d.type), d.site?.name, d.hidden && "hidden"].filter((w) => w).map((w, i) => (
                  <span key={i}>
                    {i > 0 && ", "}
                    <Untrusted text={w as string} />
                  </span>
                ))}
              </p>
              </div>
              <p className="somebody__when">
                {d.last ? (
                  <>
                    <Ago date={d.last} />
                    {d.days > 0 && <span className="quiet">On {d.days} of the last 90 days</span>}
                  </>
                ) : (
                  <span className="quiet">Never signed in on it</span>
                )}
              </p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** Whose it is, and since when it's this person's. That nobody knows whose it is goes without saying. */
function whose({ ownership, theirs, byHand, since, atLeast }: HasDevice): ReactNode {
  const is = { company: "The company's", personal: "Personal", unknown: "" }[ownership];
  if (!theirs) return is && `${is}.`;
  const has = ownership === "personal" ? "theirs" : byHand ? "they have it" : "mainly used by them";
  const words = is ? `${is}, ${has}` : has[0]!.toUpperCase() + has.slice(1);
  return `${words}${since && !byHand ? ` since ${atLeast ? "at least " : ""}${dayOf(since).replace(/^on /, "")}` : ""}.`;
}

const DeviceLink = ({ of: { device } }: { of: HasDevice }) => (
  <Link to={`/device/${encodeURIComponent(device.id)}`}>
    <DeviceName text={device.name || "A device without a name"} />
  </Link>
);
