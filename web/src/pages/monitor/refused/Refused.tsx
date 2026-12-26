import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { reasons, useSignIns, type Refusal, type RefusalFilter } from "../../../api/networkSignIns";
import { Headline } from "../../../parts/Headline";
import { Log, LogRow } from "../../../parts/Log";
import { PersonLink } from "../../../parts/PersonLink";
import { SelectField, TextField } from "../../../parts/fields";
import { often, On, reasonName, Where, why } from "../../../parts/refusals";
import { useChoices } from "../../../parts/useChoices";
import { useSettled } from "../../../parts/useSettled";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { useTitle } from "../../../shell/useTitle";
import { Untrusted } from "../../../text/Untrusted";
import "../../../parts/filterbar.css";
import "./refused.css";

/** Who wasn't let into the network, where and why. */
export function Refused() {
  const api = useSignIns();
  const [{ who, reason, place, mac, device, person, computers }, choose] = useChoices("who", "reason", "place", "mac", "device", "person", "computers");
  const [filtering, setFiltering] = useState(Boolean(reason || place || computers));
  const where = useSettled(place.trim(), 300);
  const whom = useSettled(who.trim(), 300);
  const filter: RefusalFilter = { who: whom || undefined, reason: reason || undefined, place: where || undefined, mac: mac || undefined, deviceId: device || undefined, accountId: person || undefined, computers: computers === "shown" };
  const { data, error, refetch, fetchNextPage, hasNextPage, isFetchingNextPage, isPlaceholderData } = useInfiniteQuery({
    queryKey: ["network-signins", "refused", filter],
    queryFn: ({ pageParam, signal }) => api.refused(filter, pageParam, signal),
    initialPageParam: "",
    getNextPageParam: (last) => last.next || undefined,
    placeholderData: (before) => before,
    refetchInterval: (query) => ((query.state.data?.pages.length ?? 0) > 1 ? false : 60_000),
  });
  useTitle("Refused sign-ins");
  const refusals = data?.pages.flatMap((page) => page.refusals) ?? [];
  const one = Boolean(mac || device || person);
  const none = data !== undefined && refusals.length === 0 && !whom && !reason && !where && !one;
  const { data: servers } = useQuery({ queryKey: ["network-signins", "servers"], queryFn: ({ signal }) => api.servers(signal), enabled: none });
  const counted = data?.pages[0]?.onlyCounted ?? 0;
  return (
    <section className="events">
      <Headline what="Refused sign-ins">
        <div className="found__do">
          <button className="word" type="button" aria-expanded={filtering} onClick={() => setFiltering(!filtering)}>
            Filters
          </button>
        </div>
      </Headline>
      <form className="filterbar" role="search" aria-label="Filter the refused sign-ins" onSubmit={(event) => event.preventDefault()}>
        <div className="refused__who">
          <TextField label="Person, device or MAC address" name="who" type="search" value={who} maxLength={100} onChange={(e) => choose("who", e.target.value)} />
        </div>
        {filtering && (
          <>
            <SelectField label="Why" name="reason" value={reason} onChange={(e) => choose("reason", e.target.value)}>
              <option value="">For any reason</option>
              {reasons.map((one) => (
                <option key={one} value={one}>
                  {reasonName(one)}
                </option>
              ))}
            </SelectField>
            <TextField label="Where" name="place" placeholder="Access point, switch or Wi-Fi" value={place} maxLength={100} onChange={(e) => choose("place", e.target.value)} />
            <label className="filterbar__check">
              <input type="checkbox" checked={computers === "shown"} onChange={(e) => choose("computers", e.target.checked ? "shown" : "")} />
              Include computers at their login screen
            </label>
          </>
        )}
      </form>
      {one && (
        <p className="filterbar__check">
          <span>
            Only {person ? "of" : "from"} {mac ? <span className="mono"><Untrusted text={mac} /></span> : <Untrusted text={(person ? refusals[0]?.account : refusals[0]?.device?.name) || (person ? "one person" : "one device")} />}.
          </span>
          <button className="filterbar__clear" type="button" onClick={() => choose({ mac: "", device: "", person: "" })}>
            Show everybody
          </button>
        </p>
      )}
      {error && !data ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !data ? (
        <p role="status">Loading who was refused…</p>
      ) : none && servers?.length === 0 ? (
        <Notice title="No sign-in server reports here yet" actions={<Link className="button" to="/settings/sign-in-servers">Add a server</Link>} />
      ) : refusals.length === 0 ? (
        <Notice title={whom || reason || where || one ? "Nobody was refused like that" : "Nobody was refused in the last 90 days"} />
      ) : (
        <Log
          items={refusals}
          at={(r) => r.last}
          stale={isPlaceholderData}
          more={
            <>
              {hasNextPage && (
                <button className="word" type="button" disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
                  {isFetchingNextPage ? "Loading…" : "Show earlier ones"}
                </button>
              )}
              {counted > 0 && <p className="quiet">And {counted.toLocaleString("en")} more that were too many to list.</p>}
            </>
          }
        >
          {(r) => (
            <LogRow key={r.id} at={r.last} who={<Who of={r} />} aside={often(r.times)}>
              <p>
                <strong>{why(r)}</strong>, on <On of={r} />, <Where of={r} />
              </p>
            </LogRow>
          )}
        </Log>
      )}
    </section>
  );
}

function Who({ of: { kind, account, fullName } }: { of: Refusal }) {
  if (kind === "person") return <PersonLink name={account} fullName={fullName} />;
  if (kind === "unknown") return <span className="quiet">An unknown name</span>;
  return account ? <>The computer <Untrusted text={account} /></> : <span className="quiet">The device itself</span>;
}
