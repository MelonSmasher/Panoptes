import { useQueries, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { called, counted, list } from "../../../parts/words";
import { useUnheard } from "../../../shell/Unheard";
import { Untrusted } from "../../../text/Untrusted";
import { useMonitorApi } from "../../monitor/data/source";
import type { Event } from "../../monitor/data/types";
import { ofProvider } from "../../settings/data/signIn";
import { partQuery, useSettingsApi } from "../../settings/data/source";
import { useSearchApi } from "../data/context";
import { countQuery, deviceQuery, occupancyQuery, vulnerabilitiesQuery, vulnerabilityDataQuery } from "../data/queries";
import { exploitedPorts } from "../device/wrong";
import { elsewhereMany } from "../parts/affected";
import { shortTime } from "../parts/Ago";
import { Outdated } from "../parts/Sources";
import { searchPath } from "../query/build";
import { allEvents, exploitedQuery, expiredQuery, itemsOf, type Item, longAgo, mostAsked, mostItems, mostNewAsked, rogueType, toCheck, urgentTypes, week } from "./look";

/** Those that weren't there when their network was first looked at. */
const newThisWeek = "arrived:<7d";

/** One thing to see to. If it's about many networks, they're one press away. */
function Line({ item: { key, urgent, who, what, at, to, networks } }: { item: Item }) {
  const [open, setOpen] = useState(false);
  return (
    <li className={[urgent && "lines__urgent", key === "unheard" && "look__unheard"].filter(Boolean).join(" ") || undefined}>
      <Link to={to}>
        <strong>
          <Untrusted text={who} />
        </strong>
      </Link>
      <span>
        <Untrusted text={what} />
        {networks && (
          <>
            {" "}
            <button className="word" type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
              {open ? "Hide them" : "Show them"}
            </button>
          </>
        )}
      </span>
      {at && (
        <time className="lines__aside" dateTime={at.toISOString()}>
          {shortTime(at)}
        </time>
      )}
      {networks && open && (
        <ul className="look__networks">
          {networks.map((n) => (
            <li key={n.id}>
              <Link className="mono" to={n.to}>
                {n.cidr}
              </Link>{" "}
              <Untrusted text={n.more} />
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

/** What somebody should see to, from the event log, from the eyes and from searches. It comes after the rest of the page. */
export default function NeedsALook() {
  const [search, monitor] = [useSearchApi(), useMonitorApi()];
  const settings = useSettingsApi();
  const { searchOff = false, role } = useSession().session;
  const edits = role !== "viewer";
  const [[from, before]] = useState(() => [week, longAgo].map((ago) => new Date(Date.now() - ago)) as [Date, Date]);
  const [all, setAll] = useState(false);
  const find = (query: string, pageSize: number) => ({ queryKey: ["look", query], queryFn: ({ signal }: { signal: AbortSignal }) => search.search({ query, page: 1, pageSize, facets: [] }, signal), enabled: !searchOff });
  const exploited = useQuery(find(exploitedQuery, 2));
  const expired = useQuery(find(expiredQuery, 3));
  const log = (key: string, ask: (signal: AbortSignal) => Promise<{ events: Event[]; cut?: boolean }>) => ({ queryKey: ["monitor", "look", key], queryFn: ({ signal }: { signal: AbortSignal }) => ask(signal), refetchInterval: 60_000 });
  // What was found at the first look is no news, but it's still so.
  const urgent = useQuery(log("urgent", (signal) => allEvents(monitor, { types: edits ? urgentTypes : [...urgentTypes, rogueType], from: before, hideBaseline: false }, signal)));
  const arrivals = useQuery(log("new", (signal) => monitor.events({ types: ["device.new"], from, hideBaseline: true, atOnce: mostNewAsked }, undefined, signal)));
  const since = useQuery(log("kev", (signal) => monitor.events({ types: ["vuln.kev"], from, hideBaseline: true, atOnce: 1 }, undefined, signal)));
  const dhcp = useQuery({ ...partQuery(settings, "dhcp"), enabled: edits, refetchInterval: 60_000 });
  const signIn = useQuery({ ...partQuery(settings, "signIn"), enabled: role === "admin" });
  const arrived = useQuery({ ...countQuery(search, { query: newThisWeek, facets: [] }), enabled: !searchOff });
  const occupancy = useQuery({ ...occupancyQuery(search), refetchInterval: 60_000 });
  const unheard = useUnheard();
  const events = [since, urgent, arrivals].flatMap((q) => q.data?.events ?? []);
  const happened = [...new Set(toCheck(urgent.data?.events ?? []).map((e) => e.device!.id))];
  const about = [...new Set([...happened.slice(0, mostAsked), ...toCheck(arrivals.data?.events ?? []).map((e) => e.device!.id)])];
  const devices = useQueries({ queries: about.map((id) => deviceQuery(search, id)) });
  // Without a search, the log says who was affected, and each device whether it still is.
  const { data: warned, ...warnings } = useQuery({ queryKey: ["monitor", "look", "vuln"], queryFn: ({ signal }) => allEvents(monitor, { types: ["vuln.kev"], hideBaseline: false }, signal), enabled: searchOff });
  // And whatever is marked as wrong above needs a reason here.
  const marked = (occupancy.data?.ranges ?? []).flatMap((r) => r.marks.filter((m) => m.wrong).map((m) => ({ ...m.device, name: m.device.name || m.ip })));
  const affected = searchOff ? [...new Map([...marked, ...(warned?.events ?? []).flatMap(({ device }) => device ?? [])].map((d) => [d.id, d] as const)).values()] : [];
  const checked = useQueries({ queries: affected.slice(0, mostAsked).map(({ id }) => vulnerabilitiesQuery(search, id)) });
  const still = affected.filter((_, i) => exploitedPorts(checked[i]?.data).size > 0).map((d) => ({ id: d.id, name: called(d) }));
  const { data: sources } = useQuery(vulnerabilityDataQuery(search));

  const asked: [what: string, answers: { isError: boolean; isPending: boolean }[]][] = [
    [`devices likely affected by ${elsewhereMany}`, searchOff ? [warnings, ...checked] : [exploited]],
    ["expired certificates", searchOff ? [] : [expired]],
    ["what the log says", [urgent, arrivals, since, ...devices]],
    ["who hands out addresses", edits ? [dhcp] : []],
    ["who is watching your ranges", [occupancy]],
    ["how people sign in", role === "admin" ? [signIn] : []],
    ["whether alerts arrive", unheard.fetchStatus === "idle" && unheard.isPending ? [] : [unheard]],
  ];
  const waiting = asked.some(([, answers]) => answers.some((a) => a.isPending));
  const missing = asked.filter(([, answers]) => answers.some((a) => a.isError)).map(([what]) => what);
  const items = itemsOf({
    exploited: searchOff ? still.slice(0, 2) : (exploited.data?.hits ?? []).map((h) => ({ id: h.id, name: h.name ?? h.addresses[0]?.ip ?? called({}) })),
    exploitedCount: searchOff ? still.length : (exploited.data?.devices ?? 0),
    expired: expired.data?.hits ?? [],
    events,
    devices: new Map(devices.flatMap((d, i) => (d.data ? [[about[i]!, d.data] as const] : []))),
    unwatched: occupancy.data?.unwatched ?? [],
    offline: occupancy.data?.offline ?? [],
    dhcp: edits ? (dhcp.data ?? []) : undefined,
    unheard: unheard.data,
    secrets: (signIn.data?.directories ?? []).filter(ofProvider).filter((p) => p.on).map(({ id, settings: { name, secretEnds: ends } }) => ({ id, name, ends })),
  });
  const shown = all ? items : items.slice(0, mostItems);
  // As many as turned up, whether anybody has said something about them or not.
  const unnamed = (arrived.data?.devices ?? 0) - items.filter((i) => i.key.startsWith("new ")).length;
  const outdated = (expired.data?.devices ?? 0) - (expired.data?.hits.length ?? 0);
  const cut = urgent.data?.cut || warned?.cut || happened.length > mostAsked || affected.length > mostAsked;
  return (
    <section className="look" aria-labelledby="look">
      <h2 id="look">Needs a look</h2>
      {items.length > 0 && (
        <ul className="lines">
          {shown.map((item) => (
            <Line key={item.key} item={item} />
          ))}
        </ul>
      )}
      {(items.length > mostItems || unnamed > 0 || outdated > 0) && (
        <p className="look__more">
          {items.length > mostItems && (
            <button className="word" type="button" aria-expanded={all} onClick={() => setAll(!all)}>
              {all ? "Fewer" : `${(items.length - mostItems).toLocaleString("en")} more`}
            </button>
          )}
          {unnamed > 0 && (
            <Link className="word" to={searchPath(newThisWeek)}>
              {counted(unnamed, items.some((i) => i.key.startsWith("new ")) ? "more device" : "device")} turned up in the last 7 days
            </Link>
          )}
          {outdated > 0 && (
            <Link className="word" to={searchPath(expiredQuery)}>
              {counted(outdated, "more device")} with an expired certificate
            </Link>
          )}
        </p>
      )}
      {cut && <p className="lines__none" role="status">This may not be all. <Link to="/monitor/events">See the events</Link></p>}
      {/* Only if everything could be asked and looked through, nothing found means that there's nothing. */}
      {missing.length > 0 ? (
        <p className="lines__none" role="status">
          {items.length > 0 && <strong>This may not be all. </strong>}There's no answer about {list(missing)}.
        </p>
      ) : items.length > 0 || (cut && !waiting) ? null : (
        <p className="lines__none">{waiting ? "Looking…" : "Nothing does right now."}</p>
      )}
      {searchOff && <p className="lines__none quiet">Expired certificates only show up here with the search on.</p>}
      {sources && <Outdated data={sources} />}
    </section>
  );
}
