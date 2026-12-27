import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { isGone } from "../../../api/errors";
import { Keep, useForms, useKeptItems } from "../../../parts/Kept";
import { useLeases } from "../../../api/dhcpLeases";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { DhcpFill } from "../../../parts/DhcpFill";
import { usePanels, type Action } from "../../../parts/Panels";
import { useChoices } from "../../../parts/useChoices";
import { list as listed } from "../../../parts/words";
import { useParams, useSearchParams } from "react-router";
import { ErrorNotice } from "../../../shell/Notice";
import { TopBar } from "../../../shell/TopBar";
import { useTitle } from "../../../shell/useTitle";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { useSearchApi } from "../data/context";
import type { Mark, RangeOccupancy } from "../data/occupancy";
import { occupancyQuery } from "../data/queries";
import { hostOf, type AddressBlock, type RangeAddresses, type Span, type Stretch } from "../data/rangeAddresses";
import { Name } from "../device/Name";
import { QueryBar } from "../query/QueryBar";
import { ago } from "../parts/Ago";
import { nobodyLooks } from "../parts/presence";
import { Given } from "./Given";
import { AllReachable, DhcpPart, Reserve, spanText, useSaid } from "./Say";
import { about, countOf, lackWords, shownAs, span, states, Taken, type Shown } from "./sentences";
import "../device/device.css";
import "./range.css";

/** Who has each address of a range, who had it last, or since when nobody has answered there. */
export default function RangePage() {
  const { id = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const block = params.get("part") ?? undefined;
  const api = useSearchApi();
  const { data, error, refetch } = useQuery({ queryKey: ["range", id, block], queryFn: ({ signal }) => api.rangeAddresses(id, block, signal), placeholderData: keepPreviousData, retry: false });
  // Whether anybody is looking there, and what's new or wrong, is the same as on the first page.
  const occupancy = useQuery({ ...occupancyQuery(api), refetchInterval: 60_000 }).data?.ranges.find((r) => r.id === id);
  const [forms, onForms] = useForms();
  useTitle(data ? `The addresses of ${data.cidr}` : "The addresses of a range");
  return (
    <>
      <TopBar>
        <QueryBar />
      </TopBar>
      {error && !(data && forms > 0) ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !data ? (
        <p role="status">Looking up every address…</p>
      ) : (
        <>
          <div className="device__head">
            <Name name={data.cidr} />
            <p className="device__now">
              <Untrusted text={data.site.name} />
              <span className="quiet">
                Address space <Untrusted text={data.space.name} />
              </span>
            </p>
          </div>
          <Fill id={id} />
          {data.blocks.length > 1 && <Blocks data={data} choose={(part) => setParams({ part })} />}
          <Keep onForms={onForms} gone={isGone(error)}>
            <Block key={id} id={id} data={data} occupancy={occupancy} file={api.rangeFile(id)} />
          </Keep>
        </>
      )}
    </>
  );
}

/** What DHCP servers say of the networks in a range. */
function useNetworks(id: string) {
  const api = useLeases();
  return useQuery({ queryKey: ["dhcp-leases", "networks", id], queryFn: ({ signal }) => api.networks({ rangeId: id, days: 90 }, signal), refetchInterval: 60_000 });
}

/** How much DHCP has left to give out there, if a server says so, and what it gives to devices. */
function Fill({ id }: { id: string }) {
  const { data } = useNetworks(id);
  if (!data) return null;
  const { networks, given } = data;
  // Of these, nobody says how full they are. Mostly, only an eye knows of them.
  const others = [...new Set(given.map((g) => g.network))].filter((network) => !networks.some((n) => n.network === network));
  if (networks.length + others.length === 0) return null;
  return (
    <ul className="fills" aria-label="What DHCP has given out">
      {networks.map((n) => (
        <li key={n.network}>
          <DhcpFill of={n} days={90} name={<>DHCP <span className="mono">{spanText(n)}</span></>}>
            <Given of={given.filter((g) => g.network === n.network)} />
          </DhcpFill>
        </li>
      ))}
      {others.map((network) => (
        <li key={network} className="fill">
          <div className="fill__name">DHCP <span className="mono">{network}</span></div>
          <div className="range__heard"><Given of={given.filter((g) => g.network === network)} /></div>
        </li>
      ))}
    </ul>
  );
}

const total = ({ in_use, had, reserved, dhcp, unsure, silent }: AddressBlock) => in_use + had + reserved + dhcp + unsure + silent;

/** A larger range is too much for one page. A bar for each 256 addresses says how full it is, and leads there. */
function Blocks({ data: { blocks, block }, choose }: { data: RangeAddresses; choose(part: string): void }) {
  return (
    <div className="blocks">
      <div className="blocks__bars" aria-hidden="true">
        {blocks.map((b) => (
          <button key={b.cidr} type="button" tabIndex={-1} className={b.cidr === block ? "blocks__bar blocks__bar--here" : "blocks__bar"} title={`${b.cidr}, ${b.in_use} in use`} onClick={() => choose(b.cidr)}>
            <i style={{ height: `${Math.max((100 * b.in_use) / total(b), b.in_use > 0 ? 6 : 0)}%` }} />
          </button>
        ))}
      </div>
      <label className="field blocks__field">
        <span>Which 256 addresses</span>
        <select className="input" value={block} onChange={(event) => choose(event.target.value)}>
          {blocks.map((b) => (
            <option key={b.cidr} value={b.cidr}>
              {b.cidr}, {b.in_use} in use
            </option>
          ))}
        </select>
      </label>
    </div>
  );
}

/** Who has said something, and when. It's behind what they said. */
const saidSo = ({ by, at }: { by: { name: string }; at: Date }) => `${visible(by.name)} said so ${ago(at)}`;

/** What of some addresses is in a block, if any is. */
function inBlock({ first, last }: Span, block: string): Span[] {
  const [net, bits] = block.split("/") as [string, string];
  const from = number(net);
  const to = from + 2 ** (32 - Number(bits)) - 1;
  if (number(last) < from || number(first) > to) return [];
  return [{ first: number(first) < from ? net : first, last: number(last) > to ? text(to) : last }];
}
const number = (ip: string) => ip.split(".").reduce((all, part) => all * 256 + Number(part), 0);
const text = (n: number) => [24, 16, 8, 0].map((bits) => Math.floor(n / 2 ** bits) % 256).join(".");

/** A server can leave out many addresses, and then there are many parts. */
const few = (parts: string[]) => (parts.length > 6 ? [...parts.slice(0, 5), `${parts.length - 5} more parts`] : parts);

/** What somebody has said about DHCP, reachability, and what's still missing for "looks free". */
function Context({ id, data: { block, dhcpPart, dhcpListed, dhcpHeard, allReachable, lacks = [], daysLeft = 0 } }: { id: string; data: RangeAddresses }) {
  const above = useNetworks(id);
  // The first line says that already.
  const others = lacks.filter((l) => l !== "dhcp_unknown" || dhcpPart);
  const servers = dhcpListed?.servers ?? [];
  const given = servers.length > 0 ? { spans: dhcpListed!.spans, title: `${visible(listed(servers))} ${servers.length === 1 ? "says" : "say"} so` } : !dhcpListed && dhcpPart && { spans: dhcpPart.spans, title: saidSo(dhcpPart) };
  const spans = given ? given.spans.map(spanText) : [];
  // The bars on top have them already, for the whole range.
  const bars = (above.data?.networks ?? []).flatMap((n) => inBlock(n, block)).map(spanText);
  const twice = above.isPending || (spans.length > 0 && spans.length === bars.length && spans.every((s) => bars.includes(s)));
  if ((given ? twice : dhcpListed) && !allReachable && lacks.length === 0) return null;
  return (
    <div className="range__context quiet">
      {given
        ? !twice && (
            <p>
              <span title={given.title}>{spans.length > 0 ? `DHCP gives out ${listed(few(spans))}` : "There's no DHCP here"}.</span>
            </p>
          )
        : !dhcpListed && <p>Nobody has said which addresses DHCP gives out{dhcpHeard ? `. It was heard giving out some from ${spanText(dhcpHeard)}` : ""}.</p>}
      {allReachable && (
        <p>
          <span title={saidSo(allReachable)}>All devices here can reach each other.</span>
        </p>
      )}
      {lacks.length > 0 && (
        <p>
          {["Nothing here looks free yet", ...others.map((l) => lackWords(l, daysLeft, dhcpListed))].map((l) => `${l}.`).join(" ")}
        </p>
      )}
    </div>
  );
}

/** Nobody knows how things are now, or only of some of them what's wrong. */
function Caveats({ occupancy: { notWatched, marks, wrong, isNew } }: { occupancy: RangeOccupancy }) {
  const both = marks.filter((m) => m.wrong && m.isNew).length;
  return (
    <>
      {notWatched && <p className="range__missed"><Untrusted text={nobodyLooks(notWatched)} />.</p>}
      {marks.length < wrong + isNew - both && <p className="range__missed">There's more that's new or wrong than what's red here.</p>}
    </>
  );
}

function Block({ id, data, occupancy, file }: { id: string; data: RangeAddresses; occupancy?: RangeOccupancy; file: string }) {
  const { stretches } = data;
  const notWatched = occupancy?.notWatched;
  const marks = new Map(occupancy?.marks.map((m) => [m.ip, m]));
  const editor = mayEdit(useSession().session);
  const [done, setDone] = useState("");
  const say = (message: string) => setDone(message);
  const showReach = data.allReachable !== undefined || data.lacks?.includes("nobody_says_reach") || (!data.routed && data.lacks?.includes("too_few_days"));
  const { buttons, panel } = usePanels(
    editor
      ? [
          { name: "Reserve addresses", panel: (close) => <Reserve rangeId={id} close={close} done={say} /> },
          { name: "What DHCP gives out", panel: (close) => <DhcpPart rangeId={id} data={data} close={close} done={say} /> },
          ...(showReach ? [{ name: "All devices reach each other", panel: (close: () => void) => <AllReachable rangeId={id} data={data} close={close} done={say} /> }] : []),
        ]
      : [],
    "",
    null,
    "word",
  );
  const [chosen, choose] = useChoices("only");
  const only = states.find(({ state }) => state === chosen.only)?.state;
  const [at, setAt] = useState<string>();
  const list = useRef<HTMLUListElement>(null);
  const counts = countOf(stretches, notWatched);
  const shown = stretches.filter((s) => !only || shownAs(s, notWatched) === only);
  const lines = useKeptItems(shown.map((s) => (
    <Line key={s.first} id={id} stretch={s} as={shownAs(s, notWatched)} mark={marks.get(s.first)} here={at === s.first} editor={editor} done={say} />
  )));

  function show(stretch: Stretch) {
    if (only && shownAs(stretch, notWatched) !== only) choose("only", "");
    setAt(stretch.first);
    // The list may have to show it first.
    setTimeout(() => list.current?.querySelector(`[data-first="${stretch.first}"]`)?.scrollIntoView({ block: "center" }));
  }

  return (
    <>
      <div className="wall__key" role="group" aria-label="What to list">
        {/* What nobody has said anything about needs no key, and neither does somebody who's away if everybody is there. */}
        {states.filter(({ state }) => (state !== "reserved" && state !== "dhcp" && state !== "away") || (counts.get(state) ?? 0) > 0).map(({ state, name }) => (
          <button key={state} type="button" aria-pressed={only === state} onClick={() => choose("only", only === state ? "" : state)}>
            <i className={`address address--${state}`} aria-hidden="true" />
            {name} <span className="num">{(counts.get(state) ?? 0).toLocaleString("en")}</span>
          </button>
        ))}
        <a className="word" href={file} download>
          Download as CSV
        </a>
      </div>
      <Context id={id} data={data} />
      {occupancy && <Caveats occupancy={occupancy} />}
      <Plates stretches={stretches} shownAs={(s) => shownAs(s, notWatched)} marks={marks} only={only} at={at} onChoose={show} />
      {editor && <div className="range__say">{buttons}</div>}
      {panel}
      <p className="range__done" role="status">
        <Untrusted text={done} />
      </p>
      <h2 className="visually-hidden">Address by address</h2>
      <ul ref={list} className="stretches">
        {lines}
      </ul>
      {lines.length === 0 && <p>There's none like that here.</p>}
    </>
  );
}

/** Every address as a plate with its last number. All of it is in the list below as well, so nobody has to tab through 256 of them. */
function Plates({ stretches, shownAs: as, marks, only, at, onChoose }: { stretches: Stretch[]; shownAs(stretch: Stretch): Shown; marks: Map<string, Mark>; only?: Shown; at?: string; onChoose(stretch: Stretch): void }) {
  return (
    <div className={only ? "wall wall--filtered" : "wall"} aria-hidden="true">
      {stretches.flatMap((s) =>
        Array.from({ length: hostOf(s.last) - hostOf(s.first) + 1 }, (_, i) => {
          const host = hostOf(s.first) + i;
          const className = ["address", `address--${as(s)}`, i === 0 && marks.has(s.first) && "address--bad", only && as(s) !== only && "address--other", at === s.first && "address--at"].filter(Boolean).join(" ");
          return (
            <button key={host} type="button" tabIndex={-1} className={className} onClick={() => onChoose(s)}>
              {host}
            </button>
          );
        }),
      )}
    </div>
  );
}

/** What somebody can say about a stretch. One that's in use speaks for itself. */
function useSay(id: string, stretch: Stretch, done: (message: string) => void, editing: boolean) {
  const cancel = useSaid((api, reservation: string) => api.cancelReservation(reservation));
  const letGo = useSaid((api, ip: string) => api.letGo(id, ip));
  const { state, first, reservation } = stretch;
  const actions: Action[] = [];
  if (state === "had") {
    actions.push({
      name: "No longer needed",
      run: async () => {
        await letGo(first);
        done(`${first} is no longer needed.`);
      },
    });
  }
  if (reservation) {
    actions.push({
      name: "Cancel the reservation",
      run: async () => {
        await cancel(reservation.id);
        done(`Canceled the reservation of ${spanText(reservation)}.`);
      },
    });
  }
  const available = !reservation && state !== "in_use" && !stretch.noHost && stretch.doubt !== "gateway" && stretch.doubt !== "dns_server";
  if (available || editing) actions.push({ name: "Reserve", panel: (close) => <Reserve rangeId={id} start={{ first, last: first }} close={close} done={done} /> });
  return { actions, lost: editing && !available };
}

function Line({ id, stretch, as, mark, here, editor, done }: { id: string; stretch: Stretch; as: Shown; mark?: Mark; here: boolean; editor: boolean; done(message: string): void }) {
  const { from, count } = span(stretch);
  const { said, more } = about(stretch);
  const [forms, onForms] = useForms();
  const { actions, lost } = useSay(id, stretch, done, forms > 0);
  const { buttons, panel } = usePanels(editor ? actions : [], stretch.first, null, "word");
  return (
    <li className={here ? "stretch stretch--at" : "stretch"} data-first={stretch.first}>
      <span className="stretch__which">
        <i className={`address address--${as}${mark ? " address--bad" : ""}`} aria-hidden="true" />
        <span className="mono">{from}</span>
        {count && <span className="quiet">{count}</span>}
      </span>
      <span className="stretch__said">
        {said}
        {mark && <span className="flag stretch__flag">{mark.wrong ? "Something's wrong" : "New in 24 hours"}</span>}
        <Taken stretch={stretch} />
      </span>
      <span className="quiet">{more}</span>
      {editor && <span className="stretch__say">{buttons}</span>}
      <Keep onForms={onForms} gone={lost}>{panel}</Keep>
    </li>
  );
}

