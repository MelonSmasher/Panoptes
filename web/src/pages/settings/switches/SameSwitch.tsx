import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { SelectField } from "../../../parts/fields";
import { dayWords } from "../../../parts/dates";
import { Section } from "../../../parts/Section";
import { explainFailure } from "../../../parts/useSubmit";
import { called } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago, forHowLong } from "../../search/parts/Ago";
import { pairQuery, partQuery, switchDecisionsQuery, switchesQuery, useSettingsApi } from "../data/source";
import type { Decision, Switch, SwitchOutline } from "../data/types";
import { Front } from "./Front";
import "./sameswitch.css";

const root = "/settings/switches";

/** Where two are compared. Without another one, that's chosen there. */
export const samePath = (one: Switch, other?: Switch) => `${root}/same/${encodeURIComponent(one.id)}${other ? `?with=${encodeURIComponent(other.id)}` : ""}`;

const useAll = () => {
  const api = useSettingsApi();
  const [used, out] = [useQuery(switchesQuery(api)), useQuery(partQuery(api, "outOfService"))];
  return { all: used.data && out.data && [...used.data, ...out.data], error: used.error ?? out.error };
};

/** A site's devices stay there, and one that was never read has no history to join. */
const canBeOne = (a: Switch, b: Switch) => a.id !== b.id && a.deviceId !== "" && b.deviceId !== "" && a.site.id === b.site.id;

/** Which entry goes on, as the server has it: the one in service, or else the one that was added first. */
function goesOn(a: Switch, b: Switch): Switch {
  if ((a.outSince === undefined) !== (b.outSince === undefined)) return a.outSince ? b : a;
  return b.added < a.added ? b : a;
}

/** Of two in use, the one that isn't read any more. */
const stops = (a: Switch, b: Switch): Switch | undefined => (a.outSince || b.outSince ? undefined : goesOn(a, b) === a ? b : a);

/** What makes somebody ask. It's no proof: a new switch mostly gets the name and the address of the old one. */
function inCommon(a: Switch, b: Switch): "address" | "name" | undefined {
  if (a.space.id === b.space.id && a.settings.address === b.settings.address) return "address";
  return a.settings.name.toLowerCase() === b.settings.name.toLowerCase() ? "name" : undefined;
}

/** Asks about an entry that has something in common with this one, unless somebody has said that they're two. */
export function AskIfSame({ one, always = false }: { one: Switch; always?: boolean }) {
  const { all = [] } = useAll();
  const alike = all.filter((s) => canBeOne(one, s) && inCommon(one, s));
  const { data, isPending } = useQuery({ ...switchDecisionsQuery(useSettingsApi(), one.deviceId), enabled: alike.length > 0 });
  const apart = new Set(data?.filter((d) => d.what === "kept_apart").map((d) => d.other.id));
  const other = alike.find((s) => !apart.has(s.deviceId));
  if (other && !isPending) {
    return (
      <p>
        <Untrusted text={other.settings.name} name /> {other.outSince ? "had" : "has"} the same {inCommon(one, other)}. <Link to={samePath(one, other)}>Is it the same switch?</Link>
      </p>
    );
  }
  if (!always || !all.some((s) => canBeOne(one, s))) return null;
  return (
    <p>
      <Link to={samePath(one)}>It's the same switch as another one<span className="visually-hidden">: {visible(one.settings.name)}</span></Link>
    </p>
  );
}

interface News {
  said: ReactNode;
  undo?: string;
  /** The device in the inventory that two have become. */
  joined?: string;
  /** One that was in use, and isn't read any more. */
  stopped?: string;
}

/** Whether two entries are one switch. Only a person can tell, so it shows both and says what comes of either answer. */
export function SameSwitch() {
  const { id = "" } = useParams();
  const [search, setSearch] = useSearchParams();
  const api = useSettingsApi();
  const queries = useQueryClient();
  const { all, error } = useAll();
  const [news, setNews] = useState<News>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const one = all?.find((s) => s.id === id);
  const others = one ? all!.filter((s) => canBeOne(one, s)) : [];
  const other = others.find((s) => s.id === search.get("with"));

  async function decide(what: () => Promise<News>) {
    setBusy(true);
    setFailed("");
    try {
      setNews(await what());
      // The map, the ports and the device's page show it as well.
      await queries.invalidateQueries();
    } catch (err) {
      setFailed(explainFailure(err).message);
    } finally {
      setBusy(false);
    }
  }
  const undo = (decision: string, stopped?: string) =>
    void decide(async () => {
      await api.undoSwitchDecision(decision);
      if (!stopped) return { said: "That's undone. They're two again." };
      return { said: <>That's undone. They're two again, and <Untrusted text={stopped} name /> is <Link to={`${root}/out-of-service`}>out of service</Link> until you bring it back.</> };
    });
  const trouble = failed && (
    <p role="alert" className="form__error">
      Nothing was changed. <Untrusted text={failed} />
    </p>
  );

  return (
    <Section
      title="Is it the same switch?"
      intro={
        <>
          <p>When somebody adds a switch again, Panoptes has it twice, each time with a part of its history. If you say that they're one, the two parts come together.</p>
          <p>
            <Link to={root}>Gear in use</Link>, <Link to={`${root}/out-of-service`}>out of service</Link>
          </p>
        </>
      }
    >
      {news && <NewsLine news={news} busy={busy} undo={undo} />}
      {news?.undo ? (
        <>
          {trouble}
          {all?.filter((s) => s.deviceId === news.joined).map((s) => <Joined key={s.id} one={s} />)}
        </>
      ) : !all ? (
        error ? <Notice title="The switches couldn't be loaded"><p>{explainFailure(error).message}</p></Notice> : <p role="status">Loading the switches…</p>
      ) : !one ? (
        <Notice title="This switch isn't here any more">
          <p>Somebody has deleted it, or it's a part of another one by now.</p>
        </Notice>
      ) : (
        <>
          {others.length > 0 && (
            <div className="pair__choose"><SelectField label={`Compare ${visible(one.settings.name)} with`} name="other" value={other?.id ?? ""} onChange={(event) => setSearch({ with: event.target.value }, { replace: true })}>
              <option value="" disabled>
                Choose one
              </option>
              {others.map((s) => (
                <option key={s.id} value={s.id}>
                  {visible(s.settings.name)}, {visible(s.settings.address)}
                  {s.outSince ? ", out of service" : ""}
                </option>
              ))}
            </SelectField></div>
          )}
          {other && (
            <Compare
              key={other.id}
              one={one}
              other={other}
              busy={busy}
              yes={() =>
                void decide(async () => {
                  const { id: device, decision } = await api.joinSwitches(one.deviceId, other.deviceId);
                  return { said: <><Untrusted text={one.settings.name} name /> and <Untrusted text={other.settings.name} name /> are <Link to={`/device/${encodeURIComponent(device)}`}>one switch</Link> now, with both histories.</>, undo: decision, joined: device, stopped: stops(one, other)?.settings.name };
                })
              }
              no={() => void decide(async () => ({ said: "They're two switches. Panoptes won't ask about these two again.", undo: await api.keepSwitchesApart(one.deviceId, other.deviceId) }))}
            />
          )}
          {trouble}
          <Decided one={one} busy={busy} undo={undo} none={others.length === 0 && <Nobody one={one} />} />
        </>
      )}
    </Section>
  );
}

function Nobody({ one }: { one: Switch }) {
  return (
    <Notice title="There's nothing it could be the same as">
      <p>
        {one.deviceId === ""
          ? "It has never been read, so it has no history to bring along. If it's there twice, delete this one."
          : "Both have to be at the same site, and have been read once."}
      </p>
    </Notice>
  );
}

/** What's left of the two: one entry, with its ports. */
function Joined({ one }: { one: Switch }) {
  return (
    <section className="pair__one pair__joined" aria-label={visible(one.settings.name)}>
      <h2>
        <Untrusted text={one.settings.name} name />
      </h2>
      <div className="pair__face"><Front one={one} /></div>
      <p>
        <Link to={one.outSince ? `${root}/out-of-service` : root}>Back to the list</Link>
      </p>
    </section>
  );
}

/** The button that somebody pressed is gone, so this has the focus. */
function NewsLine({ news, busy, undo }: { news: News; busy: boolean; undo(decision: string, stopped?: string): void }) {
  const line = useRef<HTMLParagraphElement>(null);
  useEffect(() => line.current?.focus(), [news]);
  return (
    <div className="pair__news">
      <p ref={line} role="status" tabIndex={-1}>
        {news.said}
      </p>
      {news.undo && (
        <button className="button button--quiet" type="button" disabled={busy} onClick={() => undo(news.undo!, news.stopped)}>
          Undo
        </button>
      )}
    </div>
  );
}

interface CompareProps {
  one: Switch;
  other: Switch;
  busy: boolean;
  yes(): void;
  no(): void;
}

function Compare({ one, other, busy, yes, no }: CompareProps) {
  const { data, error } = useQuery(pairQuery(useSettingsApi(), one.deviceId, other.deviceId));
  const kept = goesOn(one, other);
  const stopped = stops(one, other);
  const shared = inCommon(one, other);
  return (
    <section className="pair" aria-label={`${visible(one.settings.name)} and ${visible(other.settings.name)}`}>
      <div className="pair__two">
        <Side one={one} about={data?.one} />
        <Side one={other} about={data?.other} />
      </div>
      {error && (
        <p role="alert" className="form__error">
          They can't be one switch. <Untrusted text={explainFailure(error).message} />
        </p>
      )}
      {data && (
        <>
          <div className="pair__think">
            {data.atOnce && <p className="entry__alarm">Both were seen at the same time, so they're most likely two. If you make them one, they stay one even while both answer, until you undo it.</p>}
            <p>
              <strong>Only say yes if it's the same box.</strong> {shared ? `Having the same ${shared} doesn't prove it: a replacement mostly gets that from the switch before it.` : "They have neither the address nor the name in common."} A replacement is a switch of its own.
            </p>
          </div>
          <h2>If they're one</h2>
          <ul className="pair__then">
            <li>
              They have one page, called <strong><Untrusted text={data.name} name /></strong>, with both histories: what was plugged in where, and when each port changed.
            </li>
            <li>Your notes and tags on both come together.</li>
            <li>What you've said about its ports counts for both. Where the two differ, <Untrusted text={kept.settings.name} name /> wins.</li>
            <li>
              <strong><Untrusted text={kept.settings.name} name /></strong>{" "}
              {kept.outSince ? "stays, and stays out of service. It was added first." : "goes on being read as it is, with the same address, eye and login."}{" "}
              {stopped ? (
                <>
                  It was added first. <strong><Untrusted text={stopped.settings.name} name /></strong> isn't read any more, and goes from the list.
                </>
              ) : (
                "The other entry goes from the list."
              )}
            </li>
            <li>
              You can undo it here, or later on its page, under "One device, or two?".
              {stopped && <> Then <Untrusted text={stopped.settings.name} name /> is out of service until you bring it back, which takes your password.</>}
            </li>
          </ul>
          <div className="form__buttons">
            <button className="button pair__yes" type="button" disabled={busy} onClick={yes}>
              Yes, make them one switch
            </button>
            <button className="button button--quiet pair__no" type="button" disabled={busy} onClick={no}>
              No, they're two
            </button>
          </div>
        </>
      )}
    </section>
  );
}

function Side({ one, about }: { one: Switch; about?: SwitchOutline }) {
  const { settings, outSince, poller } = one;
  return (
    <article className="pair__one">
      <h2>
        <Link to={`/device/${encodeURIComponent(one.deviceId)}`}>
          <Untrusted text={settings.name} name />
        </Link>
      </h2>
      <div className="pair__face"><Front one={one} /></div>
      <dl>
        <dt>Now</dt>
        <dd>{outSince ? <>Out of service for <Ago date={outSince} words={forHowLong(outSince)} /></> : poller ? <>In use, read by <Untrusted text={poller.name} name /></> : "In use, and nobody reads it"}</dd>
        <dt>Address</dt>
        <dd className="mono">{visible(settings.address)}</dd>
        <dt>MAC</dt>
        <dd>
          {about?.macs.length ? (
            about.macs.slice(0, mostMacs).map(({ mac, vendor }) => (
              <div key={mac}>
                <span className="mono">{mac}</span> {vendor && <Untrusted text={vendor} />}
              </div>
            ))
          ) : (
            about ? "Not known" : "…"
          )}
          {about && about.macs.length > mostMacs && <div>and {about.macs.length - mostMacs} more</div>}
        </dd>
        <dt>Seen</dt>
        <dd>{about?.firstSeen && about.lastSeen ? <>From {dayWords(about.firstSeen)} to {dayWords(about.lastSeen)}</> : about ? "Not known" : "…"}</dd>
      </dl>
    </article>
  );
}

const mostMacs = 3;

/** What somebody has said before, for whoever comes back to undo it. */
function Decided({ one, busy, undo, none }: { one: Switch; busy: boolean; undo(decision: string): void; none: ReactNode }) {
  const { data = [], isFetching } = useQuery(switchDecisionsQuery(useSettingsApi(), one.deviceId));
  if (data.length === 0) return isFetching ? null : none;
  return (
    <section className="pair__decided" aria-labelledby="pair-decided">
      <h2 id="pair-decided">What was decided about it</h2>
      <ul>
        {data.map((d) => (
          <li key={d.id}>
            <p>
              <What decision={d} /> <span className="quiet"><Untrusted text={d.by || "Somebody"} />, {dayWords(d.at)}</span>
            </p>
            {d.canUndo ? (
              <button className="button button--quiet" type="button" disabled={busy} onClick={() => undo(d.id)}>
                Undo<span className="visually-hidden">: {visible(called(d.other))}</span>
              </button>
            ) : (
              <span className="quiet">Undo the newer one first</span>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

function What({ decision: { what, other } }: { decision: Decision }) {
  const name = <Untrusted text={called(other)} name />;
  switch (what) {
    case "merged":
      return <>{name} is a part of it.</>;
    case "split_off":
      return <>{name} was split off from it.</>;
    case "split_from":
      return <>It was split off from {name}.</>;
    case "kept_apart":
      return <>It isn't the same as {name}.</>;
  }
}
