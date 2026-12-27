import { useQuery } from "@tanstack/react-query";
import { useId, useMemo, useState, type ReactNode } from "react";
import { Link, useParams } from "react-router";
import { dayWords } from "../../../parts/dates";
import { Keep, useForms, useKeptItems } from "../../../parts/Kept";
import { usePanels, type Action } from "../../../parts/Panels";
import { Section, useDone } from "../../../parts/Section";
import { counted } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { allGearQuery, gearQuery, partQuery, switchesQuery, useChange, useSettingsApi } from "../data/source";
import type { GearInShort, GearList, ManagementNetwork, Switch } from "../data/types";
import { GearBars } from "./GearBars";
import { GearStates, Sentence } from "./GearStates";
import { DeleteNetwork, EditNetwork } from "./NetworkForms";
import { canListen, inOrder, inShort, isOpen, mostOpen, namesOf, needsLook, once, withReadings } from "./networks";
import "./networks.css";

/** Whether gear is read here by itself. That's a setting of the server, and without it, gear is only listed. */
export const useReads = () => useQuery(partQuery(useSettingsApi(), "readsGear")).data === true;

export const useNetworks = () => useQuery(partQuery(useSettingsApi(), "managementNetworks")).data;

/** What the devices themselves report. The networks only know that they have a record. */
function useDevices() {
  const { data, isError } = useQuery(switchesQuery(useSettingsApi()));
  return { devices: useMemo(() => data && new Map(data.map((s) => [s.id, s])), [data]), isError };
}

/** Those that the list of a network has, by their record. Not of one that's left alone, which has no list. Undefined until that's known. */
export function useInNetworks(): Set<string> | undefined {
  const networks = useNetworks();
  const { data, isError } = useQuery(allGearQuery(useSettingsApi()));
  return useMemo(() => {
    if (!networks || (!data && !isError)) return undefined;
    return new Set(networks.flatMap((n) => (n.leftAloneAt ? [] : (data?.[n.id]?.all ?? []))).flatMap((g) => (g.state !== "away" && g.record ? [g.record.id] : [])));
  }, [networks, data, isError]);
}

/** All of them. A few are open, and of many, each is a line that opens. added are those that somebody has just saved, which come first. */
export function Networks({ added = [] }: { added?: string[] }) {
  const api = useSettingsApi();
  const networks = useQuery(partQuery(api, "managementNetworks"));
  const glance = useQuery(allGearQuery(api));
  const { devices, isError } = useDevices();
  const [forms, onForms] = useForms();
  if (!networks.data) return networks.isError ? <p role="alert">The list of networks couldn't be loaded.</p> : null;
  if (networks.data.length === 0 && forms === 0) return null;
  const all = networks.data.map((one) => {
    const known = glance.data?.[one.id];
    return { one, list: known && devices && withReadings(known, devices) };
  });
  const active = all.filter(({ one }) => !one.leftAloneAt);
  const known = active.flatMap(({ list }) => list ?? []);
  const failed = networks.isError || glance.isError || isError;
  const isNew = ({ one }: { one: ManagementNetwork }) => added.includes(one.id);
  const ordered = inOrder(all);
  const shown = [...ordered.filter(isNew), ...ordered.filter((x) => !isNew(x))];
  const spaces = new Set(all.map(({ one }) => one.space.id)).size > 1;
  const folded = all.length > mostOpen;
  return (
    <section className="nets" aria-label="Networks">
      <h2 className="nets__total loud">
        {active.length === 0 ? "Left alone" : known.length > 0 ? inShort(once(known.flatMap((list) => list.all))) : failed ? "The readings couldn't be loaded" : "Loading readings…"}
        {folded && <>{" "}<span className="nets__in">in {counted(all.length, "network")}</span></>}
      </h2>
      {failed && known.length > 0 && <p role="alert">This may be out of date, because the last refresh failed.</p>}
      <Keep onForms={onForms} gone={false}>
        <List>
          {shown.map((x) => (
            <li key={x.one.id}>
              <Net one={x.one} glance={x.list} devices={devices} folded={folded} startOpen={isNew(x)} spaces={spaces} />
            </li>
          ))}
        </List>
      </Keep>
    </section>
  );
}

/** One that somebody else deletes stays for as long as there's a form open in it. */
const List = ({ children }: { children: ReactNode }) => <ul className="nets__list">{useKeptItems(children)}</ul>;

const Name = ({ one, spaces }: { one: ManagementNetwork; spaces: boolean }) => (
  <>
    <span className="mono">{visible(one.settings.cidr)}</span>
    {spaces && <small> in <Untrusted text={one.space.name} name /></small>}
  </>
);

interface NetProps {
  one: ManagementNetwork;
  /** What's known of there without its list. */
  glance?: GearInShort;
  devices?: Map<string, Switch>;
  /** It's a line that opens. */
  folded?: boolean;
  startOpen?: boolean;
  spaces?: boolean;
  Heading?: "h2" | "h3";
}

/** A network. Its list is only loaded once it's open. Whatever somebody has open in there stays, also if a sixth network makes a line of it. */
function Net({ one, glance, devices, folded = false, startOpen = false, spaces = false, Heading = "h3" }: NetProps) {
  const [open, setOpen] = useState(!folded || startOpen);
  const shown = open || !folded;
  const id = useId();
  const { data, isError } = useQuery({ ...gearQuery(useSettingsApi(), one.id), enabled: shown && !one.leftAloneAt });
  const list = useMemo(() => data && devices && withReadings(data, devices), [data, devices]);
  const all = (list ?? glance)?.all;
  const alone = one.leftAloneAt !== undefined;
  const name = <Name one={one} spaces={spaces} />;
  const bars = <GearBars cidr={one.settings.cidr} all={all ?? []} was={alone} />;
  return (
    <article className={folded ? "net net--line" : "net"}>
      {folded ? (
        <button className="net__line" type="button" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
          <span className="net__name">{name}</span>
          {bars}
          <span className={!alone && all?.some(needsLook) ? "net__short net__short--look" : "net__short"}>{alone ? "Left alone" : all ? inShort(all) : "Loading…"}</span>
        </button>
      ) : (
        <>
          <Heading className="net__name">{name}</Heading>
          {bars}
        </>
      )}
      {shown && (
        <div id={id} className="net__about">
          {isError && !alone && <p role="alert">Couldn't {data ? "refresh" : "load"} the readings for {visible(one.settings.cidr)}.</p>}
          <About one={one} list={list} devices={devices} />
        </div>
      )}
    </article>
  );
}

/** Why Panoptes looks there, what can be done about that, and what it has found. */
function About({ one, list, devices }: { one: ManagementNetwork; list?: GearList; devices?: Map<string, Switch> }) {
  const alone = useChange((api, on: boolean) => api.leaveNetworkAlone(one.id, on));
  const done = useDone();
  const reads = useReads();
  const { cidr } = one.settings;
  const actions: Action[] = [];
  // Somebody else can leave it alone while it's being edited, or while something is typed in its list.
  const [edits, onEdits] = useForms();
  const [inList, onInList] = useForms();
  const canResume = reads && one.settings.loginIds.length > 0 && one.settings.eyeIds.length > 0;
  if (one.leftAloneAt ? canResume : one.goesOn || one.since || canResume) {
    actions.push(one.leftAloneAt || (!one.goesOn && !one.since)
      ? { name: one.leftAloneAt ? "Look for gear here again" : "Look for gear here", run: async () => { await alone(false); done(`Panoptes looks for gear in ${cidr}.`); } }
      : { name: "Leave this network alone", run: async () => { await alone(true); done(`${cidr} is left alone from now on.`); } });
  }
  if (one.because.length === 0 || edits > 0) {
    if (!one.leftAloneAt || edits > 0) actions.push({ name: "Edit", panel: (close) => <EditNetwork one={one} close={close} /> });
    actions.push({ name: "Delete", panel: (close) => <DeleteNetwork one={one} close={close} /> });
  }
  const { buttons, panel } = usePanels(actions, cidr, null, "word");
  return (
    <>
      <Why one={one} list={list} />
      <div className="net__do">{buttons}</div>
      <Keep onForms={onEdits} gone={false}>{panel}</Keep>
      {list?.all.length === 0 && !one.leftAloneAt && <p>Nothing found yet.</p>}
      {list && (!one.leftAloneAt || inList > 0) && <Keep onForms={onInList} gone={false}><GearStates network={one} data={list} devices={devices} /></Keep>}
    </>
  );
}

function Why({ one, list }: { one: ManagementNetwork; list?: GearList }) {
  const logins = useQuery(partQuery(useSettingsApi(), "logins")).data?.all ?? [];
  const reads = useReads();
  if (one.leftAloneAt) return <p>Left alone since {dayWords(one.leftAloneAt)}.</p>;
  if (one.settings.loginIds.length === 0 || one.settings.eyeIds.length === 0) return <p>Reading is stopped. Edit the network to choose a login and an eye.</p>;
  const open = logins.some((l) => one.settings.loginIds.includes(l.id) && isOpen(l));
  const short = list?.shortLogins ?? [];
  const reason: ReactNode = one.because.length > 0 ? <>, because you added <Untrusted text={namesOf(one.because.map((d) => d.name))} name /></> : <>, with the login <Untrusted text={namesOf(one.logins.map((l) => l.name))} name /></>;
  if (reads && one.outdated) return <p>Nothing new is read here: its {one.outdated === "login" ? "login has changed" : "eye is another one"} since the backup.</p>;
  if (reads && one.goesOn && !one.since) return <p>After a restore, Panoptes waits an hour before looking for new gear here again.</p>;
  if (list?.stopped) return <p><Sentence text={list.cannotRead} /></p>;
  if (!reads || !one.since) return <p>{reads ? "Nothing new is read here yet." : <>Gear here takes the login <Untrusted text={namesOf(one.logins.map((l) => l.name))} name />.</>}{open && ` ${canListen}`}</p>;
  return (
    <p>
      Panoptes has looked for {one.because.length > 0 ? "more gear" : "gear"} here{one.since && <> since {dayWords(one.since)}</>}
      {reason}.{open && ` ${canListen}`}
      {short.length > 0 && <> The passphrase of <Untrusted text={namesOf(short.map((l) => l.name))} name /> is short enough to be guessed, so use 16 characters or more.</>}
    </p>
  );
}

/** One of them on a page of its own, which alerts lead to. */
export function OneNetwork() {
  const { id = "" } = useParams();
  const networks = useNetworks();
  const { devices } = useDevices();
  const one = networks?.find((n) => n.id === id);
  return (
    <Section title={one ? `Gear in ${one.settings.cidr}` : "Network gear"} intro={<p><Link to="/settings/switches">All network gear</Link></p>}>
      {!networks ? (
        <p role="status">Loading the network…</p>
      ) : one ? (
        <Net one={one} devices={devices} Heading="h2" />
      ) : (
        <Notice title="This network isn't here any more">
          <p>What was read there has kept its history.</p>
        </Notice>
      )}
    </Section>
  );
}
