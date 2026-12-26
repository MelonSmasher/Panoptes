import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { CheckField, NewSecretField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { usePanels } from "../../../parts/Panels";
import { capital, counted, list } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { gearQuery, useChange, useSettingsApi } from "../data/source";
import type { Gear, GearChoice, GearList, GearMark, ManagementNetwork, Named } from "../data/types";
import { v2cCandidates, V2cPress } from "./V2cPress";

const markWords: Record<GearMark, string> = {
  lldp: "it says so over LLDP",
  cdp: "it says so over CDP",
  edp: "it says so over EDP",
  classified: "it behaves like one",
  chosen: "somebody has said so",
  mac_maker: "its maker also makes network gear",
  engine_maker: "its SNMPv3 answer names such a maker",
  in_network: "it's in this network, and nothing says what it is",
};

export const calledGear = (g: Gear) => g.name || g.addresses[0]!;

/** The server's words don't end with a period, and can have a name from the network in them. */
export const Sentence = ({ text }: { text: string }) => text && <Untrusted text={`${capital(text)}.`} />;

/** What the list is about. Those that were tried already have a button of their own among the others. */
const offered = (g: Gear) => g.state === "waits" || g.state === "left" || g.state === "alone" || g.state === "known" || neverTried(g);

/** What somebody has set up by hand has a place of its own on the page, also while its login isn't sent. */
const setUp = (g: Gear) => g.handOverKey !== "" || g.handOverProblem !== "";

/** Something was tried on it, and came to nothing. */
const didntWork = (g: Gear) => g.key !== "" && !neverTried(g) && (g.state === "refused" || g.state === "unreachable" || g.state === "unclear");

/**
 * What somebody chooses among. A first press says something about each that could be read. It can come after others, once the
 * network was changed, so what didn't work then has to be on the page: nobody leaves out what they haven't seen.
 */
const toChoose = ({ all, goesOn }: GearList) => all.filter((g) => (offered(g) && !setUp(g)) || (goesOn.since === undefined && didntWork(g)));

/** It hasn't answered when it was asked whether it takes SNMPv3. So no login went there, and nothing has failed. */
export const neverTried = (g: Gear) => g.state === "unreachable" && g.triedAt === undefined && g.record === undefined;

/** Those that somebody has set by hand, and that the network could look after. */
export const byHand = ({ all, canRead }: GearList) => (canRead ? all.filter((g) => g.handOverKey !== "") : []);

/** What somebody has read before they press. If somebody else leaves one out meanwhile, that isn't the same list any more. */
const keys = (found: GearList) => {
  const v2c = new Set<Gear>(v2cCandidates(found));
  const about = (g: Gear) => (v2c.has(g) ? `${g.v2c!.address} ${g.v2c!.mac} ${g.state}` : `${g.key || g.addresses[0]!} ${g.state}`);
  return [found.revision, found.goesOn.since?.getTime(), ...[...new Set([...toChoose(found), ...v2c])].map(about).toSorted(), ...byHand(found).map((g) => g.handOverKey).toSorted()].join(" ");
};

/** Whether there's something that a press for SNMPv3 is about. The first one is, even if nothing was found yet. */
const forV3 = (found: GearList) => found.canRead && (found.goesOn.since === undefined || byHand(found).length > 0 || found.all.some((g) => g.key !== "" && (g.state === "waits" || g.state === "left" || g.state === "alone")));

/** Whether anything can be chosen here at all. */
export const canChoose = (found: GearList) => found.canRead || v2cCandidates(found).length > 0;

/**
 * Which devices get the login. What's sent is what was on the page: a device that turns up while somebody reads the list
 * isn't slipped in, and neither is one that has changed. SNMPv2c is a press of its own, because it's another decision.
 */
export function Press({ network, done }: { network: ManagementNetwork; done(): void }) {
  const { data, error, refetch } = useQuery(gearQuery(useSettingsApi(), network.id));
  const [shown, setShown] = useState<GearList>();
  const [finished, setFinished] = useState<("v3" | "v2c")[]>([]);
  // Whoever has pressed has changed the list, so that's no news while they read what came of it.
  const [pressed, setPressed] = useState(false);
  if (!data) return error ? <ErrorNotice error={error} onRetry={() => void refetch()} /> : <p role="status">Loading what was found…</p>;
  // The first answer stays until somebody asks for the newer one.
  if (!shown) setShown(data);
  const found = shown ?? data;
  const fresh = [...new Set([...toChoose(data), ...v2cCandidates(data)])].filter((g) => !found.all.some((s) => s.addresses[0] === g.addresses[0])).length;
  const newer = !pressed && keys(data) !== keys(found) && (
    <div className="press__newer" role="status">
      <p>{fresh > 0 ? `${counted(fresh, "more device")} turned up since you opened this.` : "Something has changed since you opened this."} What you've ticked or unticked stays so, except on a device that has changed.</p>
      <button className="word" type="button" onClick={() => setShown(data)}>
        Show the list as it is now
      </button>
    </div>
  );
  const [v3, v2c] = [!finished.includes("v3") && forV3(found), !finished.includes("v2c") && v2cCandidates(found).length > 0];
  // Somebody has just added a community string, or something has fallen silent. Nothing gets into a list that somebody is reading.
  const more = v2c || pressed || finished.includes("v2c") ? 0 : v2cCandidates(data).length;
  const finish = (one: "v3" | "v2c", other: boolean) => {
    if (!other) return done();
    // The other one stays, about what's there by now.
    setFinished([...finished, one]);
    setPressed(false);
    setShown(undefined);
  };
  return (
    <div className="press__both">
      {found.seesLittle && (
        <p className="press__little">
          <strong className="entry__alarm">Something may be missing here.</strong> <Sentence text={found.seesLittle} />
        </p>
      )}
      {(v3 || !v2c) && <Chooser network={network} found={found} newer={newer} renew={() => { setPressed(false); setShown(data); }} pressing={setPressed} done={() => finish("v3", v2c)} />}
      {v2c ? <V2cPress network={network} found={found} newer={!v3 && newer} pressing={setPressed} done={() => finish("v2c", v3)} /> : <OnlyV2c network={network} found={found} />}
      {more > 0 && (
        <section className="press__old" aria-labelledby="press-more">
          <h3 id="press-more">{more === 1 ? "One device can be read over SNMPv2c" : `${more.toLocaleString("en")} devices can be read over SNMPv2c`}</h3>
          <p>The list above is from before that. What you've ticked or unticked stays so.</p>
          <div>
            <button className="button" type="button" onClick={() => setShown(data)}>
              {more === 1 ? "Look at it" : "Choose which to read"}
            </button>
          </div>
        </section>
      )}
    </div>
  );
}

/** Many can't do better than SNMPv2c. Without a login for that, there'd be nothing to do about them here. */
function OnlyV2c({ network, found }: { network: ManagementNetwork; found: GearList }) {
  // Access points that a controller manages don't take one either. It's only for them if there's nothing else that it could be for.
  const silent = found.all.filter(neverTried).length || found.all.filter((g) => g.state === "known").length;
  const { buttons, panel } = usePanels([{ name: "Add a community string", panel: (close) => <AddString network={network} close={close} /> }], "", null, "button");
  if (silent === 0 || network.logins.length > found.goesOn.logins.length) return null;
  return (
    <section className="press__old" aria-labelledby="press-old">
      <h3 id="press-old">{silent === 1 ? "One hasn't answered" : `${silent} haven't answered`} over SNMPv3</h3>
      <p>Maybe SNMP is off there. But if {silent === 1 ? "it's older and only takes" : "they're older and only take"} SNMPv2c, give this network the community string, and choose here which of them get it.</p>
      <div>{buttons}</div>
      {panel}
    </section>
  );
}

function AddString({ network, close }: { network: ManagementNetwork; close: () => void }) {
  const createLogin = useChange((api, name: string, community: string) => api.createLogin(name, { version: "v2c", community, byVrf: {} }));
  const update = useChange((api, loginId: string) => api.updateManagementNetwork(network.id, { ...network.settings, loginIds: [...network.settings.loginIds, loginId] }));
  return (
    <Form
      action="Add the community string"
      busyAction="Adding it…"
      onCancel={close}
      submit={async (field) => {
        await update((await createLogin(field("name").trim(), field("community"))).id);
        close();
      }}
    >
      <TextField label="What to call it here" name="name" placeholder="Older switches" maxLength={100} autoFocus required />
      <NewSecretField label="Community string" name="community" hint="One that can only read. Nobody gets it before you've chosen them." required />
    </Form>
  );
}

interface ChooserProps {
  network: ManagementNetwork;
  found: GearList;
  /** Says that there's a newer list, if there is one. */
  newer: ReactNode;
  renew(): void;
  /** Says whether it was pressed, before the list changes because of it. */
  pressing(pressed: boolean): void;
  done(): void;
}

/** What the button does: reads some, looks after some that are read already, or both. */
function whatHappens(read: number, handOver: number): string {
  const these = (n: number, words = ["this one", "these"]) => (n === 1 ? words[0] : `${words[1]} ${n}`);
  if (read === 0) return handOver === 0 ? "" : `Let Panoptes look after ${these(handOver)}`;
  return handOver === 0 ? `Read ${these(read)}` : `Read ${these(read)}, and look after ${these(handOver, ["the other one", "the other"])}`;
}

/** With more than these, the button stays in view, and what it starts comes before the list. */
export const longList = 12;

/** What somebody has said about one, and what it was like then. */
interface Said {
  on: boolean;
  key: string;
  state: Gear["state"];
}

function Chooser({ network, found, newer, renew, pressing, done }: ChooserProps) {
  const queries = useQueryClient();
  const read = useChange((api, choices: GearChoice[], accepted: boolean, handOver: string[]) => api.readGear(network.id, found.revision, choices, [], accepted, handOver));
  // What an encrypted login didn't work on can have another try with one, and be read over SNMPv2c below.
  const v2c = new Set<Gear>(v2cCandidates(found));
  const all = toChoose(found).filter((g) => !v2c.has(g) || didntWork(g));
  const free = all.filter((g) => g.key !== "" && (g.group === "sure" || g.group === "maybe"));
  // Somebody has excluded one of its addresses, and so the whole device. Whoever ticks it takes that back for reading it.
  const excluded = free.filter((g) => g.state === "alone");
  const failed = free.filter(didntWork);
  const others = free.filter((g) => !excluded.includes(g) && !failed.includes(g));
  const sure = others.filter((g) => g.group === "sure");
  const perhaps = others.filter((g) => g.group === "maybe");
  const notNow = all.filter((g) => !free.includes(g));
  const own = byHand(found);
  const cannot = found.all.filter((g) => g.handOverProblem !== "");
  // Both are remembered by device, so they're still there in a newer list.
  const [stay, setStay] = useState(new Set<string>());
  const handing = own.filter((g) => !stay.has(g.record!.id));
  const h = handing.length;
  const [said, setSaid] = useState(new Map<string, Said>());
  const isTicked = (g: Gear) => {
    const about = said.get(g.addresses[0]!);
    if (!about) return g.ticked;
    // A tick is for what was seen. Unticking one holds whatever becomes of it.
    return about.on ? (about.key === g.key && about.state === g.state) || g.ticked : false;
  };
  const put = (which: Gear[], on: boolean) => setSaid(new Map([...said, ...which.map((g) => [g.addresses[0]!, { on, key: g.key, state: g.state }] as const)]));
  const [changed, setChanged] = useState<Gear[]>([]);
  const first = found.goesOn.since === undefined;
  const n = free.filter(isTicked).length;
  // The first time, everything that was shown and not ticked stays out. Later, whoever was left out before stays so anyway.
  const choices = free
    .map((g) => ({ key: g.key, read: isTicked(g), was: g.state }))
    .filter((c) => first || c.read || c.was === "waits")
    .map(({ key, read }) => ({ key, read }));

  const out = choices.filter((c) => !c.read).length;
  const nothing = first ? (free.length > 0 ? "Read none of these, only new gear" : "Read only new gear") : out === 0 ? "Tick those that should be read" : out === 1 ? "Leave this one out" : `Leave these ${out} out`;
  const action = whatHappens(n, h) || nothing;
  const long = all.length + own.length > longList;

  // Whoever presses has to have come by this first, so it's above the button wherever that is.
  const starts = (
    <Starts>
      {(n > 0 || h > 0) && (
        <li>
          Each one that you've ticked is tried with <InOrder of={found.goesOn.logins} />, encrypted, from <Untrusted text={oneOf(found.goesOn.eyes)} name />.
        </li>
      )}
      <li>
        <strong>What's there and hasn't answered yet is read by itself as soon as it does</strong>, if it says for sure what it is{notNow.length > 0 && ". That can be some of those under \"Can't be read now\", too"}. So is gear that turns up later in <span className="mono">{visible(network.settings.cidr)}</span>.
      </li>
      <li>What only says that it's a switch counts as well: it gets a question that's signed with the login, from which a short passphrase could be guessed.</li>
      <li>What moves to another address there is followed, or you're asked.</li>
      {free.length > 0 && <li>What was found and isn't ticked stays out until you tick it.</li>}
      <li>{toStop}</li>
    </Starts>
  );
  const short = <ShortLogins key={found.shortLogins.map((l) => l.id).join()} of={found.shortLogins} />;

  if (changed.length > 0) {
    const one = changed.length === 1;
    return (
      <div className="stack">
        <p role="status">
          <strong>
            <Untrusted text={list(changed.map(calledGear))} name /> {one ? "isn't as it was" : "aren't as they were"} in the list any more, so {one ? "it isn't" : "they aren't"} read.
          </strong>{" "}
          Everything else that you ticked is.
        </p>
        <div className="form__buttons">
          <button className="button" type="button" autoFocus onClick={() => { setChanged([]); renew(); }}>
            Look at the list again
          </button>
          <button className="button button--quiet" type="button" onClick={done}>
            Leave {one ? "it" : "them"} for now
          </button>
        </div>
      </div>
    );
  }
  return (
    <div className={long ? "press press--long" : "press"}>
      <p className="press__count loud">
        {free.length === 1 ? "This one was found" : free.length > 1 ? `These ${free.length} were found` : own.length > 0 ? `Let Panoptes look after ${own.length === 1 ? "this one" : `these ${own.length}`}` : first ? "Nothing was found yet" : "There's nothing to choose"}
      </p>
      {free.length === 0 && own.length === 0 && <p>The eye asks every address, and that takes a few minutes. In a large network, that can take half an hour. What announces itself over LLDP, CDP or EDP shows up here as well.</p>}
      {newer}
      {long && starts}
      <Form
        action={action}
        busyAction="Telling the eye…"
        disabled={!first && choices.length === 0 && h === 0}
        onCancel={first ? undefined : done}
        submit={async (field) => {
          pressing(true);
          try {
            const answer = await read(choices, field("short") !== "", handing.map((g) => g.handOverKey));
            if (answer.changed.length > 0) setChanged(answer.changed);
            else done();
          } catch (err) {
            pressing(false);
            // If somebody has changed the network, there's a newer list to look at.
            void queries.invalidateQueries({ queryKey: ["settings", "gear", network.id] });
            throw err;
          }
        }}
      >
        {long && short}
        {own.length > 0 && <SetByHand of={own} stay={stay} setStay={setStay} found={found} alone={free.length === 0} />}
        {cannot.length > 0 && (
          <section className="press__group" aria-label="Set up by hand, and stays so">
            <h3>Set up by hand, and {cannot.length === 1 ? "stays" : "stay"} so, {cannot.length}</h3>
            <ul className="press__list press__list--fixed">
              {cannot.map((g) => (
                <li key={g.addresses[0]}>
                  <Row one={{ ...g, why: g.handOverProblem, help: "", state: "alone" }} />
                </li>
              ))}
            </ul>
          </section>
        )}
        <Group title="Switches, routers and access points" of={sure} isTicked={isTicked} put={put} />
        <Group title="Might be" hint="Nothing says for sure that these are network gear. Cameras and printers can have the same makers. Tick those that you know." of={perhaps} isTicked={isTicked} put={put} />
        <Group title="Didn't work before" of={failed} isTicked={isTicked} put={put} />
        <Group title="Excluded" of={excluded} isTicked={isTicked} put={put} />
        {notNow.length > 0 && (
          <section className="press__group" aria-label="Can't be read now">
            <h3>Can't be read now, {notNow.length}</h3>
            <ul className="press__list press__list--fixed">
              {notNow.map((g) => (
                <li key={g.addresses[0]}>
                  <Row one={g} />
                </li>
              ))}
            </ul>
          </section>
        )}
        <DontFit n={found.more} />
        {!long && starts}
        {!long && short}
      </Form>
    </div>
  );
}

export const toStop = "To stop reading one, take it out of service on the page of the network gear.";

/** What the press sets going, besides what's in the list. */
export const Starts = ({ children }: { children: ReactNode }) => (
  <section className="press__then" aria-label="What this starts">
    <h3>What this starts</h3>
    <ul>{children}</ul>
  </section>
);

/** The logins that are tried on one device, in the order in which that happens. */
export const InOrder = ({ of }: { of: Named[] }) => (
  <>
    the {of.length > 1 ? "logins" : "login"} <Untrusted text={of.map((l) => l.name).join(", then ")} name />
    {of.length > 1 && ", until one works"}
  </>
);

/** Any of the eyes of a network can be the one that sends it. */
export const oneOf = (all: Named[]) => (all.length > 1 ? `${all.slice(0, -1).map((n) => n.name).join(", ")} or ${all.at(-1)!.name}` : (all[0]?.name ?? ""));

export const DontFit = ({ n }: { n: number }) => n > 0 && <p>{n} more {n === 1 ? "doesn't" : "don't"} fit in this list. Add smaller networks to see {n === 1 ? "it" : "them"}.</p>;

/** Somebody has to know that before such a login goes out. The server asks for it as well. */
export function ShortLogins({ of }: { of: Named[] }) {
  if (of.length === 0) return null;
  const one = of.length === 1;
  return (
    <div className="press__short">
      <p>
        <strong>
          The login <Untrusted text={list(of.map((l) => l.name))} name /> {one ? "has a passphrase" : "have passphrases"} under 16 characters.
        </strong>{" "}
        A device that only acts like a switch gets a message signed with it, and can try words on it for as long as it likes. A longer one, made up by Panoptes, can't be guessed.
      </p>
      <CheckField label="I know that a passphrase under 16 characters can be guessed" name="short" required />
    </div>
  );
}

interface SetByHandProps {
  of: Gear[];
  /** The records of those that go on as they are. */
  stay: Set<string>;
  setStay(records: Set<string>): void;
  found: GearList;
  /** There's nothing else in the list, so its heading is above already. */
  alone: boolean;
}

/** Whoever has set up each switch by hand gets here first. Nothing can go wrong with it, and it says so. */
function SetByHand({ of, stay, setStay, found: { goesOn }, alone }: SetByHandProps) {
  const one = of.length === 1;
  return (
    <fieldset className="press__group press__own">
      <legend className={alone ? "visually-hidden" : undefined}>
        Let Panoptes look after {one ? "this one" : `these ${of.length}`}
      </legend>
      <p>
        You've set {one ? "it" : "them"} up by hand, and {one ? "it's" : "they're"} read already. If Panoptes looks after {one ? "it" : "them"}, it follows {one ? "it" : "them"} to a new address in this network, or asks you if it isn't sure. {one ? "Its history stays" : "Their histories stay"}.
      </p>
      <p>
        <strong>Reading doesn't stop for it.</strong> {one ? "It" : "Each"} goes on with the login that it has. {goesOn.logins.length > 1 ? "That one is tried first if the network takes it, and then" : "Meanwhile, it's tried with"} <InOrder of={goesOn.logins} />. If {goesOn.logins.length > 1 ? "none does" : "that's refused"}, nothing changes, and the list says so.
      </p>
      <ul className={listClass(of.length)}>
        {of.map((g) => (
          <li key={g.record!.id}>
            <label>
              <input
                type="checkbox"
                checked={!stay.has(g.record!.id)}
                onChange={(event) => {
                  const next = new Set(stay);
                  if (event.target.checked) next.delete(g.record!.id);
                  else next.add(g.record!.id);
                  setStay(next);
                }}
              />
              <span className="press-line">
                <span className="press-line__name"><Untrusted text={calledGear(g)} name={g.name !== ""} /></span>
                <span className="press-line__at mono">{visible(list(g.addresses))}</span>
                <span className="press-line__what">{capital(g.kind)}</span>
              </span>
            </label>
          </li>
        ))}
      </ul>
    </fieldset>
  );
}

/** A long list has a line for each. */
export const listClass = (n: number) => (n > longList ? "press__list press__list--dense" : "press__list");

interface GroupProps {
  title: string;
  hint?: string;
  of: Gear[];
  isTicked(one: Gear): boolean;
  put(which: Gear[], on: boolean): void;
}

function Group({ title, hint, of, isTicked, put }: GroupProps) {
  if (of.length === 0) return null;
  const all = of.every(isTicked);
  return (
    <fieldset className="press__group">
      <legend>
        {title}, {of.length}
      </legend>
      {hint && <p>{hint}</p>}
      <ul className={listClass(of.length)}>
        {of.map((g) => (
          <li key={g.key}>
            <label>
              <input type="checkbox" checked={isTicked(g)} onChange={(event) => put([g], event.target.checked)} />
              <Row one={g} />
            </label>
          </li>
        ))}
      </ul>
      {of.length > 1 && (
        <button className="word press__all" type="button" onClick={() => put(of, !all)}>
          {all ? "Untick all" : "Tick all"} {of.length} <span className="visually-hidden">under {title}</span>
        </button>
      )}
    </fieldset>
  );
}

function Row({ one }: { one: Gear }) {
  const { name, addresses, kind, maker, mac, state, marks, group, why, help } = one;
  return (
    <span className="press-line">
      <span className="press-line__name"><Untrusted text={calledGear(one)} name={name !== ""} /></span>
      <span className="press-line__at mono">
        {name && <span>{visible(list(addresses))}</span>}
        {mac && <span>{visible(mac)}</span>}
      </span>
      <span className="press-line__what">
        {kind && `${capital(kind)}, `}
        <Untrusted text={maker || "maker not known"} />
      </span>
      <span className="press-line__why">
        {marks.length > 0 && (why === "" || group === "sure") && state !== "alone" && `${capital(list(marks.map((m) => markWords[m])))}. `}
        <Sentence text={why} /> <Sentence text={help} />
        {one.v2c?.cannot && state !== "waits" && <> Over SNMPv2c, it can't be read either: <Untrusted text={`${one.v2c.cannot}.`} /></>}
        {state === "left" && why === "" && "You left it out before."}
      </span>
    </span>
  );
}
