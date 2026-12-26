import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { momentWords } from "../../../parts/dates";
import { Form } from "../../../parts/Form";
import { usePanels, type Action } from "../../../parts/Panels";
import { Mistake } from "../../../parts/useSubmit";
import { capital, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { gearQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Gear, GearList, GearState, ManagementNetwork, Named } from "../data/types";
import { Places } from "./Places";
import { byHand, calledGear, canChoose, DontFit, neverTried, Sentence, ShortLogins } from "./Press";
import { AddSwitch, blank } from "./SwitchForm";
import { v2cCandidates } from "./V2cPress";
import "./managed.css";

/** What somebody can do something about comes first, and what's done last. */
const groups: { state: GearState | "excluded"; title: (n: number) => string; about?: string; alarm?: boolean; folded?: boolean }[] = [
  { state: "refused", title: (n) => `${n} refused the login`, alarm: true },
  { state: "unreachable", title: (n) => `${n} ${n === 1 ? "doesn't" : "don't"} answer`, alarm: true },
  { state: "unclear", title: (n) => `${n} may be known already` },
  { state: "trying", title: (n) => `${n} ${n === 1 ? "is" : "are"} being tried` },
  { state: "waits", title: (n) => `${n} ${n === 1 ? "isn't" : "aren't"} read yet` }, // some wait for a person, and some for their turn: each says so
  { state: "alone", title: (n) => `${n} can't be read now` },
  { state: "excluded", title: (n) => `${n} excluded` },
  { state: "known", title: (n) => `${n} known, and not read`, about: "Access points with a controller usually don't answer over SNMP." },
  { state: "read", title: (n) => `${n} ${n === 1 ? "is" : "are"} read`, folded: true },
  { state: "left", title: (n) => `${n} left out`, folded: true },
  { state: "away", title: (n) => `${n} out of service`, folded: true },
];

/** Whether gear is read here at all. As long as that isn't known, nothing is promised. */
export const useReadsGear = () => useQuery(partQuery(useSettingsApi(), "readsGear")).data === true;

/** Besides once a day. It's only so where gear is read. */
export const askedSooner = "Devices that are new or come back, and switches that haven't been read for an hour, are asked sooner: at most six more times a day by each eye.";

/** What hasn't answered over SNMPv3 hasn't failed. If it could be read over SNMPv2c, it waits for somebody to say so. */
function groupOf(g: Gear, v2c: Set<Gear>): GearState | "excluded" {
  if (!neverTried(g) && g.state !== "alone") return g.state;
  if (v2c.has(g)) return "waits";
  // One that somebody could have read all the same is left alone because of an exclusion.
  return g.state === "alone" && g.key !== "" ? "excluded" : "alone";
}

/** Of what's done, more than these are folded away. */
const mostShown = 6;

/** The same for what waits, if some of it can only be read over SNMPv2c: that can be a hundred, and they're chosen elsewhere. */
const mostWaiting = 12;

interface Props {
  network: ManagementNetwork;
  /** Opens the list where they're chosen. */
  choose(): void;
  Heading?: "h3" | "h4";
}

/** How each device of a network does, and what helps. */
export function GearStates({ network, choose, Heading = "h3" }: Props) {
  const { data } = useQuery(gearQuery(useSettingsApi(), network.id));
  if (!data) return null;
  const v2c = new Set<Gear>(v2cCandidates(data));
  const own = byHand(data).length;
  return (
    <div className="gear">
      {/* On the page with everything, that's offered on top. */}
      {own > 0 && Heading === "h3" && (
        <section className="gear__paused" aria-label="Set up by hand">
          <p>
            <strong>{own === 1 ? "One is" : `${own} are`} set up by hand.</strong> Panoptes can look after {own === 1 ? "it" : "them"} like after the others here. Reading doesn't stop for it.
          </p>
          <button className="button" type="button" onClick={choose}>
            Let Panoptes look after {own === 1 ? "it" : `these ${own}`}
          </button>
        </section>
      )}
      {!data.canRead && data.cannotRead && <p><Sentence text={data.cannotRead} /></p>}
      {data.seesLittle && <p><Sentence text={data.seesLittle} /></p>}
      {data.paused.map((paused) => (
        <Paused key={paused.login.id} network={network} data={data} paused={paused} />
      ))}
      {data.all.length === 0 && (
        <p>Panoptes doesn't know of a switch, router or access point there yet. It lists one as soon as it announces itself over LLDP, CDP or EDP, or looks like one. If you know one, <Link to="/settings/switches/add">add a single one</Link>.</p>
      )}
      {groups.map(({ state, title, about, alarm, folded }) => {
        const some = data.all.filter((g) => groupOf(g, v2c) === state);
        if (some.length === 0) return null;
        const choice = (state === "waits" ? canChoose(data) : some.some((g) => v2c.has(g))) && (
          <button className="word" type="button" onClick={choose}>
            Choose which to read
          </button>
        );
        const rows = (
          <ul className="gear__list">
            {some.map((g) => (
              <StateRow key={g.addresses[0]} one={about ? { ...g, why: "", help: "" } : g} network={network} data={data} />
            ))}
          </ul>
        );
        if (some.length > (folded ? mostShown : state === "waits" && v2c.size > 0 ? mostWaiting : Infinity)) {
          const all = (
            <details key={state} className="more">
              <summary>{title(some.length)}</summary>
              {rows}
            </details>
          );
          return choice ? <div key={state} className="gear__head">{all}{choice}</div> : all;
        }
        return (
          <section key={state} aria-label={title(some.length)}>
            <div className="gear__head">
              <Heading className={alarm ? "gear__title entry__alarm" : "gear__title"}>{title(some.length)}</Heading>
              {choice}
            </div>
            {about && <p className="gear__about">{about}</p>}
            {about && some.length > mostShown ? (
              <details className="more">
                <summary>Show all {some.length.toLocaleString("en")}</summary>
                {rows}
              </details>
            ) : (
              rows
            )}
          </section>
        );
      })}
      <DontFit n={data.more} />
    </div>
  );
}

function Paused({ network, data, paused: { login, until, refusedBy } }: { network: ManagementNetwork; data: GearList; paused: GearList["paused"][number] }) {
  const again = useChange((api, accepted: boolean) => api.readGear(network.id, data.revision, [], [login.id], accepted, []));
  const { buttons, panel } = usePanels([sending("Try again", data.shortLogins.filter((l) => l.id === login.id), again)], login.name, null, "button");
  return (
    <section className="gear__paused" aria-label="The login is paused">
      <p>
        <strong className="entry__alarm">The login <Untrusted text={login.name} name /> is paused</strong> for new gear until {momentWords(until)}, because {refusedBy} devices refused it within an hour. What's read already goes on.
      </p>
      <p>Compare its user and passphrases with what's on the devices. If they're right, let Panoptes try again now.</p>
      {buttons}
      {panel}
    </section>
  );
}

/** A button that sends a login: right away, unless somebody has to know something about that login first. */
function sending(name: string, short: Named[], send: (accepted: boolean) => Promise<unknown>): Action {
  if (short.length === 0) return { name, run: () => send(false) };
  return {
    name,
    panel: (close) => (
      <Form
        action={name}
        busyAction="Telling the eye…"
        onCancel={close}
        submit={async () => {
          await send(true);
          close();
        }}
      >
        <ShortLogins of={short} />
      </Form>
    ),
  };
}

/** What pressing the button of each means. Without one, there's nothing to do here. */
const again: Partial<Record<GearState, string>> = { refused: "Try again", unreachable: "Try again", unclear: "It's a different device: read it", left: "Read it", alone: "Read it all the same" };

function StateRow({ one, network, data }: { one: Gear; network: ManagementNetwork; data: GearList }) {
  const { key, name, kind, addresses, deviceId, record, state, why, help, looksLike, triedBy, triedAddress, triedAt, nextTry } = one;
  const called = calledGear(one);
  const read = useChange((api, accepted: boolean) => api.readGear(network.id, data.revision, [{ key, read: true }], [], accepted, []));
  const problem = one.handOverProblem && `Panoptes can't look after it: ${one.handOverProblem}`;
  // Where the network's logins aren't sent, there's nothing to tick or to try again.
  const advice = data.canRead || one.record ? help : "";
  const actions: Action[] = [];
  if (state === "waits" && !data.canRead && !record && !one.v2c) actions.push({ name: "Add", panel: (close) => <AddFound one={one} network={network} close={close} /> });
  const word = again[state];
  if (word && data.canRead && key !== "") {
    actions.push(
      sending(word, data.shortLogins, async (accepted) => {
        const { changed } = await read(accepted);
        if (changed.length > 0) throw new Mistake("It isn't as it was in the list any more, so it isn't read. Look at it again.");
      }),
    );
  }
  const { buttons, panel } = usePanels(actions, called);
  const heading = <Untrusted text={called} name={name !== ""} />;
  return (
    <li className="gear__one">
      <span className="gear__name">{deviceId ? <Link to={`/device/${encodeURIComponent(deviceId)}`}>{heading}</Link> : heading}</span>
      <span className="gear__kind">{capital(kind)}</span>
      <span className="gear__at mono">{visible(list(name ? addresses : addresses.slice(1)))}</span>
      {buttons}
      {state === "away" && (
        <Link className="gear__do" to="/settings/switches/out-of-service">
          Look at it<span className="visually-hidden">: {visible(called)}</span>
        </Link>
      )}
      {(why || advice || problem) && (
        <p className="gear__why">
          <Sentence text={why} /> {advice && <Places text={`${capital(advice)}.`} />} <Sentence text={problem} />
        </p>
      )}
      {looksLike && one.bothAnswer && (
        <p className="gear__why">
          <strong className="entry__alarm">Both answer.</strong>{" "}
          <Link to={`/device/${encodeURIComponent(looksLike.id)}`}>Undo it on the page of <Untrusted text={looksLike.name} name /></Link>, under "One device, or two?".
        </p>
      )}
      {looksLike && !one.bothAnswer && (
        <p className="gear__why">
          It may be <Link to={`/device/${encodeURIComponent(looksLike.id)}`}><Untrusted text={looksLike.name} name /></Link>. Nothing was joined. If you read it as a different device and it was the same after all, you can still say so later.
        </p>
      )}
      {triedAt && state !== "read" && (
        <p className="gear__why quiet">
          {triedBy ? <Untrusted text={triedBy.name} name /> : "An eye"} tried {triedAddress ? <span className="mono">{visible(triedAddress)}</span> : "it"} <Ago date={triedAt} />
          {nextTry ? <>, and tries again <Ago date={nextTry} /></> : state === "trying" ? "" : ", and doesn't try again by itself"}.
        </p>
      )}
      {panel}
    </li>
  );
}

/** Adds one that was found, with what its network says about it. */
function AddFound({ one, network, close }: { one: Gear; network: ManagementNetwork; close: () => void }) {
  return (
    <AddSwitch
      given={{
        settings: { ...blank, name: calledGear(one), address: one.addresses[0]!, siteId: network.site.id, spaceId: network.space.id, eyeId: network.eyes[0]?.id ?? "" },
        loginId: network.logins[0]?.id,
      }}
      close={close}
    />
  );
}
