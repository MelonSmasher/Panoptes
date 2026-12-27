import { useQuery } from "@tanstack/react-query";
import { createContext, useContext, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { momentWords } from "../../../parts/dates";
import { Keep, useForms, useSteady } from "../../../parts/Kept";
import { usePanels, type Action } from "../../../parts/Panels";
import { useDone } from "../../../parts/Section";
import { Mistake } from "../../../parts/useSubmit";
import { capital, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { Gear, GearList, ManagementNetwork, Switch } from "../data/types";
import { byDoing, doing, titleOf, type Doing } from "./networks";
import { Places } from "./Places";
import { AddSwitch, blank } from "./SwitchForm";

const calledGear = (g: Gear) => g.name || g.addresses[0]!;

/** The server's words don't end with a period, and can have a name from the network in them. */
export const Sentence = ({ text }: { text: string }) => text && <Untrusted text={`${capital(text)}.`} />;

/** Of what's fine, or was decided by somebody, more than these are folded away. */
const mostShown = 6;
const folds: Doing[] = ["known", "read", "excluded", "left", "away", "maybe"];

/** What there is to say and to do about a device that has a record: how it's read, and what changes that. */
export const Details = createContext<(one: Switch) => ReactNode>(() => null);

/** How each device of a network does, and what helps. What somebody can do something about comes first. */
export function GearStates({ network, data, devices }: { network: ManagementNetwork; data: GearList; devices?: Map<string, Switch> }) {
  const [forms, onForms] = useForms();
  const [listed, known] = useSteady([data.all, devices] as const, forms);
  const latest = new Map(data.all.map((g) => [g.addresses[0], g]));
  return (
    <Keep onForms={onForms} gone={false}>
    <div className="gear">
      {!data.canRead && data.cannotRead && !data.stopped && <p><Sentence text={data.cannotRead} /></p>}
      {data.seesLittle && <p><Sentence text={data.seesLittle} /></p>}
      {data.paused.map((paused) => (
        <Paused key={paused.login.id} network={network} data={data} paused={paused} />
      ))}
      {byDoing(listed).map(({ what, gear }) => (
        <Group key={what} title={titleOf(what, gear.length)} about={what === "known" ? "Access points with a controller usually don't answer over SNMP." : ""} folded={folds.includes(what) && gear.length > mostShown}>
          {gear.map((g) => (
            <Row key={g.addresses[0]} one={latest.get(g.addresses[0]) ?? g} network={network} data={data} device={g.record && (devices?.get(g.record.id) ?? known?.get(g.record.id))} />
          ))}
        </Group>
      ))}
      {data.more > 0 && <p>{data.more} more {data.more === 1 ? "doesn't" : "don't"} fit in this list. Add smaller networks to see {data.more === 1 ? "it" : "them"}.</p>}
    </div>
    </Keep>
  );
}

function Group({ title, about, folded, children }: { title: string; about: string; folded: boolean; children: ReactNode }) {
  const rows = <>{about && <p className="gear__about">{about}</p>}<ul className="gear__list">{children}</ul></>;
  if (folded) {
    return (
      <details className="more">
        <summary>{title}</summary>
        {rows}
      </details>
    );
  }
  return (
    <section aria-label={title}>
      <h4 className="gear__title">{title}</h4>
      {rows}
    </section>
  );
}

function Paused({ network, data, paused: { login, until, refusedBy } }: { network: ManagementNetwork; data: GearList; paused: GearList["paused"][number] }) {
  const again = useChange((api) => api.readGear(network.id, data.revision, [], [login.id], true, []));
  const done = useDone();
  const enabled = useQuery(partQuery(useSettingsApi(), "readsGear")).data === true;
  const { buttons, panel } = usePanels(enabled && data.canRead ? [{ name: "Use it again now", run: async () => { await again(); done(`${login.name} is used again.`); } }] : [], login.name, null, "button");
  return (
    <section className="gear__paused" aria-label="The login is paused">
      <p>
        <strong className="entry__alarm">The login <Untrusted text={login.name} name /> is paused</strong> for new gear until {momentWords(until)}, because {refusedBy} devices refused it within an hour.
      </p>
      <p>Compare it with what's on the devices.</p>
      {buttons}
      {panel}
    </section>
  );
}

/** What has it read, where that doesn't happen by itself. */
const again: Partial<Record<Doing, string>> = { known: "Try it again", waiting: "Read it", refused: "Try it again", silent: "Try it again", unclear: "Read it as a different device", maybe: "Read it", left: "Read it after all", excluded: "Read it all the same" };

function Row({ one, network, data, device }: { one: Gear; network: ManagementNetwork; data: GearList; device?: Switch }) {
  const { key, name, kind, addresses, deviceId, state, why, help, looksLike, triedBy, triedAddress, triedAt, nextTry, record } = one;
  const called = calledGear(one);
  const done = useDone();
  const choose = useChange((api, read: boolean) => api.readGear(network.id, data.revision, [{ key, read }], [], true, []));
  // Over SNMPv2c, what's chosen is the device with one MAC address, exactly as it was shown.
  const enabled = useQuery(partQuery(useSettingsApi(), "readsGear")).data === true;
  const [selected, setSelected] = useState("");
  const details = useContext(Details);
  // What helps then is in there: approving a MAC address, or saying that it was replaced.
  const [open, setOpen] = useState((device?.macMismatch || device?.maybeReplaced) ?? false);
  const login = selected || one.v2c?.logins[0]?.id || "";
  const chooseV2c = useChange((api, on: boolean) => {
    const { address, mac, routed, eye, logins } = one.v2c!;
    if (on && !logins.some((l) => l.id === login)) throw new Mistake("This login is no longer available. Choose another one.");
    const it = [{ address, mac, routed, eyeId: eye?.id ?? "" }];
    return api.readGearOverV2c(network.id, data.revision, login, on ? it : [], on ? [] : it);
  });
  const stop = useChange((api, id: string) => api.takeOutOfService(id));
  const what = doing(one);
  const actions: Action[] = [];
  // One with a record was read before.
  const word = what === "waiting" && record ? "Read it again" : again[what];
  const overV2c = enabled && one.v2c !== undefined && one.v2c.cannot === "";
  const isChanged = new Mistake("It isn't as it was in the list any more. Look at it again.");
  if (word && enabled && data.canRead && key !== "" && !(record && overV2c)) {
    actions.push({
      name: word,
      run: async () => {
        if ((await choose(true)).changed.length > 0) throw isChanged;
        done(`${called} is being looked at.`);
      },
    });
  } else if (word && overV2c) {
    actions.push({
      name: word,
      run: async () => {
        const [no] = (await chooseV2c(true)).notRead;
        if (no) throw new Mistake(`${capital(no.why)}.`);
        done(`${called} is being looked at.`);
      },
    });
  }
  const reads = enabled && (data.canRead || network.settings.sendsV2c === true);
  if (!record && (state === "waits" || state === "unreachable") && !reads && (!enabled || !one.v2c)) actions.push({ name: "Add", panel: (close) => <AddFound one={one} network={network} close={close} /> });
  if (what !== "left" && what !== "away" && what !== "excluded") {
    if (record && state !== "unclear") {
      actions.push({
        name: "Leave out",
        run: async () => {
          await stop(record.id);
          done(`${called} is left out.`, { name: "See what's out of service", to: "/settings/switches/out-of-service" });
        },
      });
    } else if (enabled && ((key !== "" && data.canRead) || one.v2c)) {
      actions.push({
        name: "Leave out",
        run: async () => {
          if (key !== "" && data.canRead) {
            if ((await choose(false)).changed.length > 0) throw isChanged;
          } else if ((await chooseV2c(false)).notRead.length > 0) throw isChanged;
          done(`${called} is left out.`);
        },
      });
    }
  }
  const { buttons, panel } = usePanels(actions, called, null, "word");
  const heading = <Untrusted text={called} name={name !== ""} />;
  // Where nothing can be read, there's nothing to choose either.
  const advice = reads || record || overV2c ? help : "";
  return (
    <li className="gear__one">
      <span className="gear__name">{deviceId ? <Link to={`/device/${encodeURIComponent(deviceId)}`}>{heading}</Link> : heading}</span>
      <span className="gear__kind">{capital(kind)}</span>
      <span className="gear__at mono">{visible(list(name ? addresses : addresses.slice(1)))}</span>
      <span className="gear__do">
        {word && overV2c && one.v2c && (record || !data.canRead || !key) && one.v2c.logins.length > 1 && (
          <select aria-label={`Login for ${visible(called)}`} value={login} onChange={(e) => setSelected(e.target.value)}>
            {one.v2c.logins.map((l) => <option key={l.id} value={l.id}>{visible(l.name)}</option>)}
          </select>
        )}
        {device && (
          <button className="word" type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
            Details <span className="visually-hidden">{visible(called)}</span>
          </button>
        )}
        {buttons}
        {state === "away" && (
          <Link to="/settings/switches/out-of-service">
            See what's out of service<span className="visually-hidden">: {visible(called)}</span>
          </Link>
        )}
      </span>
      {enabled && !data.canRead && one.v2c?.cannot && !one.readingProblem && one.v2c.cannot !== why && (
        <p className="gear__why"><Sentence text={one.v2c.cannot} /> <Sentence text={one.v2c.help} /></p>
      )}
      {one.readingProblem && <p className="gear__why"><Untrusted text={one.readingProblem} /></p>}
      {word && overV2c && (record || !data.canRead || !key) && (one.v2c?.routed || one.v2c?.forAddress) && (
        <p className="gear__why">Nobody can check the MAC address, so whoever has this address gets the community string.</p>
      )}
      {what !== "known" && (why || advice) && (
        <p className="gear__why">
          <Sentence text={why} /> {advice && <Places text={`${capital(advice)}.`} />}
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
          It may be <Link to={`/device/${encodeURIComponent(looksLike.id)}`}><Untrusted text={looksLike.name} name /></Link>.
        </p>
      )}
      {triedAt && state !== "read" && (
        <p className="gear__why quiet">
          {triedBy ? <Untrusted text={triedBy.name} name /> : "An eye"} asked {triedAddress ? <span className="mono">{visible(triedAddress)}</span> : "it"} <Ago date={triedAt} />
          {nextTry ? <>, and asks again <Ago date={nextTry} /></> : what === "refused" ? ", and asks again once the login is changed" : one.gaveUp ? ", and doesn't ask again by itself" : ""}.
        </p>
      )}
      {panel}
      {device && open && <div className="gear__details">{details(device)}</div>}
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
