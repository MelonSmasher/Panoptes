import { useState, type ReactNode } from "react";
import { Form } from "../../../parts/Form";
import { dayWords } from "../../../parts/dates";
import { capital, counted, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useChange } from "../data/source";
import type { Gear, GearList, GearV2c, ManagementNetwork, Named, NotRead, V2cChoice } from "../data/types";
import { calledGear, Sentence } from "./Press";
import "./v2cpress.css";

/** One that can be read over SNMPv2c, if somebody says so. */
type Candidate = Gear & { v2c: GearV2c };

/** What the press for SNMPv3 is about isn't here: nobody is asked with less than they can do. */
export const v2cCandidates = ({ all }: GearList): Candidate[] =>
  all.filter((g): g is Candidate => {
    if (!g.v2c || g.v2c.cannot !== "") return false;
    if (g.state === "waits" || g.state === "left" || g.state === "alone") return g.key === "";
    return g.state === "unreachable" || g.state === "refused" || g.state === "known";
  });

/** Its own word, or how it behaves. A maker makes other things too, and a person's word isn't the device's. */
const isSure = ({ marks }: Gear) => marks.some((m) => m === "lldp" || m === "cdp" || m === "edp" || m === "classified");

/** Where an encrypted login was tried, another one may well work. So nobody is talked into the other kind there. */
const isTicked = (g: Candidate) => isSure(g) && g.state !== "refused" && g.state !== "left" && g.triedAt === undefined;

const idOf = ({ v2c }: Candidate) => `${v2c.address} ${v2c.mac}`;
const choiceOf = ({ v2c: { address, mac, eye, routed } }: Candidate): V2cChoice => ({ address, mac, eyeId: eye?.id ?? "", routed });

type Kind = "checked" | "routed" | "address";
const kindOf = ({ v2c }: Candidate): Kind => (v2c.forAddress ? "address" : v2c.routed ? "routed" : "checked");

/** More than these get a line each, so that somebody can look through a hundred. */
const mostRoomy = 12;

interface Props {
  network: ManagementNetwork;
  found: GearList;
  /** Says that there's a newer list, unless the press for SNMPv3 above says so. */
  newer: ReactNode;
  /** Says whether it was pressed, before the list changes because of it. */
  pressing(pressed: boolean): void;
  done(): void;
}

/**
 * Which devices get a community string. Whoever presses has to know what that gives away: it's said once, for each kind among
 * those that are ticked, with how many that are, and not once for each device.
 */
export function V2cPress({ network, found, newer, pressing, done }: Props) {
  const all = v2cCandidates(found);
  // What somebody has said about one, by its address, so it's still there in a newer list. A tick is for what was seen.
  const [said, setSaid] = useState(new Map<string, { on: boolean; id: string; state: Gear["state"] }>());
  const takes = (g: Candidate) => {
    const about = said.get(g.v2c.address);
    if (!about) return isTicked(g);
    return about.on ? (about.id === idOf(g) && about.state === g.state) || isTicked(g) : false;
  };
  const logins = [...new Map(all.flatMap((g) => g.v2c.logins).map((l) => [l.id, l])).values()];
  const [loginId, setLoginId] = useState(logins.length === 1 ? logins[0]!.id : "");
  // Whoever doesn't want this for one that an encrypted login was tried on hasn't given up on it: it can be tried again.
  const out = all.filter((g) => !takes(g) && g.state !== "left" && g.state !== "refused" && g.triedAt === undefined);
  const [result, setResult] = useState<{ reading: number; notRead: NotRead[] }>();
  const press = useChange((api, read: V2cChoice[], leave: V2cChoice[]) => api.readGearOverV2c(network.id, found.revision, loginId || logins[0]!.id, read, leave));
  const chosen = all.filter(takes);
  const put = (which: Candidate[], on: boolean) => setSaid(new Map([...said, ...which.map((g) => [g.v2c.address, { on, id: idOf(g), state: g.state }] as const)]));
  if (result) return <Result {...result} all={all} done={done} />;
  const n = chosen.length;
  const sure = all.filter(isSure);
  const unknown = all.filter((g) => g.marks.every((m) => m === "in_network"));
  const groups = [
    { title: "Switches, routers and access points", of: sure },
    { title: "Might be", hint: "All that speaks for these is their maker, or somebody's word. Cameras and printers have such makers too, and would get the community string. Tick those that you know.", of: all.filter((g) => !sure.includes(g) && !unknown.includes(g)) },
    { title: "Nothing says what these are", hint: "They're here because they're in this network. Gear that only has SNMPv2c is silent until it's asked with the right community string, so it can be among them. Computers and printers can be too, and would get the community string. If there's nothing but gear in this network, tick them all.", of: unknown },
  ];
  return (
    <div className="press v2c">
      <p className="press__count loud">{all.length === 1 ? "One device can be read over SNMPv2c" : `${all.length.toLocaleString("en")} devices can be read over SNMPv2c`}</p>
      {newer}
      {/* It isn't in the form, whose button is always in view: nobody should see that before this. */}
      <Know chosen={chosen} byItself={network.settings.sendsV2c === true} leave={(which) => put(which, false)} />
      <Form
        action={n === 0 ? "Leave them all out" : n === 1 ? "Read this one over SNMPv2c" : `Read these ${n} over SNMPv2c`}
        busyAction="Telling the eye…"
        disabled={n + out.length === 0}
        submit={async () => {
          pressing(true);
          const { reading, notRead } = await press(chosen.map(choiceOf), out.map(choiceOf)).catch((err: unknown) => {
            pressing(false);
            throw err;
          });
          if (notRead.length > 0) setResult({ reading, notRead });
          else done();
        }}
      >
        {logins.length > 1 && n > 0 && <WhichString logins={logins} value={loginId} onChange={setLoginId} />}
        {groups.map(({ title, hint, of }) => {
          if (of.length === 0) return null;
          const every = of.every((g) => takes(g));
          return (
            <fieldset key={title} className="press__group">
              <legend>
                {title}, {of.length}
              </legend>
              {hint && <p>{hint}</p>}
              {of.length > 1 && (
                <button className="word press__all" type="button" onClick={() => put(of, !every)}>
                  {every ? "Untick all" : "Tick all"} {of.length} <span className="visually-hidden">under {title}</span>
                </button>
              )}
              <ul className={all.length > mostRoomy ? "press__list press__list--dense" : "press__list"}>
                {of.map((g) => (
                  <li key={idOf(g)}>
                    <label>
                      <input type="checkbox" checked={takes(g)} onChange={(event) => put([g], event.target.checked)} />
                      <Row one={g} />
                    </label>
                  </li>
                ))}
              </ul>
            </fieldset>
          );
        })}
      </Form>
    </div>
  );
}

/** Before anything else, because it's what the decision is about. */
function Know({ chosen, byItself, leave }: { chosen: Candidate[]; byItself: boolean; leave(which: Candidate[]): void }) {
  const of = (kind: Kind) => chosen.filter((g) => kindOf(g) === kind);
  const [checked, routed, address] = [of("checked"), of("routed"), of("address")];
  const eyes = (which: Candidate[]) => list([...new Set(which.flatMap((g) => g.v2c.eye?.name ?? []))]);
  const all = chosen.length;
  /** How many it's about, unless it's all of them. */
  const about = (n: number) => (n === all ? (n === 1 ? "It" : `All ${n}`) : `${n} of them`);
  return (
    <section className="v2c__know" aria-label="What you should know">
      <p className="v2c__loud">SNMPv2c isn't encrypted</p>
      <p>Whoever can listen in on the way gets the community string, and with it everything that these devices tell. If they can do SNMPv3, turn that on instead.</p>
      <ul aria-live="polite">
        {checked.length > 0 && (
          <Point>
            <strong>{about(checked.length)}: checked each time.</strong> {eyes(checked) ? <Untrusted text={eyes(checked)} name /> : "The eye"} looks right before it sends whether the address still has the MAC address that's in the list, and sends nothing to any other device.
          </Point>
        )}
        {routed.length > 0 && (
          <Point leave={<Leave which={routed} leave={leave} />}>
            <strong>{about(routed.length)}: behind a router.</strong> The eye can't check who's there. Whoever takes {routed.length === 1 ? "the address" : "one of the addresses"} can get the community string until the router has been read again, which mostly takes a few minutes. If the router can't be read, it stops once nothing has answered there for a week.
          </Point>
        )}
        {address.length > 0 && (
          <Point leave={<Leave which={address} leave={leave} />}>
            <strong>{about(address.length)}: nobody can tell who it is.</strong>{" "}
            {address.length === 1 ? "Nobody sees this device's MAC address, so the login goes to whoever has this address." : "Nobody sees the MAC addresses of these devices, so the login goes to whoever has their addresses."} Once nothing has answered there for a week, it stops and waits for you again.
          </Point>
        )}
        <Point>
          {byItself ? (
            <>
              <strong>New network gear gets it by itself</strong>, because you've said so for this network. Everything else waits for you here, and so does another device at one of these addresses, as soon as anybody notices.
            </>
          ) : (
            <>
              <strong>Nothing new gets it by itself.</strong> What turns up later waits for you here, and so does another device at one of these addresses, as soon as anybody notices.
            </>
          )}
        </Point>
      </ul>
    </section>
  );
}

const Point = ({ children, leave }: { children: ReactNode; leave?: ReactNode }) => (
  <li>
    <span>{children}</span>
    {leave}
  </li>
);

function Leave({ which, leave }: { which: Candidate[]; leave(which: Candidate[]): void }) {
  return (
    <button className="word" type="button" onClick={() => leave(which)}>
      Leave {which.length === 1 ? "it" : `these ${which.length}`} out
      <span className="visually-hidden">: {visible(which.length > 3 ? `${which.slice(0, 3).map(calledGear).join(", ")} and ${which.length - 3} more` : list(which.map(calledGear)))}</span>
    </button>
  );
}

function WhichString({ logins, value, onChange }: { logins: Named[]; value: string; onChange(id: string): void }) {
  return (
    <fieldset className="field choices places">
      <legend>They take the community string of</legend>
      {logins.map(({ id, name }) => (
        <div className="choices__option" key={id}>
          <input id={`string-${id}`} type="radio" name="string" value={id} checked={value === id} onChange={() => onChange(id)} required />
          <label htmlFor={`string-${id}`}>
            <Untrusted text={name} name />
          </label>
        </div>
      ))}
    </fieldset>
  );
}

const kindWords: Record<Kind, string> = { checked: "", routed: "Behind a router", address: "Nobody sees its MAC address" };

function Row({ one }: { one: Candidate }) {
  const { name, kind, maker, v2c, state, record, why, firstSeen } = one;
  const notes = [kindWords[kindOf(one)], v2c.answersV3 && "It may take SNMPv3, which is better", state === "left" && "You left it out before"].filter(Boolean);
  // Nothing else says what it is, so when it turned up can help.
  const unknown = one.marks.every((m) => m === "in_network") && firstSeen;
  return (
    <span className="press-line">
      <span className="press-line__name"><Untrusted text={calledGear(one)} name={name !== ""} /></span>
      <span className="press-line__at mono">
        {name && <span>{visible(v2c.address)}</span>}
        {v2c.mac && <span>{visible(v2c.mac)}</span>}
      </span>
      <span className="press-line__what">
        <Untrusted text={[capital(kind), maker || "maker not known"].filter(Boolean).join(", ")} />
        {unknown && <>, here since {dayWords(unknown)}</>}
      </span>
      {(notes.length > 0 || (record && why)) && (
        <span className="press-line__why">
          {notes.map((n) => `${n}. `)}
          {record && <Sentence text={why} />}
        </span>
      )}
    </span>
  );
}

/** Those that weren't as they were in the list hold nobody else up. */
function Result({ reading, notRead, all, done }: { reading: number; notRead: NotRead[]; all: Candidate[]; done(): void }) {
  const nameAt = (address: string) => {
    const g = all.find((c) => c.v2c.address === address);
    return g ? calledGear(g) : address;
  };
  return (
    <div className="stack">
      <p role="status">
        <strong>
          {reading === 0 ? "None of them is read" : `${counted(reading, "device")} ${reading === 1 ? "is" : "are"} read from now on`}, and {counted(notRead.length, "device")} {notRead.length === 1 ? "isn't" : "aren't"} as you chose.
        </strong>
      </p>
      <ul className="gear__list">
        {notRead.map(({ address, why, help }) => (
          <li key={address} className="gear__one">
            <span className="gear__name"><Untrusted text={nameAt(address)} name={nameAt(address) !== address} /></span>
            <span className="gear__at mono">{nameAt(address) !== address && visible(address)}</span>
            <p className="gear__why">
              <Sentence text={why} /> <Sentence text={help} />
            </p>
          </li>
        ))}
      </ul>
      <div className="form__buttons">
        <button className="button" type="button" autoFocus onClick={done}>
          See how they're doing
        </button>
      </div>
    </div>
  );
}
