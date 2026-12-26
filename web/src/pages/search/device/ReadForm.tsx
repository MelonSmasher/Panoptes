import { Code, ConnectError } from "@connectrpc/connect";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Choice, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Mistake, type Fields } from "../../../parts/useSubmit";
import { capital } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { eyesQuery, partQuery, useChange, useSettingsApi } from "../../settings/data/source";
import type { Exclusion, SettingsApi, SingleKind, SingleLogin, SingleReading, SingleTarget, SingleTest, SnmpCredentials } from "../../settings/data/types";
import { Loaded } from "../../settings/parts";
import { describe, useCredentials } from "../../settings/switches/Credentials";
import type { Device, DeviceReading } from "../data/types";
import { ReadingRows } from "./Readings";
import { about, isExcluded, placesOf, samePlace, type Place } from "./single";

interface Props {
  device: Device;
  /** What it is, if that's known. */
  kind?: SingleKind;
  /** How it's read until now. */
  saved?: SingleReading;
  close(): void;
  /** Says what was done, once the form is gone. */
  say(what: string): void;
}

/** What it is, a login, a test that shows what its page will, and then it's saved. */
export function ReadForm(props: Props) {
  const api = useSettingsApi();
  return (
    <Loaded query={partQuery(api, "network")} what="the networks">
      {(network) => (
        <Loaded query={eyesQuery(api)} what="the eyes">
          {(eyes) => {
            const places = placesOf(props.device, network, eyes);
            if (places.length === 0) return <Nowhere device={props.device} exclusions={network.exclusions} close={props.close} />;
            return (
              <Loaded query={partQuery(api, "singleLogins")} what="the logins">
                {(logins) => <Ask {...props} places={places} logins={logins} />}
              </Loaded>
            );
          }}
        </Loaded>
      )}
    </Loaded>
  );
}

/** Why no login can go to it now, and what to do about that. */
function Nowhere({ device: { bindings }, exclusions, close }: { device: Device; exclusions: Exclusion[]; close(): void }) {
  const open = bindings.filter((b) => !b.to);
  const free = open.find((b) => !b.contested);
  const excluded = free && isExcluded(free, exclusions);
  return (
    <>
      {open.length === 0 ? (
        <p>It has no address at the moment.</p>
      ) : !free ? (
        <p>Two devices use its address. Give one of them another address first.</p>
      ) : excluded ? (
        <p>
          <span className="mono">{free.ip}</span> is excluded. <Link to="/settings/exclusions">Look at the exclusions</Link>
        </p>
      ) : (
        <p>
          No eye has <span className="mono">{free.ip}</span> in one of its ranges. <Link to="/settings/ranges/add">Add a range</Link>
        </p>
      )}
      <div className="form__buttons">
        <button className="button button--quiet" type="button" onClick={close}>
          Close
        </button>
      </div>
    </>
  );
}

/** Its page shows what was read, so that has to be asked for again too. */
export function useAfterwards(id: string) {
  const queries = useQueryClient();
  return () => queries.invalidateQueries({ queryKey: ["device", id] });
}

/** Credentials that are entered here, and get a name. */
const fresh = "new";

/**
 * A login that was entered here. The server only tests one that it has, so it's there before anybody has decided
 * anything. It goes again if nothing is read with it once the form is closed.
 */
function useDraft(api: SettingsApi) {
  const queries = useQueryClient();
  const [id, setId] = useState<string>();
  const now = useRef<{ id?: string; closed: boolean }>({ closed: false });
  const drop = useCallback(
    async (login: string) => {
      await api.deleteSingleLogin(login).catch(() => {}); // it's still in the settings then, where it says that nothing takes it
      await queries.invalidateQueries({ queryKey: ["settings", "singleLogins"] });
    },
    [api, queries],
  );
  useEffect(() => {
    const at = now.current;
    at.closed = false;
    return () => {
      at.closed = true;
      if (at.id) void drop(at.id);
      at.id = undefined;
    };
  }, [drop]);
  return {
    id,
    async enter(name: string, access: SnmpCredentials): Promise<string> {
      if (now.current.id) return (await api.updateSingleLogin(now.current.id, name, access)).id;
      const made = await api.createSingleLogin(name, access);
      if (now.current.closed) {
        await drop(made.id);
        throw new ConnectError("the form was closed", Code.Canceled);
      }
      now.current.id = made.id;
      setId(made.id);
      return made.id;
    },
    /** Something is read with this one now. */
    keep(login: string) {
      if (now.current.id === login) now.current.id = undefined;
    },
  };
}

/** "Printers", or "Printers 2" if there's one already. */
function freeName(name: string, logins: SingleLogin[]): string {
  const taken = (one: string) => logins.some((l) => l.name.toLowerCase() === one.toLowerCase());
  for (let n = 1; ; n++) {
    const one = n === 1 ? name : `${name} ${n}`;
    if (!taken(one)) return one;
  }
}

function Ask({ device, kind: known, saved, close, say, places, logins: all }: Props & { places: Place[]; logins: SingleLogin[] }) {
  const api = useSettingsApi();
  const draft = useDraft(api);
  const save = useChange((api, target: SingleTarget) => api.saveSingle(target));
  const refresh = useAfterwards(device.id);
  const logins = all.filter((l) => l.id !== draft.id);
  const [kind, setKind] = useState(known);
  const [loginId, setLoginId] = useState(saved?.login.id ?? (logins.length > 1 ? "" : (logins[0]?.id ?? fresh)));
  const [place, setPlace] = useState(() => places.find((p) => saved && samePlace(p, saved)) ?? places[0]!);
  const credentials = useCredentials({ isNew: false });
  const [result, setResult] = useState<{ target: SingleTarget; test: SingleTest }>();
  const anyway = useRef(false);

  const { test } = result ?? {};
  const answered = test !== undefined && test.problem === undefined;
  const version = loginId === fresh ? credentials.version : logins.find((l) => l.id === loginId)?.access.version;
  const it = kind ? about[kind].it : "the device";

  async function submit(field: Fields) {
    const without = anyway.current;
    anyway.current = false;
    if (result && (answered || without)) {
      const warnings = await save(result.target);
      draft.keep(result.target.loginId);
      await refresh();
      close();
      say(["Saved.", ...warnings].join(" "));
      return;
    }
    if (!kind) throw new Mistake("Say what it is first, because each is asked for something else.");
    const id = loginId === fresh ? await draft.enter(field("name").trim(), credentials.read(field)) : loginId;
    const target: SingleTarget = { deviceId: device.id, kind, spaceId: place.space.id, address: place.address, port: Number(field("port")), eyeId: place.eye.id, loginId: id };
    setResult({ target, test: await api.testSingle(target) });
  }

  return (
    <Form
      action={answered ? "Save it" : test ? "Test it again" : "Test it"}
      busyAction={answered ? "Saving it…" : "Asking it…"}
      onCancel={close}
      // What was found out was about something else then.
      onInput={() => result && setResult(undefined)}
      explain={(err) => (!result && ConnectError.from(err).code === Code.AlreadyExists ? { message: "There's already a login with this name.", field: "name" } : undefined)}
      submit={submit}
    >
      <div className="form snmp__ask" hidden={answered}>
        <Choice label="What is it?" name="kind" value={kind ?? ""} onChange={(next) => setKind(next as SingleKind)} options={Object.entries(about).map(([value, { name }]) => ({ value, label: name }))} />
        {logins.length > 0 && (
          <SelectField label="Login" name="login" value={loginId} onChange={(event) => setLoginId(event.target.value)} hint={loginId !== fresh && <LoginHint login={logins.find((l) => l.id === loginId)} />} required>
            {loginId === "" && (
              <option value="" disabled>
                Choose one
              </option>
            )}
            {logins.map(({ id, name }) => (
              <option key={id} value={id}>
                {visible(name)}
              </option>
            ))}
            <option value={fresh}>A new one</option>
          </SelectField>
        )}
        {loginId === fresh && (
          <>
            <p>Turn SNMP on in {it}'s own web page, for reading only, and enter the same here.</p>
            {credentials.fields}
            <TextField key={kind} label="Name of this login" name="name" defaultValue={freeName(kind ? about[kind].login : "Devices", logins)} maxLength={100} required />
          </>
        )}
        {version === "v2c" && !place.near && (
          <p>
            <Untrusted text={place.eye.name} /> can't check who has the address before it asks. Whoever does gets the community string.
          </p>
        )}
        <details className="more">
          <summary>Address and port</summary>
          <div className="form">
            {places.length > 1 ? (
              <SelectField label="Asked at" name="place" value={places.indexOf(place)} onChange={(event) => setPlace(places[Number(event.target.value)]!)}>
                {places.map((p, i) => (
                  <option key={i} value={i}>
                    {p.address} by {visible(p.eye.name)}
                  </option>
                ))}
              </SelectField>
            ) : (
              <p>
                Asked at <span className="mono">{place.address}</span> by <Untrusted text={place.eye.name} />.
              </p>
            )}
            <TextField label="Port" name="port" type="number" min={1} max={65535} defaultValue={saved?.port ?? 161} required />
          </div>
        </details>
      </div>
      {result && <Result test={result.test} kind={result.target.kind} version={version} eye={place.eye.name} onChange={() => setResult(undefined)} onAnyway={() => (anyway.current = true)} />}
    </Form>
  );
}

const LoginHint = ({ login }: { login?: SingleLogin }) => (login ? <span>{capital(describe(login.access))}.</span> : "The same for every device that takes it.");

interface ResultProps {
  test: SingleTest;
  kind: SingleKind;
  version?: string;
  eye: string;
  /** Goes back to what was entered. */
  onChange(): void;
  /** The button that calls this sends the form as well. */
  onAnyway(): void;
}

const identification = ["prtGeneralTable", "hrSystemUptime", "sysUpTime", "poll"];
/** A storage box is there for its disks, and everything has a memory. */
const says = (r: DeviceReading) => !identification.includes(r.object) && (r.object !== "hrStorageTable" || r.percent !== undefined) && r.value !== "Not reported" && r.value !== "Couldn’t read";

/** It has the focus once it's there, because the button that was pressed says something else now. */
function Title({ children }: { children: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <h3 ref={heading} tabIndex={-1}>
      {children}
    </h3>
  );
}

/** What came of the test. */
function Result({ test, kind, version, eye, onChange, onAnyway }: ResultProps) {
  const { it } = about[kind];
  if (test.problem === undefined) {
    const useful = test.readings.some(says);
    return (
      <div className="snmp__result">
        <Title>{useful ? "It works. Its page will say:" : "It answers, but not with what you want to know"}</Title>
        {!useful && (kind === "ups" ? <NoStandard /> : <p>It says nothing about {kind === "printer" ? "toner or pages" : "its disks"}. Newer firmware can change that, or a user that may read everything.</p>)}
        <div className="snmp__preview">
          <ReadingRows list={test.readings.filter((r) => r.object !== "poll")} shown={test.readings[0]?.sequence} />
        </div>
        <button className="word" type="button" onClick={onChange}>
          Change something
        </button>
      </div>
    );
  }
  const { problem, message } = test;
  return (
    <div className="snmp__result snmp__result--bad">
      {problem === "auth" ? (
        <>
          <Title>It refused the login</Title>
          {message && (
            <p>
              <Untrusted text={capital(message)} />.
            </p>
          )}
          {version === "v3" ? (
            <p>Compare the user, both passphrases and both methods with what {it}'s own page says.</p>
          ) : (
            <p>Look on {it}'s own page whether this community string may read everything.</p>
          )}
        </>
      ) : problem === "timeout" ? (
        <>
          <Title>It didn't answer</Title>
          <p>One of these helps:</p>
          <ul>
            {kind === "printer" && <li>It may be asleep. Press a button on it, and test it again.</li>}
            <li>SNMP may be off, or only for certain addresses. Then <Untrusted text={eye} /> has to be one of them.</li>
            {version === "v2c" && <li>The community string may be wrong. With SNMPv2c, a device says nothing then.</li>}
          </ul>
          <p>
            <button className="word" type="submit" onClick={onAnyway}>
              Save it without a test
            </button>
          </p>
        </>
      ) : problem === "other_device" && version === "v3" ? (
        // With SNMPv3, that's a question of the engine that has answered before. One that was reset has a new one, too.
        <>
          <Title>It has another SNMP identity than before</Title>
          <p>
            {capital(it)} was reset, has a new network card, or is another device, so the login wasn't sent.
          </p>
          <p>
            <button className="word" type="submit" onClick={onAnyway}>
              It's the same device, read it anew
            </button>
          </p>
        </>
      ) : problem === "other_device" ? (
        <>
          <Title>Another device has its address now</Title>
          <p>Nothing was sent to it.</p>
        </>
      ) : problem === "no_route" ? (
        <>
          <Title>
            <Untrusted text={eye} /> can't get there now
          </Title>
          <p>Look whether its computer is still connected to that network, and test it again.</p>
        </>
      ) : (
        <>
          <Title>That didn't work</Title>
          <p>
            <Untrusted text={message} />
          </p>
        </>
      )}
    </div>
  );
}

/** For a battery backup that answers, and whose maker has a language of its own. */
export function NoStandard({ said = false }: { /** Its page has that already. */ said?: boolean }) {
  return (
    <div className="snmp__help">
      <p>{!said && "It doesn't use the standard for battery backups, so Panoptes can't read its charge. "}This can help:</p>
      <ul>
        <li>Update its network card. APC's Network Management Card 2 has the standard from firmware 5.1.7 on.</li>
        <li>Look on its own page for a setting called UPS-MIB or RFC 1628, and turn it on.</li>
      </ul>
    </div>
  );
}
