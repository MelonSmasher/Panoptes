import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { CheckField, CodeField, NewSecretField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useDone } from "../../../parts/Section";
import type { Fields } from "../../../parts/useSubmit";
import { capital, every, list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Eye, Login, Named, Network, PortRole, SnmpAccess, Switch, SwitchSettings, SwitchSuggestion, Vrf } from "../data/types";
import { Loaded } from "../parts";
import { inNetwork, isAddress } from "./addresses";
import { describe, useCredentials } from "./Credentials";
import "./switches.css";

export const blank: SwitchSettings = {
  name: "",
  address: "",
  port: 161,
  siteId: "",
  spaceId: "",
  eyeId: "",
  profile: "auto",
  vrfs: [],
  topologyMinutes: 0,
  fdbMinutes: 0,
  neighborsMinutes: 0,
  carefulNeighbors: "",
  ports: [],
};

/** What's known of a new switch by where it is. */
interface Given {
  settings: SwitchSettings;
  loginId?: string;
}

/** Asks for a new switch. A suggestion has some of it already, and so does the network that it's managed in. */
export function AddSwitch({ suggestion, given, close }: { suggestion?: SwitchSuggestion; given?: Given; close: () => void }) {
  const create = useChange((api, settings: SwitchSettings, access: SnmpAccess) => api.createSwitch(settings, access));
  const done = useDone();
  return (
    <WithEyes>
      {(network, eyes, logins) => (
        <SwitchForm
          action="Add the gear"
          busyAction="Adding it…"
          network={network}
          eyes={eyes}
          logins={logins}
          settings={given?.settings ?? suggestion?.settings ?? { ...blank, eyeId: eyes[0]?.id ?? "" }}
          suggestion={suggestion}
          startWith={given?.loginId}
          onCancel={close}
          save={async (settings, access) => {
            const { settings: saved } = await create(settings, access!);
            done(settings.eyeId ? `Added ${saved.name}. Test it, to see whether its eye gets in.` : `Added ${saved.name}. Nobody reads it before you choose an eye.`);
            close();
          }}
        />
      )}
    </WithEyes>
  );
}

/** port is one that somebody wants to say something about, so it's in the form already. */
export function EditSwitch({ one, port, close }: { one: Switch; port?: string; close: () => void }) {
  const update = useChange((api, id: string, settings: SwitchSettings, access?: SnmpAccess) => api.updateSwitch(id, settings, access));
  const done = useDone();
  return (
    <WithEyes>
      {(network, eyes, logins) => (
        <SwitchForm
          action="Save"
          busyAction="Saving it…"
          network={network}
          eyes={eyes}
          logins={logins}
          settings={one.settings}
          saved={one}
          asked={port}
          onCancel={close}
          save={async (settings, access) => {
            const { settings: saved } = await update(one.id, settings, access);
            done(`Saved ${saved.name}.`);
            close();
          }}
        />
      )}
    </WithEyes>
  );
}

function WithEyes({ children }: { children(network: Network, eyes: Eye[], logins: Login[]): ReactNode }) {
  const api = useSettingsApi();
  return (
    <Loaded query={partQuery(api, "network")} what="the sites">
      {(network) => (
        <Loaded query={eyesQuery(api)} what="the eyes">
          {(eyes) =>
            network.sites.length > 0 ? (
              <Loaded query={partQuery(api, "logins")} what="the logins">
                {({ all }) => children(network, eyes.filter((eye) => eye.state !== "revoked"), all)}
              </Loaded>
            ) : (
              <p>
                A switch is at a site, and there isn't one yet. <Link to="/settings/sites/add">Add a site</Link>
              </p>
            )
          }
        </Loaded>
      )}
    </Loaded>
  );
}

interface Props {
  action: string;
  busyAction: string;
  network: Network;
  eyes: Eye[];
  logins: Login[];
  settings: SwitchSettings;
  /** The switch as it is, unless it's new. */
  saved?: Switch;
  /** What a new one is suggested by. */
  suggestion?: SwitchSuggestion;
  /** The login to begin with. */
  startWith?: string;
  /** The port that it's about. */
  asked?: string;
  onCancel(): void;
  /** Without credentials, it keeps those that it has. */
  save(settings: SwitchSettings, access?: SnmpAccess): Promise<unknown>;
}

/** Somebody has to choose that nobody reads it, so it can't be the empty value. */
const nobody = "nobody";
/** Credentials that no other switch takes. */
const own = "own";

function SwitchForm({ action, busyAction, network, eyes, logins, settings, saved, suggestion, startWith, asked, onCancel, save }: Props) {
  // The server can't tell in which address space it is, and so not who reaches it. With a wrong guess,
  // its credentials would go to whoever has the address in another one, so that's for people to say.
  const unclear = suggestion !== undefined && settings.spaceId === "";
  const announced = suggestion?.addresses ?? [];
  const addresses = useId();
  const [address, setAddress] = useState(settings.address);
  const [port, setPort] = useState(String(settings.port));
  const [fresh, setFresh] = useState(!saved?.access);
  const [vrfs, setVrfs] = useState(settings.vrfs.map(keyed));
  const [ports, setPorts] = useState((asked === undefined || settings.ports.some((p) => p.name === asked) ? settings.ports : [...settings.ports, { name: asked, treatAs: "edge" as const }]).map(keyed));
  const [eyeId, setEyeId] = useState(unclear ? undefined : settings.eyeId);
  const [siteId, setSiteId] = useState(settings.siteId);
  const [spaceId, setSpaceId] = useState(settings.spaceId);
  // The one that it's in, if it isn't given: its site's, which can be its eye's.
  const site = network.sites.find((s) => s.id === (siteId || eyes.find((eye) => eye.id === eyeId)?.site.id));
  const space = spaceId || site?.space.id;
  // The same address in another address space is another device. And otherwise, whoever can change the
  // address could have the credentials sent to a device of their own.
  const elsewhere = saved?.access !== undefined && (address.trim() !== settings.address || Number(port) !== settings.port || space !== saved.space.id);
  // With a login that others take too, the server asks for the password instead.
  const [loginId, setLoginId] = useState(saved?.access ? (saved.access.login?.id ?? own) : startWith && logins.some((l) => l.id === startWith) ? startWith : logins.length > 1 ? undefined : (logins[0]?.id ?? own));
  const asks = loginId === own && (saved?.access?.login !== undefined || fresh || elsewhere);
  const credentials = useCredentials({ saved: saved?.access, isNew: !saved, suggestion });
  const willBe = loginId === own ? (asks ? credentials.version : saved?.access?.version) : logins.find((l) => l.id === loginId)?.access.version;

  // An eye only sees who has an IPv4 address on a network that it's attached to.
  const ipv6 = address.includes(":");
  const near = !ipv6 && network.ranges.some((r) => r.settings.reach.kind === "attached" && r.space.id === space && inNetwork(address, r.settings.cidr));
  const routedV4 = !!eyeId && !ipv6 && isAddress(address) && !near;
  const unguardedV6 = !!eyeId && ipv6;

  // Only Extreme's switches speak EDP, and only some of Cisco's can restart over LLDP. Nobody else has to read about it.
  const says = (method: string) => saved?.collectors.find((c) => c.method === method)?.message.startsWith("not asked, because ");
  const careful = says("snmp_lldp") ? "LLDP" : saved?.collectors.some((c) => c.method === "snmp_edp") || settings.profile === "extreme-exos" ? "EDP" : settings.carefulNeighbors && "LLDP";

  function read(field: Fields): SwitchSettings {
    return {
      name: field("name").trim(),
      address: address.trim(),
      port: Number(port),
      siteId,
      spaceId,
      eyeId: eyeId ?? "",
      profile: field("profile"),
      vrfs: vrfs.map(({ key: _, name, spaceId, context }) => ({ name: name.trim(), spaceId, context: context.trim() })),
      topologyMinutes: Number(field("topology")),
      fdbMinutes: Number(field("fdb")),
      neighborsMinutes: Number(field("neighbors")),
      carefulNeighbors: (field("careful") as SwitchSettings["carefulNeighbors"]) || "",
      ports: ports.map(({ key: _, name, treatAs }) => ({ name: name.trim(), treatAs })),
    };
  }
  function readAccess(field: Fields): SnmpAccess | undefined {
    if (loginId !== own) return loginId === saved?.access?.login?.id ? undefined : { version: "login", id: loginId! };
    if (!asks) return undefined;
    const access = credentials.read(field);
    if (access.version !== "v2c") return access;
    const byVrf = vrfs.flatMap(({ key, name }) => (field(`community-${key}`) ? [[name.trim(), field(`community-${key}`)]] : []));
    return { ...access, byVrf: Object.fromEntries(byVrf) };
  }

  return (
    <Form action={action} busyAction={busyAction} onCancel={onCancel} submit={(field) => save(read(field), readAccess(field))}>
      {logins.length > 0 && (
        <SelectField
          label="Login"
          name="login"
          value={loginId ?? ""}
          onChange={(event) => setLoginId(event.target.value)}
          hint={loginId === own ? "Only this one is read with it." : "The same for every device that takes it."}
          autoFocus={!saved}
          required
        >
          {loginId === undefined && (
            <option value="" disabled>
              Choose one
            </option>
          )}
          {logins.map(option)}
          <option value={own}>One of its own</option>
        </SelectField>
      )}
      {!saved && asks && credentials.whatItIs}
      <TextField label="Name" name="name" defaultValue={settings.name} placeholder="sw-office" maxLength={100} spellCheck={false} autoCapitalize="off" required autoFocus={(saved !== undefined && asked === undefined) || (!saved && logins.length === 0 && credentials.known)} />
      <div className="form__pair">
        <CodeField label="Address" name="address" value={address} onChange={(event) => setAddress(event.target.value)} placeholder={(unclear && announced[0]) || "192.0.2.8"} hint={unclear && announced.length > 0 ? <>It says that it's at <Untrusted text={list(announced)} />.</> : "Where it's managed."} list={unclear ? addresses : undefined} required />
        <TextField label="Port" name="port" type="number" min={1} max={65535} value={port} onChange={(event) => setPort(event.target.value)} required />
      </div>
      {unclear && (
        <>
          <datalist id={addresses}>
            {announced.map((one) => (
              <option key={one} value={visible(one)} />
            ))}
          </datalist>
          <SelectField
            label="Address space"
            name="space"
            value={spaceId}
            onChange={(event) => setSpaceId(event.target.value)}
            hint={
              <span>
                It was heard by <Untrusted text={suggestion.heard[0]?.by.name || "something"} />, which serves several networks, so choose the one it's in.
              </span>
            }
            required
          >
            <option value="" disabled>
              Choose one
            </option>
            {network.spaces.map(option)}
          </SelectField>
        </>
      )}
      {/* Only whoever knows where it is now has an eye to choose. If it still has one, it's for a person to say what becomes of it. */}
      {saved?.displaced && settings.eyeId === "" && address.trim() === settings.address ? (
        <p>
          <strong>There's no eye to choose now.</strong> It isn't at its address, and goes on being read by itself once it's found. If you know where it is, enter that address.
        </p>
      ) : (
        <SelectField label="Read by" name="eye" value={eyeId === "" ? nobody : (eyeId ?? "")} onChange={(event) => setEyeId(event.target.value === nobody ? "" : event.target.value)} hint={unclear ? "Choose an eye whose host reaches that address in that network." : "The eye's host has to reach that address."} required>
          {eyeId === undefined && (
            <option value="" disabled>
              Choose one
            </option>
          )}
          {eyes.map((eye) => (
            <option key={eye.id} value={eye.id}>
              {visible(eye.name)} at {visible(eye.site.name)}
            </option>
          ))}
          <option value={nobody}>Nobody, for now</option>
        </SelectField>
      )}

      {saved?.access && !saved.access.login && loginId === own && (
        <CheckField
          label="Enter a new login"
          name="fresh"
          checked={asks}
          disabled={elsewhere}
          onChange={(event) => setFresh(event.target.checked)}
          hint={elsewhere ? "It's needed again, because the address, its address space or the port changed." : `It has one: ${describe(saved.access)}. It can't be shown.`}
        />
      )}
      {saved && asks && credentials.whatItIs}
      {asks && credentials.fields}
      {saved?.answeredV3 && saved.access?.version !== "v2c" && willBe === "v2c" && (
        <p role="status">
          <strong>This device has answered over SNMPv3.</strong> With SNMPv2c, its community string goes over the network where anybody on the way can read it. If you save it, that's how it's read.
        </p>
      )}
      {willBe === "v2c" && routedV4 && <p>Nobody sees this device's MAC address, so the login goes to whoever has this address.</p>}
      {willBe === "v2c" && unguardedV6 && <p>Nobody checks the MAC address for IPv6, so the login goes to whoever has this address.</p>}

      {careful && (
        <SelectField
          label={`Ask for its neighbors over ${careful}`}
          name="careful"
          defaultValue={settings.carefulNeighbors}
          hint={
            careful === "EDP"
              ? "Older versions of EXOS can crash when somebody asks for them, so Panoptes only asks newer ones. Asking anyway can restart the switch."
              : "Some versions of Cisco IOS can restart when somebody asks for them, so Panoptes only asks the others. Asking anyway can restart the switch."
          }
        >
          <option value="">Where that's safe</option>
          <option value="anyway">Anyway, even if it can restart the switch</option>
          <option value="never">Never</option>
        </SelectField>
      )}

      <details className="more switchform__more" open={asked !== undefined}>
        <summary>Site, intervals, VRFs and ports</summary>
        <div className="switchform__details">
          <div className="form__pair">
            <Options label="What's plugged in is at" name="site" value={siteId} onChange={setSiteId} optional={!settings.siteId} options={network.sites} empty="The eye's site" />
            {network.spaces.length > 1 && !unclear && (
              <Options label="Address space" name="space" value={spaceId} onChange={setSpaceId} optional={!settings.spaceId} options={network.spaces} empty="The site's" />
            )}
          </div>
          <SelectField label="How it's read" name="profile" defaultValue={settings.profile} hint="Which tables it keeps things in.">
            <option value="auto">Find out</option>
            <option value="standard">One that follows the standards</option>
            <option value="cisco-ios">Cisco IOS</option>
            <option value="extreme-exos">Extreme EXOS</option>
          </SelectField>
          <div className="form__pair">
            <Interval label="Read ports and VLANs" name="topology" minutes={settings.topologyMinutes} />
            <Interval label="Read what's plugged in" name="fdb" minutes={settings.fdbMinutes} />
            <Interval label="Read who has which address" name="neighbors" minutes={settings.neighborsMinutes} />
          </div>
          <Rows
            title="VRFs"
            hint="Other routing tables of a router. What it says about one that isn't here is left out."
            add="Add a VRF"
            rows={vrfs}
            onAdd={() => setVrfs([...vrfs, keyed({ name: "", spaceId: network.spaces[0]?.id ?? "", context: "" })])}
            onRemove={(key) => setVrfs(vrfs.filter((v) => v.key !== key))}
          >
            {(vrf, n) => {
              const change = (next: Partial<Vrf>) => setVrfs(vrfs.map((v) => (v.key === vrf.key ? { ...v, ...next } : v)));
              return (
                <>
                  <CodeField label="Name on the router" name={`vrf-${n}`} value={vrf.name} onChange={(event) => change({ name: event.target.value })} />
                  <SelectField label="Address space" name={`vrf-space-${n}`} value={vrf.spaceId} onChange={(event) => change({ spaceId: event.target.value })}>
                    {network.spaces.map(option)}
                  </SelectField>
                  <CodeField label="SNMP context" name={`vrf-context-${n}`} value={vrf.context} onChange={(event) => change({ context: event.target.value })} hint="Empty if it's called like the VRF." />
                  {asks && credentials.version === "v2c" && <NewSecretField label="Community string of its own" name={`community-${vrf.key}`} hint="Empty if it has none." />}
                </>
              );
            }}
          </Rows>
          <Rows
            title="Ports that Panoptes gets wrong"
            hint="It works out by itself which ports lead to other switches."
            add="Add a port"
            rows={ports}
            onAdd={() => setPorts([...ports, keyed({ name: "", treatAs: "edge" as const })])}
            onRemove={(key) => setPorts(ports.filter((p) => p.key !== key))}
          >
            {(one, n) => {
              const change = (next: Partial<PortRole>) => setPorts(ports.map((p) => (p.key === one.key ? { ...p, ...next } : p)));
              return (
                <>
                  <CodeField label="Name on the switch" name={`port-${n}`} placeholder="Gi1/0/1" value={one.name} onChange={(event) => change({ name: event.target.value })} />
                  <SelectField label="What the port is for" name={`port-role-${n}`} autoFocus={asked !== undefined && one.name === asked} value={one.treatAs} onChange={(event) => change({ treatAs: event.target.value as PortRole["treatAs"] })}>
                    <option value="edge">Devices are plugged in there</option>
                    <option value="uplink">It leads to another switch</option>
                  </SelectField>
                </>
              );
            }}
          </Rows>
        </div>
      </details>

      {suggestion && <Hearsay suggestion={suggestion} address={address.trim()} />}
    </Form>
  );
}

/** Who says that there's such a switch. That's worth a sentence before anybody sends it a password. */
function Hearsay({ suggestion: { heard }, address }: { suggestion: SwitchSuggestion; address: string }) {
  const [first] = heard;
  return (
    <p className="switchform__hearsay">
      {first ? (
        <>
          <Untrusted text={first.by.name || "Something"} /> heard about it{first.port && <> on <Untrusted text={first.port} /></>}, where anybody could have made it up.
        </>
      ) : (
        "It announced itself, and anybody could have made it up."
      )}{" "}
      Once you add it, its login goes to {address ? <span className="mono"><Untrusted text={address} /></span> : "the address above"}, whoever that is.
    </p>
  );
}

let made = 0;
/** Rows can have the same content while they're typed, so each gets a key of its own. */
const keyed = <T,>(row: T): T & { key: number } => ({ ...row, key: ++made });

const option = ({ id, name }: Named) => (
  <option key={id} value={id}>
    {visible(name)}
  </option>
);

interface OptionsProps {
  label: string;
  name: string;
  value: string;
  onChange(value: string): void;
  options: Named[];
  /** Whether it can be left open, and what that means. */
  optional: boolean;
  empty: string;
}

function Options({ label, name, value, onChange, options, optional, empty }: OptionsProps) {
  return (
    <SelectField label={label} name={name} value={value} onChange={(event) => onChange(event.target.value)}>
      {optional && <option value="">{empty}</option>}
      {options.map(option)}
    </SelectField>
  );
}

const intervals = [1, 5, 15, 30, 60, 360, 1440];

function Interval({ label, name, minutes }: { label: string; name: string; minutes: number }) {
  const choices = minutes && !intervals.includes(minutes) ? [...intervals, minutes].sort((a, b) => a - b) : intervals;
  return (
    <SelectField label={label} name={name} defaultValue={minutes}>
      <option value={0}>As often as the eye thinks</option>
      {choices.map((m) => (
        <option key={m} value={m}>
          {capital(every(m))}
        </option>
      ))}
    </SelectField>
  );
}

interface RowsProps<T> {
  title: string;
  hint: string;
  add: string;
  rows: T[];
  onAdd(): void;
  onRemove(key: number): void;
  children(row: T, number: number): ReactNode;
}

/**
 * Any number of the same few fields. None is required here: they can be folded away, where a browser
 * can't point at them, so the server is the one to object.
 */
function Rows<T extends { key: number; name: string }>({ title, hint, add, rows, onAdd, onRemove, children }: RowsProps<T>) {
  return (
    <fieldset className="field choices">
      <legend>{title}</legend>
      <small>{hint}</small>
      {rows.map((row, i) => (
        <div key={row.key} className="switchform__row" role="group" aria-label={`${title}, ${i + 1}`}>
          {children(row, i + 1)}
          <button className="button button--quiet" type="button" onClick={() => onRemove(row.key)}>
            Remove <span className="visually-hidden">{visible(row.name) || `number ${i + 1}`}</span>
          </button>
        </div>
      ))}
      <button className="button button--quiet switchform__add" type="button" onClick={onAdd}>
        {add}
      </button>
    </fieldset>
  );
}
