import { useQuery } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { CheckField, CodeField, NewSecretField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { KeptOptions, useKeptOptions } from "../../../parts/Kept";
import { useDone } from "../../../parts/Section";
import { useOpened, type Opened } from "../../../parts/useOpened";
import type { Fields } from "../../../parts/useSubmit";
import { capital, every, list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Eye, Login, Named, Network, PortRole, ShownAccess, SnmpAccess, Switch, SwitchSettings, SwitchSuggestion, Vrf } from "../data/types";
import { Loaded } from "../parts";
import { inNetwork, isAddress } from "./addresses";
import { describe, describeInNotice, useCredentials } from "./Credentials";
import "./switches.css";
import { canReadByVLAN } from "./nexus";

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

const profileWords: Record<string, string> = {
  auto: "Find out",
  standard: "One that follows the standards",
  "cisco-ios": "Cisco IOS",
  "extreme-exos": "Extreme EXOS",
};

const intervalWords = (minutes: number) => (minutes ? capital(every(minutes)) : "As often as the eye thinks");

/** port is one that somebody wants to say something about, so it's in the form already. */
export function EditSwitch({ one, port, close }: { one: Switch; port?: string; close: () => void }) {
  const update = useChange((api, id: string, settings: SwitchSettings, access?: SnmpAccess, revision?: string) => api.updateSwitch(id, settings, access, revision));
  const api = useSettingsApi();
  const done = useDone();
  return (
    <WithEyes>
      {(network, eyes, logins) => <EditSwitchForm one={one} port={port} network={network} eyes={eyes} logins={logins} update={update} api={api} done={done} close={close} />}
    </WithEyes>
  );
}

function EditSwitchForm({
  one,
  port,
  network,
  eyes,
  logins,
  update,
  api,
  done,
  close,
}: {
  one: Switch;
  port?: string;
  network: Network;
  eyes: Eye[];
  logins: Login[];
  update(id: string, settings: SwitchSettings, access?: SnmpAccess, revision?: string): Promise<Switch>;
  api: ReturnType<typeof useSettingsApi>;
  done(message: string): void;
  close(): void;
}) {
  const byVLAN = canReadByVLAN(one);
  const carefulKind = one.collectors.find((c) => c.method === "snmp_lldp")?.message.startsWith("not asked, because ")
    ? "LLDP"
    : one.collectors.some((c) => c.method === "snmp_edp") || one.settings.profile === "extreme-exos"
      ? "EDP"
      : undefined;
  const carefulLabel = byVLAN ? "Read the devices of each VLAN" : carefulKind ? `Ask for its neighbors over ${carefulKind}` : "Ask for its neighbors";
  const carefulWords: Record<SwitchSettings["carefulNeighbors"], string> = {
    "": "Where that's safe",
    anyway: byVLAN ? "Anyway, even if that can crash its SNMP" : "Anyway, even if it can restart the switch",
    never: byVLAN ? "Never, only those of VLAN 1" : "Never",
  };
  const opened = useOpened(
    { ...one, spaces: network.spaces },
    async () => {
      const [all, net] = await Promise.all([api.switches(), api.network().catch(() => undefined)]);
      const found = all.find(({ id }) => id === one.id);
      return found && { ...found, spaces: net?.spaces ?? network.spaces };
    },
    ({ settings, access, poller, site, space, spaces }) => [
      { label: "Login", value: access ? (access.login ? access.login.name : capital(describeInNotice(access))) : "None" },
      { label: "Name", value: settings.name },
      { label: "Address", value: settings.port === 161 ? settings.address : `${settings.address}, port ${settings.port}` },
      { label: "Read by", value: poller?.name ?? "Nobody, for now" },
      { label: "What's plugged in is at", value: site.name },
      { label: "Address space", value: space.name },
      { label: "How it's read", value: profileWords[settings.profile] ?? settings.profile },
      { label: carefulLabel, value: carefulWords[settings.carefulNeighbors] ?? settings.carefulNeighbors },
      { label: "Read ports and VLANs", value: intervalWords(settings.topologyMinutes) },
      { label: "Read what's plugged in", value: intervalWords(settings.fdbMinutes) },
      { label: "Read who has which address", value: intervalWords(settings.neighborsMinutes) },
      { label: "VRFs", value: settings.vrfs.map((v) => `${v.name} in ${spaces.find((s) => s.id === v.spaceId)?.name ?? v.spaceId}${v.context ? ` (${v.context})` : ""}`).join("\n") || "None" },
      { label: "Ports that Panoptes gets wrong", value: settings.ports.map((p) => `${p.name}: ${p.treatAs === "uplink" ? "It leads to another switch" : "Devices are plugged in there"}`).join("\n") || "None" },
    ],
  );
  return (
    <SwitchForm
      action="Save"
      busyAction="Saving it…"
      network={network}
      eyes={eyes}
      logins={logins}
      settings={opened.first.settings}
      saved={opened.shown()}
      asked={port}
      displaced={one.displaced && !one.settings.eyeId ? one.settings.address : undefined}
      opened={opened}
      onCancel={close}
      save={async (settings, access) => {
        const { settings: saved } = await update(one.id, settings, access, opened.revision());
        done(`Saved ${saved.name}.`);
        close();
      }}
    />
  );
}

function WithEyes({ children }: { children(network: Network, eyes: Eye[], logins: Login[]): ReactNode }) {
  const api = useSettingsApi();
  return (
    <Loaded query={partQuery(api, "network")} what="the sites">
      {(network) => (
        <Loaded query={eyesQuery(api)} what="the eyes">
          {(eyes) => (
            <KeptOptions options={network.sites}>
              {(sites) => sites.length > 0 ? (
                <Loaded query={partQuery(api, "logins")} what="the logins">
                  {({ all }) => children({ ...network, sites }, eyes.filter((eye) => eye.state !== "revoked"), all)}
                </Loaded>
              ) : (
                <p>
                  A switch is at a site, and there isn't one yet. <Link to="/settings/sites/add">Add a site</Link>
                </p>
              )}
            </KeptOptions>
          )}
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
  /** The latest address at which the eye no longer finds this switch. */
  displaced?: string;
  /** What a new one is suggested by. */
  suggestion?: SwitchSuggestion;
  /** The login to begin with. */
  startWith?: string;
  opened?: Opened<Switch>;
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

const riskOf = {
  EDP: "Older versions of EXOS can crash when they're asked.",
  LLDP: "Some versions of Cisco IOS can restart when they're asked.",
  VLANs: "Older versions of NX-OS have bugs that can crash their SNMP.",
};

function SwitchForm({ action, busyAction, network, eyes: there, logins: available, settings, saved, displaced, suggestion, startWith, asked, opened, onCancel, save }: Props) {
  // What it's set to, which the lists of choices can lack. Its site is its eye's if it has none of its own.
  const present = opened?.first;
  const eyes = useKeptOptions<Named & { site?: Named }>(there, present?.poller && [{ ...present.poller, site: present.settings.siteId ? undefined : present.site }]);
  const sites = useKeptOptions<Named & { space: Named }>(network.sites, present && [{ ...present.site, space: present.space }]);
  const spaces = useKeptOptions<Named>(network.spaces, present && [present.space]);
  const logins = useKeptOptions<Named & { access: ShownAccess }>(available, present?.access?.login && [{ ...present.access.login, access: present.access }]);
  // The server can't tell in which address space it is, and so not who reaches it. With a wrong guess,
  // its credentials would go to whoever has the address in another one, so that's for people to say.
  const readsGear = useQuery(partQuery(useSettingsApi(), "readsGear")).data;
  const unclear = suggestion !== undefined && settings.spaceId === "";
  const announced = suggestion?.addresses ?? [];
  const addresses = useId();
  const [address, setAddress] = useState(settings.address);
  const [port, setPort] = useState(String(settings.port));
  const [fresh, setFresh] = useState(!saved?.access);
  const [vrfs, setVrfs] = useState(settings.vrfs.map(keyed));
  const [ports, setPorts] = useState((asked === undefined || settings.ports.some((p) => p.name === asked) ? settings.ports : [...settings.ports, { name: asked, treatAs: "edge" as const }]).map(keyed));
  const [eyeId, setEyeId] = useState(unclear || (settings.eyeId !== "" && !eyes.some((eye) => eye.id === settings.eyeId)) ? undefined : settings.eyeId);
  const [siteId, setSiteId] = useState(settings.siteId);
  const [spaceId, setSpaceId] = useState(settings.spaceId);
  // The one that it's in, if it isn't given: its site's, which can be its eye's.
  const site = sites.find((s) => s.id === (siteId || eyes.find((eye) => eye.id === eyeId)?.site?.id));
  const space = spaceId || site?.space.id;
  // The same address in another address space is another device. And otherwise, whoever can change the
  // address could have the credentials sent to a device of their own.
  const elsewhere = saved?.access !== undefined && (address.trim() !== saved.settings.address || Number(port) !== saved.settings.port || space !== saved.space.id);
  // With a login that others take too, the server asks for the password instead.
  const [loginId, setLoginId] = useState(saved?.access ? (saved.access.login?.id ?? own) : startWith && logins.some((l) => l.id === startWith) ? startWith : logins.length > 1 || (startWith && logins.length > 0) ? undefined : (logins[0]?.id ?? own));
  const asks = loginId === own && (saved?.access?.login !== undefined || fresh || elsewhere);
  const credentials = useCredentials({ saved: saved?.access, isNew: !saved, suggestion });
  const willBe = loginId === own ? (asks ? credentials.version : saved?.access?.version) : logins.find((l) => l.id === loginId)?.access.version;

  // An eye only sees who has an IPv4 address on a network that it's attached to.
  const ipv6 = address.includes(":");
  const near = !ipv6 && network.ranges.some((r) => r.settings.reach.kind === "attached" && r.space.id === space && inNetwork(address, r.settings.cidr));
  const routedV4 = !!eyeId && !ipv6 && isAddress(address) && !near;
  const unguardedV6 = !!eyeId && ipv6;

  // Only Extreme's switches speak EDP, only some of Cisco's can restart over LLDP, and only a Nexus is read VLAN by VLAN. Nobody else has to read about it.
  const says = (method: string) => saved?.collectors.find((c) => c.method === method)?.message.startsWith("not asked, because ");
  const [careful] = useState<keyof typeof riskOf | "">(() => canReadByVLAN(saved)
    ? "VLANs"
    : says("snmp_lldp")
      ? "LLDP"
      : saved?.collectors.some((c) => c.method === "snmp_edp") || settings.profile === "extreme-exos"
        ? "EDP"
        : settings.carefulNeighbors && "LLDP");

  const noEye = address.trim() === displaced || (saved?.displaced && !saved.settings.eyeId && address.trim() === saved.settings.address);

  function read(field: Fields): SwitchSettings {
    return {
      name: field("name").trim(),
      address: address.trim(),
      port: Number(port),
      siteId,
      spaceId,
      eyeId: noEye ? "" : (eyeId ?? ""),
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
    if (loginId !== own) return loginId === opened?.shown().access?.login?.id ? undefined : { version: "login", id: loginId! };
    if (!asks) return undefined;
    const access = credentials.read(field);
    if (access.version !== "v2c") return access;
    const byVrf = vrfs.flatMap(({ key, name }) => (field(`community-${key}`) ? [[name.trim(), field(`community-${key}`)]] : []));
    return { ...access, byVrf: Object.fromEntries(byVrf) };
  }

  return (
    <Form
      action={action}
      busyAction={busyAction}
      opened={opened}
      keepsSecret={loginId === own}
      onCancel={onCancel}
      onInput={(_, name) => {
        // If the new address is saved elsewhere, the login is no longer required, but it is still being edited.
        if (asks && (["version", "auth", "priv", "authPassphrase", "privPassphrase", "community", "user"].includes(name) || name.startsWith("community-"))) setFresh(true);
      }}
      submit={(field) => save(read(field), readAccess(field))}
    >
      {logins.length > 0 && (
        <SelectField
          label="Login"
          name="login"
          value={loginId ?? ""}
          onChange={(event) => setLoginId(event.target.value)}
          hint={loginId === own ? undefined : "The same for every device that takes it."}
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
      {readsGear && eyeId && <p>Once the login works here, Panoptes also looks for more gear in its network with it.</p>}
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
                It was heard by <Untrusted text={suggestion.heard[0]?.by.name || "something"} />, which serves several.
              </span>
            }
            required
          >
            <option value="" disabled>
              Choose one
            </option>
            {spaces.map(option)}
          </SelectField>
        </>
      )}
      {/* Only whoever knows where it is now has an eye to choose. If it still has one, it's for a person to say what becomes of it. */}
      {noEye ? (
        <p>
          It isn't at this address any more. If you know the new one, enter it.
        </p>
      ) : (
        <SelectField label="Read by" name="eye" value={eyeId === "" ? nobody : (eyeId ?? "")} onChange={(event) => setEyeId(event.target.value === nobody ? "" : event.target.value)} hint="The eye's host has to reach that address." required>
          {eyeId === undefined && (
            <option value="" disabled>
              Choose one
            </option>
          )}
          {eyes.map((eye) => (
            <option key={eye.id} value={eye.id}>
              {visible(eye.name)}{eye.site && ` at ${visible(eye.site.name)}`}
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
          hint={elsewhere ? "It's needed again, because the address, its address space or the port changed." : `Now it's ${describe(saved.access)}.`}
        />
      )}
      {saved && asks && credentials.whatItIs}
      {asks && credentials.fields}
      {saved?.answeredV3 && saved.access?.version !== "v2c" && willBe === "v2c" && (
        <p role="status">
          <strong>This device has answered over SNMPv3.</strong> With SNMPv2c, anybody on the way can read its community string.
        </p>
      )}
      {willBe === "v2c" && routedV4 && <p>Nobody sees this device's MAC address, so the login goes to whoever has this address.</p>}
      {willBe === "v2c" && unguardedV6 && <p>Nobody checks the MAC address for IPv6, so the login goes to whoever has this address.</p>}

      {careful && (
        <SelectField
          label={careful === "VLANs" ? "Read the devices of each VLAN" : `Ask for its neighbors over ${careful}`}
          name="careful"
          defaultValue={settings.carefulNeighbors}
          hint={riskOf[careful]}
        >
          <option value="">Where that's safe</option>
          <option value="anyway">{careful === "VLANs" ? "Anyway, even if that can crash its SNMP" : "Anyway, even if it can restart the switch"}</option>
          <option value="never">{careful === "VLANs" ? "Never, only those of VLAN 1" : "Never"}</option>
        </SelectField>
      )}

      <details className="more switchform__more" open={asked !== undefined}>
        <summary>Site, intervals, VRFs and ports</summary>
        <div className="switchform__details">
          <div className="form__pair">
            <Options label="What's plugged in is at" name="site" value={siteId} onChange={setSiteId} optional={!settings.siteId} options={sites} empty="The eye's site" />
            {spaces.length > 1 && !unclear && (
              <Options label="Address space" name="space" value={spaceId} onChange={setSpaceId} optional={!settings.spaceId} options={spaces} empty="The site's" />
            )}
          </div>
          <SelectField label="How it's read" name="profile" defaultValue={settings.profile}>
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
            hint="Routing tables of a router that aren't listed here are left out."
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
                    {spaces.map(option)}
                  </SelectField>
                  <CodeField label="SNMP context" name={`vrf-context-${n}`} value={vrf.context} onChange={(event) => change({ context: event.target.value })} hint="Empty if it's called like the VRF." />
                  {asks && credentials.version === "v2c" && <NewSecretField label="Community string of its own" name={`community-${vrf.key}`} hint="Empty if it has none." />}
                </>
              );
            }}
          </Rows>
          <Rows
            title="Ports that Panoptes gets wrong"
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

      {suggestion && <Hearsay address={address.trim()} />}
    </Form>
  );
}

/** Who says that there's such a switch. That's worth a sentence before anybody sends it a password. */
function Hearsay({ address }: { address: string }) {
  return (
    <p className="switchform__hearsay">
      Anybody could have announced it, and its login goes to {address ? <span className="mono"><Untrusted text={address} /></span> : "the address above"}, whoever that is.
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
  hint?: string;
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
      {hint && <small>{hint}</small>}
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
