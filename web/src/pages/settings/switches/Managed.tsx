import { useQueries, useQuery } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";
import { CheckField, Checks, CodeField, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { usePanels } from "../../../parts/Panels";
import { Pivots } from "../../../parts/Pivots";
import { Entries, Entry, Part, useDone } from "../../../parts/Section";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "../../search/parts/Pivot";
import { eyesQuery, gearQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Eye, Login, ManagementNetwork, ManagementNetworkSettings, Named, Network } from "../data/types";
import { findPath, isFirst } from "./FindGear";
import { askedSooner, GearStates, useReadsGear } from "./GearStates";
import { byHand, canChoose } from "./Press";
import { v2cCandidates } from "./V2cPress";
import "./managed.css";

const useNetworks = () => useQuery(partQuery(useSettingsApi(), "managementNetworks")).data;

/** Addresses of gear that's listed with its network, so nobody has to say it twice. */
export function useListedGear(): Set<string> {
  const api = useSettingsApi();
  const networks = useNetworks() ?? [];
  const all = useQueries({ queries: networks.map(({ id }) => gearQuery(api, id)) });
  return new Set(all.flatMap(({ data }, i) => data?.all.flatMap((g) => g.addresses.map((ip) => `${networks[i]!.space.id} ${ip}`)) ?? []));
}

/** The networks where switches, routers and access points are managed, with what Panoptes knows of there. */
export function Managed() {
  const networks = useNetworks();
  const reads = useReadsGear();
  // Without one, there's nothing to say here: the button to add one is on top.
  if (!networks || networks.length === 0) return null;
  return (
    <Part
      title="Where the gear is managed"
      intro={
        <>
          {reads && <p>Once you've said which of the gear in a network may be read, what hasn't answered yet or turns up there later is read by itself, if it says for sure what it is and takes SNMPv3. Everything else waits for you.</p>}
          <p>Once a day, the eyes of a network send each address there one packet without a login, to find out what answers over SNMPv3. {reads && askedSooner} A network without a login for SNMPv3 isn't asked. Excluded addresses aren't asked.</p>
        </>
      }
    >
      <Entries>
        {networks.map((one) => (
          <NetworkEntry key={one.id} one={one} spaces={new Set(networks.map((n) => n.space.id)).size > 1} />
        ))}
      </Entries>
    </Part>
  );
}

const names = (all: Named[], last: string) => <Untrusted name text={all.length > 1 ? `${all.slice(0, -1).map((n) => n.name).join(", ")} ${last} ${all.at(-1)!.name}` : (all[0]?.name ?? "")} />;

function NetworkEntry({ one, spaces }: { one: ManagementNetwork; spaces: boolean }) {
  const { settings, space, site, logins, eyes, asks } = one;
  const reads = useReadsGear();
  return (
    <Entry
      name={settings.cidr}
      actions={[
        { name: "Edit", panel: (close) => <EditNetwork one={one} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteNetwork one={one} close={close} /> },
      ]}
    >
      <p>
        The gear there takes the login {names(logins, "or")}. It's at <Pivot filter="site" value={site.name} />
        {spaces && <> in the address space <Untrusted text={space.name} name /></>}, and <Pivots filter="eye" of={eyes} /> can read it.
      </p>
      {settings.sendsV2c && reads && <p>Its community string goes by itself to network gear that's found there, and anybody who can listen there can read it.</p>}
      {!asks && <Silent one={one} />}
      {asks && one.askedOnceADay && reads && <AskedAtOnce id={one.id} />}
      <Found network={one} />
    </Entry>
  );
}

/** How each device there does, or before the first press, the way there. */
function Found({ network }: { network: ManagementNetwork }) {
  const { data } = useQuery(gearQuery(useSettingsApi(), network.id));
  const navigate = useNavigate();
  if (!data) return null;
  if (!isFirst(data) || !canChoose(data)) return <GearStates Heading="h4" network={network} choose={() => void navigate(`${findPath(network)}?choose`)} />;
  const n = new Set([...data.all.filter((g) => g.state === "waits"), ...v2cCandidates(data)]).size;
  // What was set up by hand is offered on top of the page.
  if (n === 0 && byHand(data).length > 0) return null;
  return (
    <div className="gear__first">
      <p>
        <strong>{n === 0 ? "Nothing was found there yet" : `${n} ${n === 1 ? "was" : "were"} found there`}, and nothing gets the login before you say so.</strong>
      </p>
      <Link className="button" to={findPath(network)}>
        Choose which to read <span className="visually-hidden">in {visible(network.settings.cidr)}</span>
      </Link>
    </div>
  );
}

function EditNetwork({ one, close }: { one: ManagementNetwork; close: () => void }) {
  const update = useChange((api, settings: ManagementNetworkSettings) => api.updateManagementNetwork(one.id, settings));
  const done = useDone();
  return (
    <WithChoices>
      {(network, eyes, logins) => (
        <NetworkForm
          action="Save the network"
          busyAction="Saving it…"
          network={network}
          eyes={eyes}
          logins={logins}
          settings={one.settings}
          onCancel={close}
          save={async (settings) => {
            const { settings: saved } = await update(settings);
            done(`Saved ${saved.cidr}.`);
            close();
          }}
        />
      )}
    </WithChoices>
  );
}

/** Whoever had its eyes ask was told something else. It's said until it was seen once, which this browser remembers. */
function AskedAtOnce({ id }: { id: string }) {
  const key = `panoptes.asked-at-once.${id}`;
  const [seen] = useState(() => {
    try {
      return localStorage.getItem(key) !== null;
    } catch {
      return false; // Storage is blocked. Better twice than never.
    }
  });
  useEffect(() => {
    try {
      localStorage.setItem(key, "seen");
    } catch {
      // See above.
    }
  }, [key]);
  return seen ? null : <p>New devices are asked at once now, not only once a day.</p>;
}

/** What can be done about it stands right under it, because it's only about this line. */
function Silent({ one }: { one: ManagementNetwork }) {
  const { buttons, panel } = usePanels([{ name: "Start asking", panel: (close) => <StartAsking one={one} close={close} /> }], one.settings.cidr, null, "word");
  return (
    <div className="gear__silent">
      <p>Nobody is asked there yet, because it was added before Panoptes did that.</p>
      {buttons}
      {panel}
    </div>
  );
}

/** Whoever has named it was told that nothing is sent. So this says what is, and nothing happens before. */
function StartAsking({ one, close }: { one: ManagementNetwork; close: () => void }) {
  const reads = useReadsGear();
  const start = useChange((api) => api.startAsking(one.id));
  const done = useDone();
  return (
    <Form
      action="Start asking"
      busyAction="Telling its eyes…"
      onCancel={close}
      submit={async () => {
        await start();
        done(`The addresses in ${one.settings.cidr} are asked within a minute, without a login.`);
        close();
      }}
    >
      <p>
        Once a day, {one.eyes.length > 1 ? "each of its eyes" : "its eye"} then sends every address in {one.settings.cidr} one packet without a login, to find out what answers over SNMPv3. {reads && askedSooner} Excluded addresses aren't asked.
      </p>
    </Form>
  );
}

function DeleteNetwork({ one, close }: { one: ManagementNetwork; close: () => void }) {
  const remove = useChange((api) => api.deleteManagementNetwork(one.id));
  const done = useDone();
  return (
    <Form
      action="Delete the network"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove();
        done(`${one.settings.cidr} isn't in the list any more.`);
        close();
      }}
    >
      <p>What's set up by hand goes on being read. Everything that's read because of this network stays in the list with its history, and doesn't get the login any more.</p>
    </Form>
  );
}

function WithChoices({ children }: { children(network: Network, eyes: Eye[], logins: Login[]): ReactNode }) {
  const api = useSettingsApi();
  const { data: network } = useQuery(partQuery(api, "network"));
  const { data: eyes } = useQuery(eyesQuery(api));
  const { data: logins } = useQuery(partQuery(api, "logins"));
  if (!network || !eyes || !logins) return null;
  const there = eyes.filter((eye) => eye.state !== "revoked");
  if (there.length === 0) {
    return (
      <p>
        An eye reads them, and there isn't one yet. <Link to="/settings/eyes/add">Add an eye</Link>
      </p>
    );
  }
  return children(network, there, logins.all);
}

interface FormProps {
  action: string;
  busyAction: string;
  network: Network;
  eyes: Eye[];
  logins: Login[];
  settings: ManagementNetworkSettings;
  onCancel(): void;
  save(settings: ManagementNetworkSettings): Promise<unknown>;
}

function NetworkForm({ action, busyAction, network, eyes, logins, settings, onCancel, save }: FormProps) {
  const [loginIds, setLoginIds] = useState(settings.loginIds);
  // One that was revoked can't be kept, and nobody could untick it here.
  const [eyeIds, setEyeIds] = useState(settings.eyeIds.filter((id) => eyes.some((eye) => eye.id === id)));
  const reads = useReadsGear();
  const [several, setSeveral] = useState(eyeIds.length > 1);
  const strings = loginIds.map((id) => logins.find((l) => l.id === id)).filter((l) => l?.access.version === "v2c");
  const eyeName = (eye: Eye) => `${visible(eye.name)} at ${visible(eye.site.name)}`;
  return (
    <Form
      action={action}
      busyAction={busyAction}
      onCancel={onCancel}
      submit={(field) =>
        save({ cidr: field("cidr").trim(), spaceId: field("space"), siteId: field("site"), loginIds, eyeIds, sendsV2c: strings.length > 0 && field("by-itself") !== "" })
      }
    >
      <CodeField label="Network" name="cidr" defaultValue={settings.cidr} placeholder="192.0.2.0/24" hint="The one that you open their settings in." list="managed-ranges" autoFocus required />
      <datalist id="managed-ranges">
        {[...new Set(network.ranges.map((r) => r.settings.cidr))].map((cidr) => (
          <option key={cidr} value={visible(cidr)} />
        ))}
      </datalist>
        <Checks
          label="They take"
          name="logins"
          options={logins.map((l) => ({ value: l.id, label: visible(l.name), hint: l.access.version === "v2c" ? "SNMPv2c, which isn't encrypted" : undefined }))}
          value={loginIds}
          onChange={setLoginIds}
        />
      {reads && strings.length > 0 && (
        <CheckField
          name="by-itself"
          label={strings.length === 1 ? "Send this community string by itself to network gear that's found here" : `Send the community string of ${visible(strings[0]!.name)} by itself to network gear that's found here`}
          defaultChecked={settings.sendsV2c}
          hint={`Anybody who can listen in this network can read it. It goes to what says over LLDP, CDP or EDP that it's a switch, a router or an access point, and to what has the MAC address of a maker of such gear, unless it's known to be something else. If the maker makes much else too, it has to look like one. What you've left out, what's excluded and visitors don't get it.${strings.length > 1 ? " The other community strings of this network aren't sent by themselves." : ""} Turning this off stops nothing that's read already.`}
        />
      )}
      {/* With one eye, choosing another is replacing it, in one save. In two, the network would wait for a press in between. */}
      {eyes.length > 1 && !several && (
        <>
          <SelectField label="Read by" name="eye" value={eyeIds[0] ?? ""} onChange={(event) => setEyeIds([event.target.value])} hint={`An eye whose host gets there.${reads ? " If you choose another one, it takes over, and everything goes on by itself." : ""}`} required>
            {eyeIds.length === 0 && (
              <option value="" disabled>
                Choose one
              </option>
            )}
            {eyes.map((eye) => (
              <option key={eye.id} value={eye.id}>
                {eyeName(eye)}
              </option>
            ))}
          </SelectField>
          <p>
            <button className="word" type="button" onClick={() => setSeveral(true)}>
              Let a second one read there too
            </button>
          </p>
        </>
      )}
      {several && <Checks label="They may be read by" name="eyes" options={eyes.map((eye) => ({ value: eye.id, label: eyeName(eye) }))} hint={reads ? "To replace one, untick it and tick the other before you save. Then everything goes on by itself. In two steps, the network waits for you to choose again what's read." : "Eyes whose hosts get there."} value={eyeIds} onChange={setEyeIds} />}
      {(network.sites.length > 1 || network.spaces.length > 1) && (
        <div className="form__pair">
          <Options label="Site" name="site" value={settings.siteId} options={network.sites} />
          {network.spaces.length > 1 && <Options label="Address space" name="space" value={settings.spaceId} options={network.spaces} />}
        </div>
      )}
    </Form>
  );
}

function Options({ label, name, value, options }: { label: string; name: string; value: string; options: Named[] }) {
  return (
    <SelectField label={label} name={name} defaultValue={value}>
      {options.map((o) => (
        <option key={o.id} value={o.id}>
          {visible(o.name)}
        </option>
      ))}
    </SelectField>
  );
}
