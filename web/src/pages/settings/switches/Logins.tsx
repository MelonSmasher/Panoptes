import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { CheckField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { usePanels } from "../../../parts/Panels";
import { Entries, Entry, Part, useDone } from "../../../parts/Section";
import { Table } from "../../../parts/Table";
import { capital, counted, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { partQuery, switchesQuery, useChange, useSettingsApi } from "../data/source";
import type { Login, Logins, LoginSwitch, ShownAccess, SnmpCredentials } from "../data/types";
import { describe, longEnough, useCredentials } from "./Credentials";
import { useReadsGear } from "./GearStates";

const useLogins = () => useQuery(partQuery(useSettingsApi(), "logins")).data;

/** What several switches are read with, and where to change it for all of them. */
export function LoginList() {
  const logins = useLogins();
  if (!logins) return null;
  return (
    <Part
      title="Logins"
      intro="Switches, routers and access points can share one. Then a new passphrase is entered once, and not for each of them."
      add={{ name: "Add a login", panel: (close) => <AddLogin close={close} /> }}
    >
      {logins.all.length > 0 && (
        <Entries>
          {logins.all.map((one) => (
            <LoginEntry key={one.id} one={one} />
          ))}
        </Entries>
      )}
    </Part>
  );
}

function LoginEntry({ one }: { one: Login }) {
  const { name, access, switches, warnings } = one;
  return (
    <Entry
      name={name}
      actions={[
        { name: "Edit", panel: (close) => <EditLogin one={one} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteLogin one={one} close={close} /> },
      ]}
    >
      <p>{capital(describe(access))}</p>
      <p>{switches.length > 0 ? <>Taken by <Untrusted text={some(switches)} /></> : "Not used yet"}</p>
      {warnings.map((warning) => (
        <p key={warning}>
          <Untrusted text={warning} />
        </p>
      ))}
    </Entry>
  );
}

const mostNamed = 6;

/** The names of a few, and how many more there are. */
function some(switches: LoginSwitch[]): string {
  const names = switches.map((s) => s.name);
  return names.length <= mostNamed ? list(names) : `${names.slice(0, mostNamed - 1).join(", ")} and ${names.length - mostNamed + 1} more`;
}

function AddLogin({ close }: { close: () => void }) {
  const create = useChange((api, name: string, access: SnmpCredentials) => api.createLogin(name, access));
  const done = useDone();
  const credentials = useCredentials({ isNew: true });
  return (
    <Form
      action="Add the login"
      busyAction="Adding it…"
      onCancel={close}
      submit={async (field) => {
        const { name } = await create(field("name").trim(), credentials.read(field));
        done(`Added ${name}. Nothing is read with it before a device takes it.`);
        close();
      }}
    >
      {credentials.whatItIs}
      <NameField />
      {credentials.fields}
    </Form>
  );
}

const NameField = ({ name }: { name?: string }) => (
  <TextField label="Name" name="name" defaultValue={name} placeholder="Office switches" hint="It helps if each site has a login of its own." maxLength={100} required autoFocus={name !== undefined} />
);

function EditLogin({ one, close }: { one: Login; close: () => void }) {
  const update = useChange((api, name: string, access: SnmpCredentials | undefined, accepted: boolean) => api.updateLogin(one.id, name, access, accepted));
  // New gear can get it by itself there, and whoever acts like a switch then has something to guess from.
  const byItself = useQuery(partQuery(useSettingsApi(), "managementNetworks")).data?.some((n) => n.logins.some((l) => l.id === one.id)) ?? false;
  const reads = useReadsGear();
  const [short, setShort] = useState(false);
  const done = useDone();
  const [fresh, setFresh] = useState(false);
  const credentials = useCredentials({ saved: one.access, isNew: false });
  const takers = one.switches.length;
  return (
    <Form
      action="Save the login"
      busyAction="Saving it…"
      onCancel={close}
      onInput={(field) => setShort(["authPassphrase", "privPassphrase"].some((name) => field(name) !== "" && field(name).length < longEnough))}
      submit={async (field) => {
        const { name } = await update(field("name").trim(), fresh ? credentials.read(field) : undefined, field("short") !== "");
        done(fresh && takers > 0 ? `Saved ${name}. ${takers === 1 ? "The device that takes it is" : `All ${takers} devices are`} read with it from now on.` : `Saved ${name}.`);
        close();
      }}
    >
      <NameField name={one.name} />
      <CheckField
        label="Enter a new login"
        name="fresh"
        checked={fresh}
        onChange={(event) => setFresh(event.target.checked)}
        hint={`It has one: ${describe(one.access)}. It can't be shown.`}
      />
      {fresh && (
        <>
          {takers > 0 && (
            <div className="stack">
              <p>
                <strong>First {takers === 1 ? "the device" : "the devices"}, then Panoptes.</strong> Enter it on {takers === 1 ? <Untrusted text={one.switches[0]!.name} name /> : <>all {takers} of them</>}, and save it here after that.
              </p>
              <p>
                From then on, {takers === 1 ? "it's" : "they're"} read with this login only{takers > 1 && <>: <Untrusted text={some(one.switches)} /></>}. One that doesn't know it yet can't be read until it does.
              </p>
            </div>
          )}
          {credentials.whatItIs}
          {credentials.fields}
          {reads && byItself && short && credentials.version === "v3" && (
            <CheckField label={`I know that a passphrase under ${longEnough} characters can be guessed`} name="short" hint="A network's new gear gets this login by itself, and so does a device that only acts like a switch." required />
          )}
        </>
      )}
    </Form>
  );
}

function DeleteLogin({ one, close }: { one: Login; close: () => void }) {
  const remove = useChange((api) => api.deleteLogin(one.id));
  const done = useDone();
  return (
    <Form
      action="Delete the login"
      busyAction="Deleting it…"
      danger
      disabled={one.switches.length > 0}
      onCancel={close}
      submit={async () => {
        await remove();
        done(`${one.name} is gone.`);
        close();
      }}
    >
      {one.switches.length > 0 ? (
        <p>
          <Untrusted text={some(one.switches)} /> {one.switches.length === 1 ? "takes" : "take"} it. Choose another login there first.
        </p>
      ) : (
        <p>The login is deleted for good.</p>
      )}
    </Form>
  );
}

/** Switches that have the same credentials, each its own copy. Nobody puts them together but a person. */
export function SameLogins() {
  const logins = useLogins();
  return logins?.same.map((one) => <SameLogin key={one.switches.map((s) => s.id).join(" ")} one={one} />);
}

function SameLogin({ one }: { one: Logins["same"][number] }) {
  const { switches, login, access } = one;
  const { buttons, panel } = usePanels([{ name: login ? "Have it share the login" : "Make it one login", panel: (close) => <Share one={one} close={close} /> }], "", null, "button");
  const several = switches.length > 1;
  return (
    <section className="samelogin" aria-label={`${counted(switches.length, "device")} with the same login`}>
      <h2>
        {several ? `These ${switches.length} have the same login` : <><Untrusted text={switches[0]!.name} name /> has the same login</>}
        {login && <> as <Untrusted text={login.name} name /></>}
      </h2>
      <p>
        {several
          ? `Somebody entered it for each of them. Put them together, and when ${secretOf(access)} changes, you enter it once and not ${switches.length} times.`
          : `Somebody entered it again for this one. Let it share the login, and when ${secretOf(access)} changes, you enter it once for all.`}{" "}
        They can go apart again later.
      </p>
      <p>
        {capital(describe(access))}: <Untrusted text={some(switches)} />
      </p>
      <p>{buttons}</p>
      {panel}
    </section>
  );
}

/** What people know the secret of a login as. */
const secretOf = ({ version }: ShownAccess) => (version === "v2c" ? "the community string" : "the passphrase");

function Share({ one: { switches, login }, close }: { one: Logins["same"][number]; close: () => void }) {
  const share = useChange((api, into: { name: string } | { loginId: string }) => api.shareLogin(switches.map((s) => s.id), into));
  const done = useDone();
  const api = useSettingsApi();
  const all = useQuery(switchesQuery(api)).data ?? [];
  const taken = useLogins()?.all.map((l) => l.name) ?? [];
  // Most of the time, it's all that there is at one place, so that's a good name for it.
  const [site, ...others] = new Set(switches.map((s) => all.find((one) => one.id === s.id)?.site.name ?? ""));
  const name = others.length === 0 && site && !taken.includes(site) ? site : "";
  return (
    <Form
      action={login ? "Share the login" : "Make it one login"}
      busyAction="Putting them together…"
      onCancel={close}
      submit={async (field) => {
        const made = await share(login ? { loginId: login.id } : { name: field("name").trim() });
        done(`${counted(made.switches.length, "device")} ${made.switches.length === 1 ? "shares" : "share"} ${made.name} now.`);
        close();
      }}
    >
      {!login && <TextField label="Name" name="name" defaultValue={name} placeholder="Office switches" hint="So that you find it again, under Logins." maxLength={100} required autoFocus />}
      <Table label="These devices" columns={["Name", "Address", "Network", "Read by"]}>
        {switches.map((s) => (
          <tr key={s.id}>
            <th scope="row">
              <Untrusted text={s.name} name />
            </th>
            <td className="mono">{visible(s.address)}</td>
            <td data-label="Network">{s.network ? <span className="mono">{visible(s.network)}</span> : "In none of the ranges"}</td>
            <td data-label="Read by">{s.eye ? <Untrusted text={s.eye.name} /> : "Nobody"}</td>
          </tr>
        ))}
      </Table>
      <p>Nothing changes about how they're read: the same eyes send the same login to the same addresses. Nothing is sent to them for this.</p>
    </Form>
  );
}
