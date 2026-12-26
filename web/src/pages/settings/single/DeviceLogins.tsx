import { useState } from "react";
import { Link } from "react-router";
import { CheckField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { capital, counted } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { SingleLogin, SingleLoginDevice, SnmpCredentials } from "../data/types";
import { Loaded } from "../parts";
import { describe, useCredentials } from "../switches/Credentials";
import "./single.css";

/** What printers, battery backups and storage boxes are read with, and where to change it for all of them. */
export function DeviceLogins() {
  return (
    <Section
      title="SNMP logins"
      intro="What printers, battery backups and storage boxes are read with."
      add={{ name: "Add a login", panel: (close) => <AddLogin close={close} /> }}
    >
      <Loaded query={partQuery(useSettingsApi(), "singleLogins")} what="the logins">
        {(logins) =>
          logins.length > 0 ? (
            <Entries>
              {logins.map((one) => (
                <LoginEntry key={one.id} one={one} />
              ))}
            </Entries>
          ) : (
            <Notice title="No login yet" actions={<Link to="/?q=device.type%3Aprinter">Show the printers</Link>}>
              <p>Open a printer's page and press "Read it over SNMP".</p>
            </Notice>
          )
        }
      </Loaded>
    </Section>
  );
}

function LoginEntry({ one }: { one: SingleLogin }) {
  const { name, access, devices, warnings } = one;
  const refused = devices.filter((d) => d.refused);
  return (
    <Entry
      name={name}
      actions={[
        { name: "Edit", panel: (close) => <EditLogin one={one} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteLogin one={one} close={close} /> },
      ]}
    >
      <p>{capital(describe(access))}</p>
      {refused.length > 0 && (
        <p className="entry__alarm">
          {refused.length === devices.length ? (devices.length === 1 ? "The device refuses it" : `All ${devices.length} devices refuse it`) : `${counted(refused.length, "device")} of ${devices.length} ${refused.length === 1 ? "refuses" : "refuse"} it`}
        </p>
      )}
      <Takers devices={devices} />
      {warnings.map((warning) => (
        <p key={warning}>
          <Untrusted text={warning} />
        </p>
      ))}
    </Entry>
  );
}

const mostShown = 6;

/** Who is read with it. Those that refuse it come first, and with many, the rest is folded away. */
function Takers({ devices }: { devices: SingleLoginDevice[] }) {
  if (devices.length === 0) return <p>No device is read with it</p>;
  const sorted = devices.toSorted((a, b) => Number(b.refused) - Number(a.refused));
  const [first, rest] = devices.length <= mostShown ? [sorted, []] : [sorted.slice(0, mostShown - 1), sorted.slice(mostShown - 1)];
  return (
    <div className="takers">
      <Rows devices={first} label="Read with it" />
      {rest.length > 0 && (
        <details className="more">
          <summary>{rest.length.toLocaleString("en")} more</summary>
          <Rows devices={rest} label="Also read with it" />
        </details>
      )}
    </div>
  );
}

const Rows = ({ devices, label }: { devices: SingleLoginDevice[]; label: string }) => (
  <ul aria-label={label}>
    {devices.map(({ id, name, address, refused }) => (
      <li key={id}>
        <Link to={`/device/${encodeURIComponent(id)}`}>{name ? <Untrusted text={name} name /> : <span className="mono">{address}</span>}</Link>
        {name && <span className="mono">{address}</span>}
        {refused && <strong>Refuses it</strong>}
      </li>
    ))}
  </ul>
);

const NameField = ({ name }: { name?: string }) => (
  <TextField label="Name" name="name" defaultValue={name} placeholder="Printers" maxLength={100} required autoFocus />
);

function AddLogin({ close }: { close: () => void }) {
  const create = useChange((api, name: string, access: SnmpCredentials) => api.createSingleLogin(name, access));
  const done = useDone();
  const credentials = useCredentials({ isNew: false });
  return (
    <Form
      action="Add the login"
      busyAction="Adding it…"
      onCancel={close}
      submit={async (field) => {
        const { name } = await create(field("name").trim(), credentials.read(field));
        done(`Added ${name}.`);
        close();
      }}
    >
      <NameField />
      {credentials.fields}
    </Form>
  );
}

function EditLogin({ one, close }: { one: SingleLogin; close: () => void }) {
  const update = useChange((api, name: string, access?: SnmpCredentials) => api.updateSingleLogin(one.id, name, access));
  const done = useDone();
  const refused = one.devices.some((d) => d.refused);
  const takers = one.devices.length;
  const waiting = one.devices.filter((d) => d.restored).length;
  // Whoever comes because a device refuses it, or waits since a restore, has come for that.
  const [fresh, setFresh] = useState(refused || waiting > 0);
  const is = one.access.version === "v2c" ? "SNMPv2c" : "SNMPv3";
  const credentials = useCredentials({ saved: one.access, isNew: false, sameVersion: takers > 0 ? `It stays with ${is} while devices take it.` : undefined });
  return (
    <Form
      action="Save the login"
      busyAction="Saving it…"
      onCancel={close}
      submit={async (field) => {
        const { name, devices } = await update(field("name").trim(), fresh ? credentials.read(field) : undefined);
        done(fresh && devices.length > 0 ? `Saved ${name}. ${devices.length === 1 ? "The device that takes it is" : `The ${devices.length} devices that take it are`} read anew now, and the first readings can take 15 minutes.` : `Saved ${name}.`);
        close();
      }}
    >
      <NameField name={one.name} />
      <CheckField label="Enter a new login" name="fresh" checked={fresh} onChange={(event) => setFresh(event.target.checked)} hint={`Now it's ${describe(one.access)}.`} />
      {fresh && (
        <>
          {takers > 0 && (
            <p>
              Enter it on {takers === 1 ? <Untrusted text={one.devices[0]!.name || one.devices[0]!.address} name /> : <>all {takers} devices</>} first: <strong>what was read from {takers === 1 ? "it" : "them"} so far is deleted.</strong>
            </p>
          )}
          {waiting > 0 && (
            <p>
              <strong>Saving this sends the login to {waiting === 1 ? "an address" : `${waiting} addresses`} from the restored backup</strong>, and by now, another device can have {waiting === 1 ? "it" : "one of them"}.
            </p>
          )}
          {credentials.fields}
        </>
      )}
    </Form>
  );
}

function DeleteLogin({ one: { id, name, devices }, close }: { one: SingleLogin; close: () => void }) {
  const remove = useChange((api) => api.deleteSingleLogin(id));
  const done = useDone();
  return (
    <Form
      action={devices.length > 0 ? "Delete it, and stop reading" : "Delete the login"}
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove();
        done(`${name} was deleted.${devices.length > 0 ? ` ${counted(devices.length, "device")} ${devices.length === 1 ? "isn't" : "aren't"} read any more.` : ""}`);
        close();
      }}
    >
      {devices.length > 0 ? (
        <p>
          {devices.length === 1 ? (
            <>
              <Untrusted text={devices[0]!.name || devices[0]!.address} /> isn't
            </>
          ) : (
            `${devices.length} devices aren't`
          )}{" "}
          read any more then, and what was read goes from {devices.length === 1 ? "its page" : "their pages"}.
        </p>
      ) : (
        <p>No device is read with it.</p>
      )}
    </Form>
  );
}
