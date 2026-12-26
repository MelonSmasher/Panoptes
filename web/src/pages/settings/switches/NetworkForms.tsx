import { Code, ConnectError } from "@connectrpc/connect";
import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Checks, CodeField, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useDone } from "../../../parts/Section";
import { Mistake } from "../../../parts/useSubmit";
import { visible } from "../../../text/untrusted";
import { eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Eye, Login, ManagementNetwork, ManagementNetworkSettings, Named, Network } from "../data/types";
import { canListen, isOpen } from "./networks";

/** Changes a network that somebody has added. */
export function EditNetwork({ one, close }: { one: ManagementNetwork; close: () => void }) {
  // The network as it was when somebody opened this, while the list below goes on.
  const [opened] = useState(one);
  const update = useChange((api, settings: ManagementNetworkSettings) => api.updateManagementNetwork(one.id, settings, opened.revision));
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
          settings={{ ...opened.settings, sendsV2c: opened.sendsV2c ?? opened.settings.sendsV2c }}
          goesOn={opened.goesOn ?? (opened.since !== undefined)}
          onCancel={close}
          save={async (settings) => {
            const { settings: saved } = await update(settings).catch((err: unknown) => {
              if (ConnectError.from(err).code !== Code.Aborted) throw err;
              throw new Mistake("Somebody has changed this network since you opened it. Cancel, and edit it again.");
            });
            done(`Saved ${saved.cidr}.`);
            close();
          }}
        />
      )}
    </WithChoices>
  );
}

export function DeleteNetwork({ one, close }: { one: ManagementNetwork; close: () => void }) {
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
        done(`Panoptes no longer looks for gear in ${one.settings.cidr}.`);
        close();
      }}
    >
      <p>What was only found there isn't read any more, and keeps its history.</p>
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
        There's no eye yet. <Link to="/settings/eyes/add">Add an eye</Link>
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
  /** New gear there gets its logins by itself. */
  goesOn: boolean;
  onCancel(): void;
  save(settings: ManagementNetworkSettings): Promise<unknown>;
}

function NetworkForm({ action, busyAction, network, eyes, logins, settings, goesOn, onCancel, save }: FormProps) {
  const [loginIds, setLoginIds] = useState(settings.loginIds);
  // One that was revoked can't be kept, and nobody could untick it here.
  const current = settings.eyeIds.filter((id) => eyes.some((eye) => eye.id === id));
  const [eyeIds, setEyeIds] = useState(current.length === 0 && eyes.length === 1 ? [eyes[0]!.id] : current);
  const [several, setSeveral] = useState(eyeIds.length > 1);
  const eyeName = (eye: Eye) => `${visible(eye.name)} at ${visible(eye.site.name)}`;
  return (
    <Form
      action={action}
      busyAction={busyAction}
      onCancel={onCancel}
      submit={(field) =>
        save({ cidr: field("cidr").trim(), spaceId: field("space"), siteId: field("site"), loginIds, eyeIds, sendsV2c: logins.some((l) => loginIds.includes(l.id) && l.access.version === "v2c" && (settings.sendsV2c || (goesOn && !settings.loginIds.includes(l.id)))) })
      }
    >
      <CodeField label="Network" name="cidr" defaultValue={settings.cidr} placeholder="192.0.2.0/24" list="managed-ranges" autoFocus required />
      <datalist id="managed-ranges">
        {[...new Set(network.ranges.map((r) => r.settings.cidr))].map((cidr) => (
          <option key={cidr} value={visible(cidr)} />
        ))}
      </datalist>
        <Checks
          label="Logins"
          name="logins"
          options={logins.map((l) => ({ value: l.id, label: visible(l.name), hint: isOpen(l) ? canListen : undefined }))}
          value={loginIds}
          onChange={setLoginIds}
        />
      {(eyes.length > 1 || current.length === 0) && !several && (
        <>
          <SelectField label="Read by" name="eye" value={eyeIds[0] ?? ""} onChange={(event) => setEyeIds([event.target.value])} hint="An eye that can reach this network." required>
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
          {eyes.length > 1 && (
            <p>
              <button className="word" type="button" onClick={() => setSeveral(true)}>
                Add a second eye
              </button>
            </p>
          )}
        </>
      )}
      {several && <Checks label="Read by" name="eyes" options={eyes.map((eye) => ({ value: eye.id, label: eyeName(eye) }))} hint="Eyes that can reach this network." value={eyeIds} onChange={setEyeIds} />}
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
