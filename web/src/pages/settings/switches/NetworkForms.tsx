import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Checks, CodeField, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Keep, useForms, useKeptOptions } from "../../../parts/Kept";
import { useDone } from "../../../parts/Section";
import { useOpened, type Opened } from "../../../parts/useOpened";
import { visible } from "../../../text/untrusted";
import { eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Eye, Login, ManagementNetwork, ManagementNetworkSettings, Named, Network } from "../data/types";
import { canListen, isOpen } from "./networks";
import { networkSays } from "./networkSays";

/** Changes a network that somebody has added. */
export function EditNetwork({ one, close }: { one: ManagementNetwork; close: () => void }) {
  const api = useSettingsApi();
  const update = useChange((api, settings: ManagementNetworkSettings, revision?: string) => api.updateManagementNetwork(one.id, settings, revision));
  const done = useDone();
  const { data: logins } = useQuery(partQuery(api, "logins"));
  const opened = useOpened(
    { ...one, allLogins: logins?.all ?? [] },
    async () => {
      const [all, latest] = await Promise.all([api.managementNetworks(), api.logins().catch(() => undefined)]);
      const found = all.find(({ id }) => id === one.id);
      return found && { ...found, allLogins: latest?.all ?? [] };
    },
    (now) => networkSays(now, now.allLogins),
  );
  const { first } = opened;
  return (
    <WithChoices>
      {(network, eyes, logins, revoked) => (
        <NetworkForm
          action="Save the network"
          busyAction="Saving it…"
          network={network}
          eyes={eyes}
          logins={logins}
          settings={{ ...first.settings, sendsV2c: first.sendsV2c ?? first.settings.sendsV2c }}
          present={{ ...first, eyes: first.eyes.filter(({ id }) => first.settings.eyeIds.includes(id) && !revoked.includes(id)) }}
          goesOn={first.goesOn ?? (first.since !== undefined)}
          opened={opened}
          onCancel={close}
          save={async (settings) => {
            const { settings: saved } = await update(settings, opened.revision());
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

function WithChoices({ children }: { children(network: Network, eyes: Eye[], logins: Login[], revoked: string[]): ReactNode }) {
  const api = useSettingsApi();
  const { data: network } = useQuery(partQuery(api, "network"));
  const { data: eyes } = useQuery(eyesQuery(api));
  const { data: logins } = useQuery(partQuery(api, "logins"));
  // Somebody can revoke the last eye while a form is open.
  const [forms, onForms] = useForms();
  if (!network || !eyes || !logins) return null;
  const there = eyes.filter((eye) => eye.state !== "revoked");
  if (there.length === 0 && forms === 0) {
    return (
      <p>
        There's no eye yet. <Link to="/settings/eyes/add">Add an eye</Link>
      </p>
    );
  }
  return (
    <Keep onForms={onForms} gone={false}>
      {children(network, there, logins.all, eyes.filter((eye) => !there.includes(eye)).map(({ id }) => id))}
    </Keep>
  );
}

interface FormProps {
  action: string;
  busyAction: string;
  network: Network;
  eyes: Eye[];
  logins: Login[];
  settings: ManagementNetworkSettings;
  /** What's in the settings already, which the lists of choices can lack. */
  present: Pick<ManagementNetwork, "eyes" | "site" | "space" | "logins">;
  opened: Opened;
  /** New gear there gets its logins by itself. */
  goesOn: boolean;
  onCancel(): void;
  save(settings: ManagementNetworkSettings): Promise<unknown>;
}

function NetworkForm({ action, busyAction, network, eyes: there, logins: current, settings, present, opened, goesOn, onCancel, save }: FormProps) {
  const eyes = useKeptOptions<Named & { site?: Named }>(there, present.eyes);
  const sites = useKeptOptions<Named>(network.sites, [present.site]);
  const spaces = useKeptOptions<Named>(network.spaces, [present.space]);
  const logins = useKeptOptions<Named & { access?: Login["access"] }>(current, present.logins);
  const [loginIds, setLoginIds] = useState(settings.loginIds);
  // One that was revoked can't be kept, and nobody could untick it here.
  const [readBy] = useState(() => settings.eyeIds.filter((id) => eyes.some((eye) => eye.id === id)));
  const [eyeIds, setEyeIds] = useState(readBy.length === 0 && eyes.length === 1 ? [eyes[0]!.id] : readBy);
  const [several, setSeveral] = useState(eyeIds.length > 1);
  const eyeName = (eye: (typeof eyes)[number]) => `${visible(eye.name)}${eye.site ? ` at ${visible(eye.site.name)}` : ""}`;
  return (
    <Form
      action={action}
      busyAction={busyAction}
      onCancel={onCancel}
      opened={opened}
      submit={(field) =>
        save({ cidr: field("cidr").trim(), spaceId: field("space"), siteId: field("site"), loginIds, eyeIds, sendsV2c: logins.some((l) => loginIds.includes(l.id) && (l.access?.version ?? "v2c") === "v2c" && (settings.sendsV2c || (goesOn && !settings.loginIds.includes(l.id)))) })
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
          options={logins.map((l) => ({ value: l.id, label: visible(l.name), hint: l.access && isOpen({ access: l.access }) ? canListen : undefined }))}
          value={loginIds}
          onChange={setLoginIds}
        />
      {(eyes.length > 1 || readBy.length === 0) && !several && (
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
      {(sites.length > 1 || spaces.length > 1) && (
        <div className="form__pair">
          <Options label="Site" name="site" value={settings.siteId} options={sites} />
          {spaces.length > 1 && <Options label="Address space" name="space" value={settings.spaceId} options={spaces} />}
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
