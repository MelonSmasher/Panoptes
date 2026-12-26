import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Checks, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Pivots } from "../../../parts/Pivots";
import { Entries, Entry, Section } from "../../../parts/Section";
import { list } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { Ago } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { CreatedKey, KeyExtra, LookupKey, Named, NewLookupKey } from "../data/types";
import { Loaded } from "../parts";
import { Revoke, Secret } from "./parts";

const defaultPerMinute = 6000;
const mostPerMinute = 1_000_000;

const extras: { value: KeyExtra; label: string; hint: string; short: string }[] = [
  { value: "services", label: "Open ports, protocols and software", hint: "As CPEs, without banners, titles or certificates.", short: "open ports with their software" },
  { value: "vulnerabilities", label: "Known vulnerabilities", hint: "Without those that somebody has dismissed.", short: "known vulnerabilities" },
];

/** The keys that programs use to ask who has an address. */
export function Keys() {
  const api = useSettingsApi();
  return (
    <Section
      title="Lookup keys"
      intro="With a key, a firewall, log collector or script can ask which device has an address."
      add={{ name: "Create a key", panel: (close) => <CreateKey close={close} /> }}
    >
      <Loaded query={partQuery(api, "keys")} what="the lookup keys">
        {(keys) => {
          const [working, revoked] = [keys.filter((k) => !k.revoked), keys.filter((k) => k.revoked)];
          return (
            <>
              {working.length > 0 ? (
                <Entries>
                  {working.map((key) => (
                    <Key key={key.id} of={key} />
                  ))}
                </Entries>
              ) : (
                <Notice title="No program can look anything up" />
              )}
              {revoked.length > 0 && (
                <details className="more">
                  <summary>Revoked keys ({revoked.length})</summary>
                  <Entries>
                    {revoked.map((key) => (
                      <Key key={key.id} of={key} />
                    ))}
                  </Entries>
                </details>
              )}
            </>
          );
        }}
      </Loaded>
    </Section>
  );
}

function Key({ of: key }: { of: LookupKey }) {
  const [first, ...others] = key.spaces;
  return (
    <Entry
      name={key.name}
      past={key.revoked !== undefined}
      actions={key.revoked ? [] : [{ name: "Revoke", panel: (close) => <RevokeKey of={key} close={close} /> }]}
    >
      <p>
        Looks in {first && <Pivot filter="aspace" value={first.name} />}
        {others.length > 0 && (
          <>
            , and in <Pivots filter="aspace" of={others} /> when asked to
          </>
        )}
        . Up to {key.perMinute.toLocaleString("en")} addresses a minute.
        {key.extras.length > 0 && ` It also sees ${list(extras.filter((e) => key.extras.includes(e.value)).map((e) => e.short))}.`}
      </p>
      {key.paused && !key.revoked && <p className="entry__alarm">It pauses until whoever made it is an administrator again.</p>}
      <p className="entry__aside">
        Created <Ago date={key.created} />, {key.lastUsed ? <>last used <Ago date={key.lastUsed} /></> : "never used"}
        {key.revoked && (
          <>
            , revoked <Ago date={key.revoked} />
          </>
        )}
      </p>
    </Entry>
  );
}

function CreateKey({ close }: { close: () => void }) {
  const network = useQuery(partQuery(useSettingsApi(), "network"));
  const [created, setCreated] = useState<CreatedKey>();
  if (created) {
    const { key, secret } = created;
    return <Secret name={key.name} secret={secret} example={`curl -H "Authorization: Bearer ${secret}" ${window.location.origin}/api/v1/lookup/192.0.2.10`} close={close} />;
  }
  if (!network.data) {
    if (network.error) return <ErrorNotice error={network.error} onRetry={() => void network.refetch()} />;
    return <p role="status">Loading the address spaces…</p>;
  }
  const { spaces } = network.data;
  if (spaces.length === 0) {
    return <p>A key looks in an address space, and the first one comes with the first site.</p>;
  }
  return <KeyForm spaces={spaces} onCreated={setCreated} close={close} />;
}

function KeyForm({ spaces, onCreated, close }: { spaces: Named[]; onCreated(created: CreatedKey): void; close: () => void }) {
  const create = useChange((api, key: NewLookupKey) => api.createKey(key));
  const [chosen, setChosen] = useState(spaces.length === 1 ? [spaces[0]!.id] : []);
  const [seen, setSeen] = useState<string[]>([]);
  return (
    <Form
      action="Create the key"
      busyAction="Creating it…"
      onCancel={close}
      disabled={chosen.length === 0}
      submit={async (field) => {
        const first = field("first") || chosen[0]!;
        onCreated(
          await create({
            name: field("name").trim(),
            spaces: [first, ...chosen.filter((id) => id !== first)],
            perMinute: Number(field("perMinute")),
            extras: extras.map((e) => e.value).filter((e) => seen.includes(e)),
          }),
        );
      }}
    >
      <TextField label="What it's for" name="name" placeholder="Perimeter firewall" maxLength={100} required autoFocus />
      <Checks
        label="Where it can look"
        name="spaces"
        value={chosen}
        onChange={setChosen}
        options={spaces.map(({ id, name }) => ({ value: id, label: <Untrusted text={name} /> }))}
        hint="It gets no answers about any other address space."
      />
      {chosen.length > 1 && (
        <SelectField label="Where it looks if a request doesn't say" name="first">
          {spaces
            .filter(({ id }) => chosen.includes(id))
            .map(({ id, name }) => (
              <option key={id} value={id}>
                {visible(name)}
              </option>
            ))}
        </SelectField>
      )}
      <Checks
        label="What it gets to see besides who has an address"
        name="extras"
        value={seen}
        onChange={setSeen}
        options={extras}
        hint="This can't be changed later."
      />
      <TextField
        label="Addresses it can look up in a minute"
        name="perMinute"
        type="number"
        min={1}
        max={mostPerMinute}
        defaultValue={defaultPerMinute}
        required
      />
    </Form>
  );
}

function RevokeKey({ of: key, close }: { of: LookupKey; close: () => void }) {
  const revoke = useChange((api, id: string) => api.revokeKey(id));
  return <Revoke name={key.name} revoke={() => revoke(key.id)} close={close} what="Whatever uses it gets no more answers." />;
}
