import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Checks, SelectField, TextField } from "../../../parts/fields";
import { useKeptOptions } from "../../../parts/Kept";
import { Pivots } from "../../../parts/Pivots";
import { Entry } from "../../../parts/Section";
import type { Fields } from "../../../parts/useSubmit";
import { list } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { Ago } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useChange, useSettingsApi } from "../../settings/data/source";
import type { KeyExtra, LookupKey, NewLookupKey } from "../../settings/data/types";
import { Revoke } from "./parts";

const defaultPerMinute = 6000;
const mostPerMinute = 1_000_000;

const extras: { value: KeyExtra; label: string; hint: string; short: string }[] = [
  { value: "services", label: "Open ports, protocols and software", hint: "As CPEs, without banners, titles or certificates.", short: "open ports with their software" },
  { value: "vulnerabilities", label: "Known vulnerabilities", hint: "Without those that somebody has dismissed.", short: "known vulnerabilities" },
];

/** A key that only says who has an address. */
export function LookupKeyEntry({ of: key }: { of: LookupKey }) {
  const [first, ...others] = key.spaces;
  return (
    <Entry
      name={key.name}
      past={key.revoked !== undefined}
      actions={key.revoked ? [] : [{ name: "Revoke", panel: (close) => <RevokeKey of={key} close={close} /> }]}
    >
      <p>Look up an address</p>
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

/** What there is to choose for a new one, and what makes it. */
export function useNewLookupKey() {
  const create = useChange((api, key: NewLookupKey) => api.createKey(key));
  const network = useQuery(partQuery(useSettingsApi(), "network"));
  const spaces = useKeptOptions(network.data?.spaces ?? []);
  const [ticked, setTicked] = useState<string[]>();
  const [seen, setSeen] = useState<string[]>([]);
  // If there's only one, there's nothing to choose.
  const chosen = ticked ?? (spaces.length === 1 ? [spaces[0]!.id] : []);
  return {
    network,
    spaces,
    chosen,
    setChosen: setTicked,
    seen,
    setSeen,
    ready: chosen.length > 0,
    create(name: string, field: Fields) {
      const first = field("first") || chosen[0]!;
      return create({ name, spaces: [first, ...chosen.filter((id) => id !== first)], perMinute: Number(field("perMinute")), extras: extras.map((e) => e.value).filter((e) => seen.includes(e)) });
    },
  };
}

export function LookupKeyFields({ network, spaces, chosen, setChosen, seen, setSeen }: ReturnType<typeof useNewLookupKey>) {
  if (!network.data) {
    if (network.error) return <ErrorNotice error={network.error} onRetry={() => void network.refetch()} />;
    return <p role="status">Loading the address spaces…</p>;
  }
  if (spaces.length === 0) return <p>A key looks in an address space, and the first one comes with the first site.</p>;
  return (
    <>
      <Checks
        label="Where it can look"
        name="spaces"
        value={chosen}
        onChange={setChosen}
        options={spaces.map(({ id, name }) => ({ value: id, label: <Untrusted text={name} /> }))}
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
      <Checks label="What it gets to see besides who has an address" name="extras" value={seen} onChange={setSeen} options={extras} hint="This can't be changed later." />
      <TextField label="Addresses it can look up in a minute" name="perMinute" type="number" min={1} max={mostPerMinute} defaultValue={defaultPerMinute} required />
    </>
  );
}

function RevokeKey({ of: key, close }: { of: LookupKey; close: () => void }) {
  const revoke = useChange((api, id: string) => api.revokeKey(id));
  return <Revoke name={key.name} revoke={() => revoke(key.id)} close={close} what="Whatever uses it gets no more answers." />;
}
