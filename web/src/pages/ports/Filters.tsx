import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { SelectField, TextField } from "../../parts/fields";
import { useSettled } from "../../parts/useSettled";
import { visible } from "../../text/untrusted";
import { sitesQuery, useMapApi } from "../map/data/source";
import type { Named } from "../search/data/types";
import { freeDays, isVlan, type Chosen } from "./choices";
import { switchesQuery } from "./data/source";
import "../../parts/filterbar.css";

interface Props {
  chosen: Chosen;
  /** What the switch and the site that are chosen are called, if that's known. */
  names: { switch?: Named; site?: Named };
  choose(values: Partial<Chosen>): void;
}

/** What else ports can be asked for. */
export function Filters({ chosen, names, choose }: Props) {
  const map = useMapApi();
  const { data: sites } = useQuery(sitesQuery(map));
  const read = sites?.filter((s) => s.polled > 0) ?? [];
  // With a single site, there's nothing to choose.
  const siteId = chosen.site || (read.length === 1 ? read[0]!.id : "");
  const { data: switches = [] } = useQuery({ ...switchesQuery(map, siteId), enabled: siteId !== "" });
  return (
    <form className="filterbar" role="search" aria-label="Filter the ports" onSubmit={(event) => event.preventDefault()}>
      {(read.length > 1 || chosen.site) && (
        // Another site has other switches.
        <SelectField label="Site" name="site" value={chosen.site} onChange={(e) => choose({ site: e.target.value, switch: "" })}>
          <option value="">Every site</option>
          {withChosen(read, chosen.site, names.site).map(option)}
        </SelectField>
      )}
      <SelectField label="Switch" name="switch" value={chosen.switch} onChange={(e) => choose({ switch: e.target.value })}>
        <option value="">Every switch</option>
        {withChosen(switches, chosen.switch, names.switch).map(option)}
        {siteId === "" && read.length > 1 && <option disabled>Choose a site to see its switches</option>}
      </SelectField>
      <VlanField value={chosen.vlan} onChange={(vlan) => choose({ vlan })} />
      <SettledField label="Neighbor" name="neighbor" placeholder="A name or a MAC address" value={chosen.neighbor} onChange={(neighbor) => choose({ neighbor })} />
      <SelectField label="Free for at least" name="free" value={chosen.free} onChange={(e) => choose({ free: e.target.value, state: "" })}>
        <option value="">Free or not</option>
        {freeDays.map((days) => (
          <option key={days} value={days}>
            {days} days
          </option>
        ))}
      </SelectField>
      <SelectField label="Ends that don't match" name="differ" value={chosen.differ} onChange={(e) => choose({ differ: e.target.value })}>
        <option value="">Matching or not</option>
        <option value="any">In anything</option>
        <option value="vlan">In their VLANs</option>
        <option value="speed">In their speed</option>
        <option value="duplex">In their duplex mode</option>
      </SelectField>
    </form>
  );
}

const option = ({ id, name }: Named) => (
  <option key={id} value={id}>
    {visible(name)}
  </option>
);

/** What a link has chosen stays in the list, even if nobody knows its name. */
const withChosen = (all: Named[], id: string, known?: Named): Named[] => (id && !all.some((one) => one.id === id) ? [...all, { id, name: known?.name || "The chosen one" }] : all);

interface TypedProps {
  label: string;
  name: string;
  placeholder?: string;
  value: string;
  onChange(value: string): void;
}

/** A field that waits until somebody has stopped typing. */
export function SettledField({ value, onChange, ...field }: TypedProps) {
  const [text, setText] = useTyped(value, onChange);
  return <TextField {...field} type="search" maxLength={200} value={text} onChange={(event) => setText(event.target.value)} />;
}

function VlanField({ value, onChange }: { value: string; onChange(value: string): void }) {
  const [text, setText] = useTyped(value, onChange, isVlan);
  const wrong = text.trim() !== "" && !isVlan(text.trim());
  return <TextField label="VLAN" name="vlan" type="search" inputMode="numeric" placeholder="1 to 4094" value={text} aria-invalid={wrong || undefined} hint={wrong ? "A number from 1 to 4094" : undefined} onChange={(event) => setText(event.target.value)} />;
}

/** What's being typed, which only counts once it makes sense. When the address changes, such as with the back button, the field follows. */
function useTyped(value: string, onChange: (value: string) => void, makesSense: (text: string) => boolean = () => true): [string, (text: string) => void] {
  const [text, setText] = useState(value);
  const settled = useSettled(text, 300).trim();
  useEffect(() => {
    if (settled !== value && (settled === "" || makesSense(settled))) onChange(settled);
    // Only what's typed here changes it.
  }, [settled]);
  useEffect(() => setText((text) => (text.trim() === value ? text : value)), [value]);
  return [text, setText];
}
