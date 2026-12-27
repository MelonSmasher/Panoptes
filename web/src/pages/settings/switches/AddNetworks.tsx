import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import { Link, useNavigate } from "react-router";
import { Choices, LinesField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Section } from "../../../parts/Section";
import { Mistake } from "../../../parts/useSubmit";
import { counted } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Login, ManagementNetwork, Network, NewNetworks } from "../data/types";
import { inNetwork } from "./addresses";
import { useCredentials } from "./Credentials";
import { guessMany, type KindOfSwitch } from "./kinds";
import { useReads } from "./Networks";
import { isOpen, overlap, readNetworks, sorted } from "./networks";
import "./find.css";

export function AddNetworks() {
  const reads = useReads();
  return (
    <Section title="Add networks" intro={<><p>Panoptes finds the switches, routers and access points there{reads && " and reads them with this login"}.</p><p><Link to="/settings/switches">Back to the network gear</Link></p></>}>
      <NetworksForm />
    </Section>
  );
}

/** A login, and the networks that it's for. That's all it takes. */
export function NetworksForm() {
  const api = useSettingsApi();
  const network = useQuery(partQuery(api, "network")).data;
  const eyes = useQuery(eyesQuery(api)).data?.filter((eye) => eye.state !== "revoked");
  const logins = useQuery(partQuery(api, "logins")).data?.all;
  const added = useQuery(partQuery(api, "managementNetworks")).data;
  const heard = useQuery(partQuery(api, "suggestions"));
  if (!network || !eyes || !logins || !added || heard.isPending) return <p role="status">Loading your networks…</p>;
  if (eyes.length === 0) {
    return (
      <Notice title="There's no eye yet">
        <p>
          An eye finds and reads the gear. <Link to="/settings/eyes/add">Add an eye</Link>
        </p>
      </Notice>
    );
  }
  return <Fields network={network} logins={logins} added={added} likely={guessMany(heard.data?.open ?? [])} />;
}

/** The networks that Panoptes knows of, those with the most network gear first. */
function usePlaces(network: Network, added: ManagementNetwork[]) {
  const api = useSettingsApi();
  const offers = useQuery(partQuery(api, "rangeOffers")).data?.offers ?? [];
  const heard = useQuery(partQuery(api, "suggestions")).data?.open ?? [];
  const read = useQuery(partQuery(api, "switches")).data ?? [];
  return [...network.ranges, ...offers.filter((o) => !o.dismissed)]
    .map(({ settings, space }) => ({ cidr: settings.cidr, space, key: `${space.id} ${settings.cidr}` }))
    .filter(({ cidr, key }, i, all) => !cidr.includes(":") && all.findIndex((p) => p.key === key) === i && !added.some((m) => `${m.space.id} ${m.settings.cidr}` === key))
    .map((p) => {
      const known = new Set([
        ...read.filter((s) => s.space.id === p.space.id).map((s) => s.settings.address),
        ...heard.filter((s) => !s.settings.spaceId || s.settings.spaceId === p.space.id).flatMap((s) => s.addresses),
      ]);
      return { ...p, count: [...known].filter((ip) => inNetwork(ip, p.cidr)).length };
    })
    .sort((a, b) => b.count - a.count);
}

const fresh = "fresh";
/** Of the networks that are known, more than these are folded away. */
const mostPlaces = 8;

function Fields({ network, logins, added, likely }: { network: Network; logins: Login[]; added: ManagementNetwork[]; likely?: KindOfSwitch }) {
  const places = usePlaces(network, added);
  const [original] = useState(added);
  const [loginId, setLoginId] = useState(logins[0]?.id ?? fresh);
  const [chosen, setChosen] = useState<string[]>([]);
  const gone = chosen.filter((key) => !places.some((p) => p.key === key));
  const credentials = useCredentials({ isNew: true, forNetwork: true, likely });
  const add = useChange((api, what: NewNetworks) => api.addNetworks(what));
  const navigate = useNavigate();
  const several = network.spaces.length > 1;
  const option = (p: (typeof places)[number]) => ({
    value: p.key,
    label: <><span className="mono">{visible(p.cidr)}</span>{several && <> in <Untrusted text={p.space.name} name /></>}</>,
    hint: p.count > 0 ? `${p.count} known there` : undefined,
  });
  const toggle = (key: string) => setChosen(chosen.includes(key) ? chosen.filter((k) => k !== key) : [...chosen, key]);
  const id = useId();
  return (
    <div className="panel panel--networks">
      <Form
        action="Save"
        busyAction="Saving…"
        submit={async (field) => {
          if (gone.length) throw new Mistake("A network you selected has changed. Check your selection before saving.", "more");
          if (loginId !== fresh && !logins.some((l) => l.id === loginId)) throw new Mistake("That login is no longer here. Choose another one.");
          const ticked = places.filter((p) => chosen.includes(p.key));
          const typed = readNetworks(field("more"), "more");
          if (ticked.length + typed.length === 0) throw new Mistake("Tick a network, or type one here.", "more");
          // What's typed is where Panoptes knows such a network, and otherwise where the first eye is.
          const spaceOf = (cidr: string) => {
            const ids = new Set(network.ranges.filter((r) => r.settings.cidr === cidr).map((r) => r.space.id));
            if (ids.size > 1) throw new Mistake(`${cidr} is in more than one address space. Select it above instead.`, "more");
            return [...ids][0] ?? "";
          };
          const wanted = Map.groupBy([...ticked.map((p) => ({ cidr: p.cidr, spaceId: p.space.id })), ...typed.map((cidr) => ({ cidr, spaceId: several ? spaceOf(cidr) : (network.spaces[0]?.id ?? "") }))], (n) => n.spaceId);
          const request = (known: ManagementNetwork[]) => [...wanted].flatMap(([spaceId, some]) => sorted(some.map((n) => n.cidr), known.filter((m) => m.space.id === spaceId).map((m) => m.settings.cidr)).map((cidr) => ({ cidr, spaceId })));
          const networks = request(added);
          if (JSON.stringify(networks) !== JSON.stringify(request(original))) throw new Mistake("These networks changed while you were typing. Check the addresses before saving.", "more");
          if (networks.length > 250) throw new Mistake("Save up to 250 networks at a time.", "more");
          if (networks.length === 0) {
            const wantedToo = [...wanted].flatMap(([spaceId, some]) => added.filter((m) => m.leftAloneAt && m.space.id === spaceId && some.some((n) => overlap(n.cidr, m.settings.cidr))));
            throw new Mistake(wantedToo[0] ? `${wantedToo[0].settings.cidr} is left alone. Choose "Look for gear here again" next to it.` : "Panoptes looks for gear there already.", "more");
          }
          const made = await add({ login: loginId === fresh ? { name: field("login").trim() || "Network gear", access: credentials.read(field) } : { id: loginId }, networks });
          void navigate("/settings/switches", { state: { added: made.map((m) => m.id) } });
        }}
      >
        {logins.length > 0 && (
          <Choices
            label="Login"
            name="which"
            type="radio"
            chosen={[loginId]}
            onChange={setLoginId}
            options={[...logins.map((l) => ({ value: l.id, label: <Untrusted text={l.name} name />, hint: isOpen(l) ? "Whoever can listen in these networks can read it." : l.switches.length > 0 ? `${counted(l.switches.length, "device")} ${l.switches.length === 1 ? "takes" : "take"} it` : undefined })), { value: fresh, label: "A new one" }]}
          />
        )}
        {loginId === fresh && (
          <>
            {credentials.fields}
            <TextField label="What to call it here" name="login" placeholder="Network gear" maxLength={100} />
          </>
        )}
        {gone.map((key) => <label key={key}><input type="checkbox" checked onChange={() => toggle(key)} /> <Untrusted text={key.slice(key.indexOf(" ") + 1)} /> is no longer available. Clear this selection to continue.</label>)}
        {places.length > 0 && <Choices label="Networks" name="places" type="checkbox" chosen={chosen} onChange={toggle} options={places.slice(0, mostPlaces).map(option)} />}
        {places.length > mostPlaces && (
          <details className="more">
            <summary id={id}>{places.length - mostPlaces} more that Panoptes knows</summary>
            <Choices label="More networks" name="places" type="checkbox" chosen={chosen} onChange={toggle} options={places.slice(mostPlaces).map(option)} />
          </details>
        )}
        <LinesField label={places.length > 0 ? "Others" : "Networks"} name="more" placeholder={"192.0.2.0/24\n198.51.100.0/24"} hint="Up to 250 at a time." />
      </Form>
    </div>
  );
}
