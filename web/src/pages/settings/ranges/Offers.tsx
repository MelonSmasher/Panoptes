import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Entries, Entry, Part, useDone } from "../../../parts/Section";
import { explainFailure } from "../../../parts/useSubmit";
import { counted, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { OfferDoubt, RangeOffer } from "../data/types";
import { EyeGuard, PortScans } from "./PortScans";
import { AddRange } from "./RangeForm";
import "./ranges.css";

const place = "known-networks";

const useOffers = () => useQuery(partQuery(useSettingsApi(), "rangeOffers")).data;

const isOpen = (offer: RangeOffer) => !offer.dismissed;

/** Two address spaces can have the same network. */
const keyOf = ({ space, settings }: RangeOffer) => `${space.id} ${settings.cidr}`;

/** Says above the ranges that there's more to add. */
export function MoreNetworks() {
  const open = useOffers()?.offers.filter(isOpen).length ?? 0;
  if (open === 0) return null;
  return (
    <p className="ranges__more-networks">
      Your routers know {counted(open, "network")} that nobody looks at. <a href={`#${place}`}>{open === 1 ? "Look at it" : "Look at them"}</a>
    </p>
  );
}

/** The networks that routers know and no range has. What's ticked is added in one go, exactly as it's shown. */
export function Offers({ spaces }: { spaces: number }) {
  const known = useOffers();
  const [ticks, setTicks] = useState<Record<string, boolean>>({});
  const [failed, setFailed] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const done = useDone();
  const add = useChange(async (api, chosen: RangeOffer[]) => {
    const added: RangeOffer[] = [];
    const errors: Record<string, string> = {};
    // One after the other, so that each is checked with those before it in place.
    for (const one of chosen) {
      try {
        await api.createRange(one.settings);
        added.push(one);
      } catch (err) {
        errors[keyOf(one)] = explainFailure(err).message;
      }
    }
    return { added, errors };
  });
  if (!known || known.offers.length + known.provider.length === 0) return null;
  const open = known.offers.filter(isOpen);
  const dismissed = known.offers.filter((o) => !isOpen(o));
  const ticked = (o: RangeOffer) => ticks[keyOf(o)] ?? o.chosen;
  const chosen = open.filter(ticked);

  async function addChosen() {
    setBusy(true);
    try {
      const { added, errors } = await add(chosen);
      setFailed(errors);
      if (added.length > 0) done(`Added ${list(added.map((o) => o.settings.cidr))}. ${list([...new Set(added.map((o) => o.eye.name))])} will look there within seconds.`);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div id={place}>
      <Part title="Networks your routers know" intro="The routers that Panoptes reads are in these networks, and no range has them. Nothing is sent there until you add them.">
        {open.length > 0 && (
          <>
            <Entries>
              {open.map((one) => (
                <OfferEntry
                  key={keyOf(one)}
                  offer={one}
                  spaces={spaces}
                  error={failed[keyOf(one)]}
                  tick={
                    <input
                      type="checkbox"
                      aria-label={`Add ${visible(one.settings.cidr)}`}
                      checked={ticked(one)}
                      disabled={busy}
                      onChange={(event) => setTicks({ ...ticks, [keyOf(one)]: event.target.checked })}
                    />
                  }
                />
              ))}
            </Entries>
            <div className="ranges__add-known">
              <button type="button" className="button" disabled={busy || chosen.length === 0} onClick={() => void addChosen()}>
                {busy ? "Adding…" : chosen.length === 0 ? "Tick a network to add it" : `Add ${counted(chosen.length, "network")}`}
              </button>
              {chosen.length > 0 && <p>{whatHappens(chosen)}</p>}
            </div>
          </>
        )}
        {known.provider.length > 0 && (
          <p className="entry__aside">
            {list(known.provider)} {known.provider.length === 1 ? "isn't" : "aren't"} offered, because a router reaches the internet through {known.provider.length === 1 ? "it" : "them"}. If you want{" "}
            {known.provider.length === 1 ? "it" : "them"} scanned anyway, add a range.
          </p>
        )}
        {dismissed.length > 0 && (
          <details className="more">
            <summary>Dismissed ({dismissed.length})</summary>
            <Entries>
              {dismissed.map((one) => (
                <OfferEntry key={keyOf(one)} offer={one} spaces={spaces} />
              ))}
            </Entries>
          </details>
        )}
      </Part>
    </div>
  );
}

/** What adding them sets off. It's the last thing to read before it does. */
function whatHappens(chosen: RangeOffer[]): string {
  const addresses = chosen.reduce((all, o) => all + o.addresses, 0);
  const scanned = chosen.filter((o) => o.scans.state === "scanned" || o.scans.state === "partly").length;
  const ports = scanned === 0 ? "No worker port-scans the devices there." : scanned === chosen.length ? "A worker port-scans the devices that turn up." : `A worker port-scans the devices that turn up in ${scanned} of them.`;
  return `That sends something to each of ${addresses.toLocaleString("en-US")} addresses. ${ports}`;
}

function OfferEntry({ offer, spaces, tick, error }: { offer: RangeOffer; spaces: number; tick?: ReactNode; error?: string }) {
  const dismiss = useChange((api, spaceId: string, cidr: string) => api.dismissOffer(spaceId, cidr));
  const restore = useChange((api, spaceId: string, cidr: string) => api.restoreOffer(spaceId, cidr));
  const done = useDone();
  const { settings, router, eye, space, scans, guardLacks } = offer;
  const { cidr, reach } = settings;
  // A router often repeats the interface's name as its description.
  const names = [offer.vlanName, offer.alias].filter((name) => name && name !== offer.interface);
  const calls = [...names, offer.vlan ? `VLAN ${offer.vlan}` : offer.interface].filter(Boolean).join(", ");
  const blocked = scans.state === "guarded" || scans.state === "partly";
  return (
    <Entry
      name={cidr}
      title={<span className="mono">{cidr}</span>}
      tick={tick}
      past={!tick}
      actions={[
        { name: tick ? "Change first" : "Add", panel: (close) => <AddRange offer={settings} close={close} /> },
        tick
          ? {
              name: "Dismiss",
              run: async () => {
                await dismiss(space.id, cidr);
                done(`${cidr} isn't offered any more.`);
              },
            }
          : { name: "Restore", run: async () => void (await restore(space.id, cidr)) },
      ]}
    >
      <p>
        {calls && (
          <>
            <Untrusted text={calls} /> on{" "}
          </>
        )}
        <Untrusted text={router.name} />. {counted(offer.addresses, "address", "addresses")}.
      </p>
      <p className="entry__aside">
        <Untrusted text={eye.name} /> {reach.kind === "attached" ? <>is on it with <Untrusted text={reach.interface} /></> : <>reaches it through <Untrusted text={router.name} />, at {reach.anchor}</>}
        {spaces > 1 && (
          <>
            , in the address space <Untrusted text={space.name} />
          </>
        )}
        .
      </p>
      {offer.doubts.map((doubt) => (
        <p key={doubt} className="ranges__doubt">
          <Untrusted text={doubtWords(doubt, offer)} />
        </p>
      ))}
      {!blocked && scans.state !== "scanned" && <PortScans scans={scans} />}
      {(guardLacks || blocked) && (
        <details className="more">
          <summary>A host has to let {guardLacks ? "the eye" : "the worker"} in first</summary>
          {guardLacks && <EyeGuard eye={eye} change={guardLacks} />}
          {blocked && <PortScans scans={scans} />}
        </details>
      )}
      {error && (
        <p className="form__error" role="alert">
          {cidr} wasn't added: <Untrusted text={error} />
        </p>
      )}
    </Entry>
  );
}

function doubtWords(doubt: OfferDoubt, { router, eye, addresses }: RangeOffer): string {
  switch (doubt) {
    case "provider":
      return `It may lead to your internet provider: ${router.name} doesn't say which network does, or this one is called like it.`;
    case "size":
      return addresses > 256 ? "It's a large network, and something is sent to every address." : "A network this small is often a line to somebody else, such as a partner.";
    case "exclusion":
      return "A part of it is excluded, and stays that way.";
    case "same_network":
      return `It may be another network with the same addresses: ${eye.name} hasn't met ${router.name} there.`;
    case "host":
      return `The host of ${eye.name} uses some of these addresses for something else, such as containers.`;
    case "too_much":
      return `With the others, it's more than ${eye.name} can sweep in time.`;
    case "unknown":
      return "The server has a doubt about it that this page is too old to know. Reload the page.";
  }
}
