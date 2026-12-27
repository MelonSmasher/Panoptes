import { useQuery } from "@tanstack/react-query";
import { Fragment, type ReactNode } from "react";
import { Part } from "../../../parts/Section";
import { counted, duration } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { scansBySiteQuery, useSettingsApi } from "../data/source";
import type { Named, SiteScans, Worker } from "../data/types";
import "./workers.css";

export const useScansBySite = (): SiteScans[] => useQuery(scansBySiteQuery(useSettingsApi())).data ?? [];

const number = (n: number) => n.toLocaleString("en");

/** Whether the sites have a part of their own. With one site and nothing chosen, it would say what the workers say. */
export const showsSites = (sites: SiteScans[], workers: Worker[]) => sites.filter((s) => s.site).length > 1 || workers.some((w) => w.sites.length > 0);

/** How far the scans are at each site, and who does them. All bars have the same scale, so a large site looks like one. */
export function BySite({ sites, workers }: { sites: SiteScans[]; workers: Worker[] }) {
  const all = sites.filter((s) => s.devices > 0 || s.site);
  const most = Math.max(1, ...all.map((s) => s.devices));
  if (!showsSites(sites, workers)) return null;
  return (
    <Part title="Scans by site" intro="Solid is what was scanned in the last 24 hours.">
      <ul className="bysite">
        {all.map((s) => (
          <li key={s.site?.id ?? ""} className="bysite__site">
            <h3 className="bysite__name">{s.site ? <Pivot filter="site" value={s.site.name} /> : "At no site"}</h3>
            <div className="bysite__how">
              {s.devices > 0 && (
                <span className={s.scanned < s.devices ? "bysite__bar bysite__bar--open" : "bysite__bar"} aria-hidden="true" style={{ width: `max(0.75rem, ${(s.devices / most) * 100}%)` }}>
                  {s.byWorker.map(({ worker, devices }) => (
                    <span key={worker.id} style={{ width: `${(Math.min(devices, s.devices) / s.devices) * 100}%` }} />
                  ))}
                </span>
              )}
              <Words of={s} known={Boolean(s.site)} workers={workers} />
            </div>
            <p className="bysite__count">
              {s.devices > 0 && (
                <>
                  <span className="bysite__scanned">{number(s.scanned)}</span> of {number(s.devices)}
                </>
              )}
            </p>
          </li>
        ))}
      </ul>
    </Part>
  );
}

const are = (those: Named[], one: string, several: string) => (
  <>
    <Each of={those.map((w) => ["", w.name])} /> {those.length === 1 ? one : several}
  </>
);

function Words({ workers, known, of }: { of: SiteScans; known: boolean; workers: Worker[] }) {
  const { devices, scanned, waiting, waitingSince, underway, byWorker, inCharge } = of;
  if (devices === 0 && !known) return null;
  const longest = waitingSince ? Math.max(0, (Date.now() - waitingSince.getTime()) / 1000) : 0;
  const did = new Set(byWorker.map(({ worker }) => worker.id));
  // Whoever did it lately, does it. Unless somebody else does since then, that's all there is to say.
  const now = inCharge.filter(({ id }) => {
    const w = workers.find((w) => w.id === id);
    return !w?.waitsForGuard && w?.state !== "offline" && w?.state !== "waiting";
  });
  const news = now.length > 0 && (scanned === 0 || now.length !== did.size || now.some((w) => !did.has(w.id)));
  const trouble = whyNobody(of, known, workers);
  return (
    <>
      <p>
        {devices === 0 ? "No device to scan here yet" : scanned === 0 ? "None scanned in the last 24 hours" : byWorker.length === 1 ? <>By <Untrusted text={byWorker[0]!.worker.name} /></> : <Each of={byWorker.map(({ worker, devices }) => [`${number(devices)} by`, worker.name])} />}
        {underway > 0 && `. ${number(underway)} being scanned`}
        {waiting > 0 && `. ${number(waiting)} waiting${longest >= 60 ? (waiting === 1 ? ` for ${duration(longest)}` : `, the longest for ${duration(longest)}`) : ""}`}
        {news && !trouble && <>. {are(now, "scans", "scan")} here now</>}
      </p>
      {trouble && <p className="entry__alarm">{trouble}</p>}
    </>
  );
}

/** Why nobody scans at a site, or only somebody else does, or nothing if all is well. */
function whyNobody({ devices, scanned, inCharge, own, ownSilentSince, standIn, nobodyIn }: SiteScans, known: boolean, workers: Worker[]): ReactNode {
  // Choosing a site doesn't help there. It could even take the worker away from the sites that it does have.
  const forNobody = nobodyIn.filter((s) => !workers.some((w) => w.state !== "revoked" && w.state !== "not_enrolled" && w.spaces.some(({ id }) => id === s.id)));
  if (forNobody.length > 0 && (inCharge.length === 0 || devices > 0)) {
    return (
      <>
        Nobody scans {inCharge.length === 0 ? (known ? "this site" : "these") : "all of it"}, because no worker is for the address {forNobody.length === 1 ? "space" : "spaces"}{" "}
        <Each of={forNobody.map((s) => ["", s.name])} />. Choose {forNobody.length === 1 ? "it" : "them"} for one under “Edit”
      </>
    );
  }
  if (inCharge.length === 0) {
    if (known) return "Nobody scans this site, because every worker is only for others. Choose it for one of them under “Edit”";
    // A worker of some site scans those whose networks its firewall guard opens.
    if (scanned >= devices) return null;
    return scanned === 0 ? "Nobody scans them: their networks are in no range" : "Nobody scans the others: their networks are in no range";
  }
  const called = (id: string) => workers.find((w) => w.id === id);
  if (ownSilentSince) {
    // Not known for a worker that isn't in the list yet.
    const forAll = (id: string) => called(id) && (called(id)!.sites.length === 0 || called(id)!.ignoresSites === true);
    const missing = inCharge.filter((w) => forAll(w.id) !== true && called(w.id)?.state !== "online"); // one can be there in another address space
    return (
      <>
        {own ? are(missing, "was", "were") : "The site's own worker was"} last heard <Ago date={ownSilentSince} />
        {!own ? <>, so {are(inCharge.filter((w) => forAll(w.id) !== false), "scans", "scan")} here until it's back</> : !standIn ? (
          ", and there's no worker without sites to take over"
        ) : (
          Date.now() - ownSilentSince.getTime() < 3_600_000 && ". After an hour, workers without sites take over"
        )}
      </>
    );
  }
  const states = inCharge.map(({ id }) => called(id));
  if (states.every((w) => w?.waitsForGuard || w?.state === "offline" || w?.state === "waiting")) {
    const guarded = inCharge.filter((_, i) => states[i]?.waitsForGuard);
    const fresh = inCharge.filter((_, i) => states[i]?.state === "waiting");
    return (
      <>
        Nobody scans here now:{" "}
        {guarded.length > 0
          ? are(guarded, "waits for the firewall guard on its host", "wait for the firewall guard on their hosts")
          : fresh.length > 0
            ? are(fresh, "has enrolled and hasn't been heard from yet", "have enrolled and haven't been heard from yet")
            : are(inCharge, "is offline", "are offline")}
      </>
    );
  }
  if (nobodyIn.length > 0 && devices > 0) {
    return (
      <>
        Nobody scans its devices in <Each of={nobodyIn.map((s) => ["", s.name])} />, because no worker for {nobodyIn.length === 1 ? "that address space" : "those address spaces"} is for this site
      </>
    );
  }
  return null;
}

/** Names, each with what goes before it. */
function Each({ of }: { of: [before: string, name: string][] }): ReactNode {
  return of.map(([before, name], i) => (
    <Fragment key={name}>
      {i > 0 && (i === of.length - 1 ? " and " : ", ")}
      {before && `${before} `}
      <Untrusted text={name} />
    </Fragment>
  ));
}

/** What a worker has done lately, and what waits for it, site by site. */
export function Done({ worker, sites }: { worker: Worker; sites: SiteScans[] }) {
  const one = sites.filter((s) => s.site).length < 2;
  const at = (n: number, { site }: SiteScans) => ({ key: site?.id ?? "", n, name: site?.name });
  const did = sites.flatMap((s) => s.byWorker.filter((b) => b.worker.id === worker.id).map((b) => at(b.devices, s)));
  const waits = sites.filter((s) => s.waiting > 0 && s.inCharge.some((w) => w.id === worker.id)).map((s) => at(s.waiting, s));
  if (did.length === 0 && waits.length === 0) return null;
  const sum = (those: typeof did) => those.reduce((all, { n }) => all + n, 0);
  const places = (those: typeof did) =>
    one
      ? counted(sum(those), "device")
      : those.map(({ key, n, name }, i) => (
          <Fragment key={key}>
            {i > 0 && (i === those.length - 1 ? " and " : ", ")}
            {i === 0 ? counted(n, "device") : number(n)} {name ? <>at <Untrusted text={name} /></> : "at no site"}
          </Fragment>
        ));
  return (
    <p>
      {did.length > 0 && <>Scanned {places(did)} in the last 24 hours</>}
      {waits.length > 0 && (
        <>
          {did.length > 0 && ". "}
          {places(waits)} {sum(waits) === 1 ? "waits" : "wait"} for it
        </>
      )}
    </p>
  );
}
