import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { Tabs } from "../../../parts/Tabs";
import { dayWords, whenWords } from "../../../parts/dates";
import { called, capital, counted, list } from "../../../parts/words";
import { isGone } from "../../../api/errors";
import { Keep, useForms } from "../../../parts/Kept";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { TopBar } from "../../../shell/TopBar";
import { useTitle } from "../../../shell/useTitle";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { deviceQuery, likelySameQuery, vulnerabilitiesQuery } from "../data/queries";
import type { Device, SearchGap, SpeaksForOthers } from "../data/types";
import { Ago } from "../parts/Ago";
import { Pivot } from "../parts/Pivot";
import { Absence, isHere, nobodyLooks, notItself } from "../parts/presence";
import { RuleTags } from "../parts/RuleTags";
import { SameHint, SameNews, useDeciding, type Deciding } from "../parts/Same";
import { QueryBar } from "../query/QueryBar";
import { AutomaticTags } from "./AutomaticTags";
import { Delete } from "./Delete";
import { Days } from "./Days";
import { Name } from "./Name";
import { Network } from "./Network";
import { InShort } from "./InShort";
import { NewHere } from "./NewHere";
import { Overview } from "./Overview";
import { RawData } from "./RawData";
import { Scans } from "./Scans";
import { Searched } from "./Searched";
import { ServicePorts, Services, wasCut } from "./Services";
import { Timeline } from "./Timeline";
import { openCount, Vulnerabilities } from "./Vulnerabilities";
import { exploitedPorts, wrongWith } from "./wrong";
import "./device.css";

export default function DevicePage() {
  const { id = "", tab = "" } = useParams();
  const navigate = useNavigate();
  const { data: device, error, refetch } = useQuery(deviceQuery(useSearchApi(), id));
  useTitle(device ? titleOf(device) : "Device");
  const deciding = useDeciding();
  const [forms, onForms] = useForms();
  // What somebody is typing stays, whatever happens to the device.
  const stays = device !== undefined && forms > 0;
  const [deleted, setDeleted] = useState<{ id: string; name: string; stays: boolean; journalFailed: boolean }>();

  // A device that was merged answers to its old ID too. Links should have the current one,
  // unless somebody is typing in a form right now.
  const current = device?.id;
  useEffect(() => {
    if (current && current !== id && forms === 0) {
      void navigate(["/device", encodeURIComponent(current), tab].filter(Boolean).join("/"), { replace: true });
    }
  }, [current, id, tab, forms, navigate]);

  return (
    <>
      <TopBar>
        <QueryBar />
      </TopBar>
      {deleted?.id === id ? (
        <Notice heading="h1" title="It's deleted" actions={<Link to="/">Search your devices</Link>}>
          <p role="status">
            <Untrusted text={deleted.name || "The device"} /> is gone, with everything that was known about it.{!deleted.stays && !deleted.journalFailed && " An older backup can bring it back."}
          </p>
          {deleted.journalFailed && <p role="alert">An older backup can bring this device back, because the record of its deletion couldn't be saved.</p>}
        </Notice>
      ) : isGone(error) && !stays ? (
        <Notice heading="h1" title="There's no such device" actions={<Link to="/">Search your devices</Link>}>
          <p>Somebody may have removed it, or the link is mistyped.</p>
        </Notice>
      ) : error && !stays ? (
        <>
          <h1 className="visually-hidden">Device</h1>
          <ErrorNotice error={error} onRetry={() => void refetch()} />
          <p className="device__lost">
            <Link to="/">Search your devices</Link>
          </p>
        </>
      ) : device ? (
        <Keep onForms={onForms} gone={isGone(error)}>
          <Loaded device={device} tab={tab} deciding={deciding} onDeleted={(name, stays, journalFailed) => setDeleted({ id, name, stays, journalFailed })} />
        </Keep>
      ) : (
        <p role="status">Loading the device…</p>
      )}
    </>
  );
}

function titleOf(device: Device): string {
  return device.name ?? device.bindings[0]?.ip ?? device.macs[0]?.mac ?? capital(called({}));
}

/** Whether it's here, or when it was the last time that somebody saw it. */
function Now({ device: { status, site, lastSeen, firstSeen, notWatched, notOurs, remembered } }: { device: Device }) {
  const at = site && !notOurs && (
    <>
      {" "}
      at <Pivot filter="site" value={site.name} />
    </>
  );
  // A router can go on listing it for a while after it's gone.
  const last = (status === "stale" && remembered) || lastSeen;
  const seen = { status, lastSeen: last, notWatched };
  return (
    <p className="device__now">
      {isHere(seen) && remembered ? (
        <>
          The router still has its address{at}
          <span className="quiet">{notItself(remembered)}</span>
        </>
      ) : isHere(seen) ? (
        <>
          {status === "provisional" ? "Known only by its address" : "Here now"}{at}, seen <Ago date={lastSeen} />
        </>
      ) : status === "active" || status === "provisional" ? (
        <>
          Last seen{at} {whenWords(lastSeen)}
          {notWatched && <span className="quiet"><Untrusted text={nobodyLooks(notWatched)} /></span>}
        </>
      ) : (
        <>
          <Absence of={seen} />
          <span className="quiet">
            Last seen{at} {whenWords(last)}
          </span>
        </>
      )}
      <span className="quiet">
        First seen <time dateTime={firstSeen.toISOString()}>{dayWords(firstSeen)}</time>
      </span>
    </p>
  );
}


const missed: Record<SearchGap, string> = {
  some: "Searches and alerts only know a part of this device.",
  details: "Searches and alerts don't know this device's services and names.",
  all: "Searches and alerts don't know this device as it is now.",
};

/** Why it seems to have so many addresses or services, and why none of them are here. */
function ForOthers({ said: [last, ...others] }: { said: SpeaksForOthers[] }) {
  if (!last) return null;
  return (
    <p className="device__know">
      {last.how === "answers" ? (
        <>
          <strong>It answers for others.</strong> In a sweep <Ago date={last.last} />, it answered for {counted(last.addresses, "address", "addresses")}{last.where && <> in <Pivot filter="net" value={last.where} /></>}.
        </>
      ) : (
        <>
          <strong>It repeats what others announce.</strong> <Untrusted text={called(last.eye, "eye")} /> last heard that on <Untrusted text={last.where} /> <Ago date={last.last} />.
        </>
      )}
      {others.length > 0 && ` It does the same in ${counted(others.length, "more place")}.`}
    </p>
  );
}

/** What to bear in mind about what Panoptes knows of the device. It says nothing about the device itself, so it isn't red. */
function ToKnow({ device: { hidden, goes, unwatchedBy, disputes, speaksForOthers, searchGap, notOurs, bindings } }: { device: Device }) {
  const [dispute, ...others] = disputes;
  const admin = useSession().session.role === "admin";
  return (
    <>
      {notOurs && (
        <p className="device__know">
          <strong>It's probably not yours.</strong> Its address is on the internet, in none of your networks. If it's yours, {admin ? <Link to="/settings/ranges">add its network</Link> : "an administrator can add its network"}.
        </p>
      )}
      {hidden && (
        <p className="device__know">
          <strong>It's hidden.</strong> Lists and the search have left it out since {dayWords(hidden)}.{" "}
          {goes && (
            <>
              If nobody sees it by {dayWords(goes)}, <strong>it can be deleted for good.</strong>{" "}
            </>
          )}
          <Link to="/hidden">See all hidden devices</Link>
        </p>
      )}
      {unwatchedBy.length > 0 && (
        <p className="device__know">
          <strong>It may still be there.</strong> Only <Untrusted text={list(unwatchedBy.map((eye) => called(eye, "eye")))} /> saw it, and {unwatchedBy.length > 1 ? "they don't" : "that eye doesn't"} look there any more.
        </p>
      )}
      {dispute && (
        <p className="device__know">
          {dispute.eye.id === dispute.otherEye.id ? (
            <>
              <strong>Two switches or routers contradict each other.</strong> <Untrusted text={called(dispute.eye, "eye")} /> reads both. One has it at <Pivot filter="ip" value={dispute.ip} />, and the other one{" "}
            </>
          ) : (
            <>
              <strong>Two eyes contradict each other.</strong> <Untrusted text={called(dispute.eye, "eye")} /> sees it at <Pivot filter="ip" value={dispute.ip} />, and <Untrusted text={called(dispute.otherEye, "eye")} />{" "}
            </>
          )}
          {dispute.gateway ? (
            "sees a virtual gateway there, which several routers share"
          ) : dispute.other ? (
            <>
              sees{" "}
              <Link to={`/device/${encodeURIComponent(dispute.other.id)}`}>
                <Untrusted text={called(dispute.other)} />
              </Link>{" "}
              there
            </>
          ) : (
            "says that nothing is there"
          )}
          .{others.length > 0 && ` It's the same with ${counted(others.length, "more address", "more addresses")}.`}
        </p>
      )}
      {(["answers", "repeats"] as const).map((how) => (
        <ForOthers key={how} said={speaksForOthers.filter((one) => one.how === how)} />
      ))}
      {searchGap && (
        <p className="device__know">
          <strong>{missed[searchGap]}</strong>
        </p>
      )}
    </>
  );
}

/** Whether it's probably the same as another one, and what came of it when somebody said so. */
function Same({ device, deciding }: { device: Device; deciding: Deciding }) {
  const { data: hints = [] } = useQuery(likelySameQuery(useSearchApi(), [device.id]));
  if (hints.length === 0 && !deciding.news) return null;
  const own = { ip: device.bindings.find((b) => !b.to)?.ip, mac: device.macs[0]?.mac, vendor: device.macs[0]?.vendor };
  return (
    <div className="device__same">
      <SameNews deciding={deciding} />
      {hints.map((hint) => (
        <SameHint key={hint.other.id} hint={hint} own={own} deciding={deciding} />
      ))}
    </div>
  );
}

function Loaded({ device, tab, deciding, onDeleted }: { device: Device; tab: string; deciding: Deciding; onDeleted(name: string, stays: boolean, journalFailed: boolean): void }) {
  const { data: vulnerabilities } = useQuery(vulnerabilitiesQuery(useSearchApi(), device.id));
  const { id = device.id } = useParams();
  const base = `/device/${encodeURIComponent(device.id)}`;
  // Without a switch that's read, there's nothing to say about it.
  const hasNetwork = device.polled || device.accessPoint || device.locations.length > 0;
  const wrong = wrongWith(device, vulnerabilities);
  const count = (name: string, n?: number) => (n ? `${name} ${n.toLocaleString("en")}` : name);
  const tabs = [
    { to: base, name: "Overview", end: true },
    { to: `${base}/services`, name: `${count("Services", device.services.length)}${wasCut(device.services) ? "+" : ""}` },
    { to: `${base}/vulnerabilities`, name: count("Vulnerabilities", vulnerabilities && openCount(vulnerabilities.found)) },
    ...(hasNetwork ? [{ to: `${base}/network`, name: "Network" }] : []),
    { to: `${base}/timeline`, name: "Timeline" },
    { to: `${base}/raw`, name: "Raw data" },
  ];
  return (
    <article className="device">
      <header className="device__head">
        <Name name={titleOf(device)} />
        <Now device={device} />
      </header>
      {/* What's wrong comes right after the name. Whatever else there is to say at the top goes below it. */}
      {wrong.length > 0 && (
        <ul className="device__wrong bleed" aria-label="What's wrong with it">
          {wrong.map(({ what, then, tab: part, to = `${base}/${part}` }) => (
            <li key={what}>
              <Link to={to}>
                <strong>
                  <Untrusted text={what} />
                </strong>{" "}
                <Untrusted text={then} />
              </Link>
            </li>
          ))}
        </ul>
      )}
      <NewHere device={device} />
      <div className="device__more">
        {/* What it is, and then whose. */}
        <InShort device={device} />
        <Searched device={device} />
        <RuleTags tags={device.ruleTags.filter((tag) => !device.automaticTags.some((a) => a.tag.toLowerCase() === tag.toLowerCase()))} />
        <AutomaticTags device={device} />
        <ToKnow device={device} />
      </div>
      <Same device={device} deciding={deciding} />
      <Days device={device} />
      <Tabs label="About this device" groups={[tabs]} />
      <div className="device__tab">
        {tab === "services" ? (
          <>
            <ServicePorts services={device.services} exploited={exploitedPorts(vulnerabilities)} was={!isHere(device)} />
            <Scans id={id} services={device.services} />
            <Services services={device.services} device={titleOf(device)} id={device.id} exploited={exploitedPorts(vulnerabilities)} was={!isHere(device)} />
          </>
        ) : tab === "vulnerabilities" ? (
          <Vulnerabilities id={device.id} differing={(device.facts.firmware?.several.length ?? 0) > 1 && !device.facts.system?.version} />
        ) : tab === "network" ? (
          <Network device={device} />
        ) : tab === "raw" ? (
          <RawData id={device.id} />
        ) : tab === "timeline" ? (
          <Timeline id={device.id} />
        ) : (
          <>
            <Overview device={device} title={titleOf(device)} exploited={exploitedPorts(vulnerabilities)} deciding={deciding} />
            <Delete device={device} onDeleted={onDeleted} />
          </>
        )}
      </div>
    </article>
  );
}
