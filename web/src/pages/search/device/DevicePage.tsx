import { Code, ConnectError } from "@connectrpc/connect";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { Tabs } from "../../../parts/Tabs";
import { dayWords, whenWords } from "../../../parts/dates";
import { called, capital, counted, list } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { TopBar } from "../../../shell/TopBar";
import { useTitle } from "../../../shell/useTitle";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { deviceQuery, likelySameQuery, vulnerabilitiesQuery } from "../data/queries";
import type { Binding, Device, SearchGap, SpeaksForOthers } from "../data/types";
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
  const [deleted, setDeleted] = useState<{ id: string; name: string; stays: boolean; journalFailed: boolean }>();

  // A device that was merged answers to its old ID too. Links should have the current one.
  const current = device?.id;
  useEffect(() => {
    if (current && current !== id) {
      void navigate(["/device", encodeURIComponent(current), tab].filter(Boolean).join("/"), { replace: true });
    }
  }, [current, id, tab, navigate]);

  return (
    <>
      <TopBar>
        <QueryBar />
      </TopBar>
      {deleted?.id === id ? (
        <Notice heading="h1" title="It's deleted" actions={<Link to="/">Search your devices</Link>}>
          <p role="status">
            <Untrusted text={deleted.name || "The device"} /> is gone, with everything that was known about it.{!deleted.stays && !deleted.journalFailed && " If an older backup brings it back, you can delete it again."}
          </p>
          {deleted.journalFailed && <p role="alert">The deletion record couldn’t be saved outside the database. An older backup can bring this device back. Check the deletion journal before restoring.</p>}
        </Notice>
      ) : error && ConnectError.from(error).code === Code.NotFound ? (
        <Notice heading="h1" title="There's no such device" actions={<Link to="/">Search your devices</Link>}>
          <p>Somebody may have removed it, or the link is mistyped.</p>
        </Notice>
      ) : error ? (
        <>
          <h1 className="visually-hidden">Device</h1>
          <ErrorNotice error={error} onRetry={() => void refetch()} />
          <p className="device__lost">
            <Link to="/">Search your devices</Link>
          </p>
        </>
      ) : device ? (
        <Loaded device={device} tab={tab} deciding={deciding} onDeleted={(name, stays, journalFailed) => setDeleted({ id, name, stays, journalFailed })} />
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

/** The routers that have said that it has these addresses. */
const knownTo = (bindings: Binding[]): string[] => [...new Set(bindings.flatMap((b) => b.reports).map((r) => called(r.eye, "router")))].sort();

const missed: Record<SearchGap, [what: string, means: string]> = {
  some: ["There's more about this device than the search can hold.", "Searches and alert rules go by a part of it."],
  details: ["The search only has the outline of this device.", "Searches and alert rules miss it if they're about its services or names. That's a mistake in Panoptes, and its log has the reason."],
  all: ["The search doesn't have this device as it is now.", "Searches and alert rules may miss it. That's a mistake in Panoptes, and its log has the reason."],
};

/** Why it seems to have so many addresses or services, and why none of them are here. */
function ForOthers({ said: [last, ...others] }: { said: SpeaksForOthers[] }) {
  if (!last) return null;
  return (
    <p className="device__know">
      {last.how === "answers" ? (
        <>
          <strong>It answers for others.</strong> In a sweep <Ago date={last.last} />, it answered for {counted(last.addresses, "address", "addresses")}{last.where && <> in <Pivot filter="net" value={last.where} /></>}, as some
          routers and wireless controllers do. That doesn't prove that anybody is there, so a device that only this one answers for isn't in the inventory.
        </>
      ) : (
        <>
          <strong>It repeats what others announce.</strong> <Untrusted text={called(last.eye, "eye")} /> last heard that on <Untrusted text={last.where} /> <Ago date={last.last} />. Some routers pass on mDNS and SSDP from other
          networks like this. Names that arrive this way don't count, and the services aren't taken for its own.
        </>
      )}
      {others.length > 0 && ` It does the same in ${counted(others.length, "more place")}.`}
    </p>
  );
}

/** What to bear in mind about what Panoptes knows of the device. It says nothing about the device itself, so it isn't red. */
function ToKnow({ device: { hidden, unwatchedBy, disputes, speaksForOthers, searchGap, notOurs, bindings } }: { device: Device }) {
  const [dispute, ...others] = disputes;
  const admin = useSession().session.role === "admin";
  const routers = knownTo(bindings);
  return (
    <>
      {notOurs && (
        <p className="device__know">
          <strong>It's probably not yours.</strong> Only <Untrusted text={list(routers)} /> {routers.length > 1 ? "know" : "knows"} it, at an address on the internet that's in none of your networks. It's most likely your internet provider's router.
          It isn't scanned, and nobody gets an alert when it comes or goes. If it's yours, {admin ? <Link to="/settings/ranges">add its network</Link> : "an administrator can add its network"}.
        </p>
      )}
      {hidden && (
        <p className="device__know">
          <strong>It's hidden.</strong> Lists and the search have left it out since {dayWords(hidden)}, because nobody had seen it for a while. When it turns up again, it's back with its history. <Link to="/hidden">See all hidden devices</Link>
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
          . The address stays with {dispute.hasIt ? "this device" : dispute.gateway ? "the gateway" : "the other device"} until they agree.{others.length > 0 && ` It's the same with ${counted(others.length, "more address", "more addresses")}.`}
        </p>
      )}
      {(["answers", "repeats"] as const).map((how) => (
        <ForOthers key={how} said={speaksForOthers.filter((one) => one.how === how)} />
      ))}
      {searchGap && (
        <p className="device__know">
          <strong>{missed[searchGap][0]}</strong> {missed[searchGap][1]}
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
            <Scans id={device.id} services={device.services} />
            <Services services={device.services} device={titleOf(device)} id={device.id} exploited={exploitedPorts(vulnerabilities)} was={!isHere(device)} />
          </>
        ) : tab === "vulnerabilities" ? (
          <Vulnerabilities id={device.id} />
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
