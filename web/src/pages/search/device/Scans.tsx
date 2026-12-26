import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { CheckField, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { usePanels } from "../../../parts/Panels";
import { called, capital, duration, every, list } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { scansQuery } from "../data/queries";
import type { BlockCoverage, LastScan, LeftAlone, Scan, ScanSettings, Service } from "../data/types";
import { Ago } from "../parts/Ago";
import { Pivot } from "../parts/Pivot";
import { Cameras } from "./Cameras";
import { InPlace } from "./InPlace";
import { Vnc } from "./Vnc";
import "../../../parts/section.css"; // for the panel

/** When workers look at what runs on the device. Administrators can ask for it, and change how. */
export function Scans({ id, services = [] }: { id: string; services?: Service[] }) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const admin = useSession().session.role === "admin";
  const { data, error, refetch } = useQuery(scansQuery(api, id));
  const [done, setDone] = useState("");

  // A scan that has ended may have found something, and so may one of all ports that has got further.
  const latest = data?.scans.map(({ last, blocks }) => `${last?.finished.getTime() ?? 0} ${blocks?.triedPorts ?? 0}`).join();
  const seen = useRef<string>(undefined);
  useEffect(() => {
    if (latest === undefined) return;
    if (seen.current !== undefined && latest !== seen.current) {
      for (const key of ["device", "document", "timeline", "search", "count"]) void queries.invalidateQueries({ queryKey: [key] });
    }
    seen.current = latest;
  }, [latest, queries]);

  // Trying every port a part at a time, and looking after the device meanwhile, takes the place of the long scan at once.
  const replaced = Boolean(data?.scans.some(({ blocks }) => blocks?.enabled && blocks.whyNot !== "not_in_trial"));

  const { buttons, panel } = usePanels(
    data && admin
      ? [
          ...(data.settings.off
            ? []
            : [
                {
                  name: "Scan now",
                  run: async () => {
                    setDone("");
                    await api.scanNow(id);
                    await refetch();
                  },
                },
                ...(data.scans.some(canScanAllPorts)
                  ? [
                      {
                        name: "Scan every port now",
                        run: async () => {
                          setDone("");
                          await api.scanAllPorts(id);
                          await refetch();
                        },
                      },
                    ]
                  : []),
              ]),
          ...(data.scans.some(cancellable)
            ? [
                {
                  name: "Cancel the scan",
                  run: async () => {
                    setDone("");
                    await api.cancelScan(id);
                    await refetch();
                  },
                },
              ]
            : []),
          ...(!data.settings.off && data.scans.some(({ blocks }) => blocks?.enabled && blocks.mayAllow)
            ? [
                {
                  name: "Allow scanning every port again",
                  panel: (close: () => void) => (
                    <Form
                      action="Allow scanning every port again"
                      busyAction="Allowing…"
                      onCancel={close}
                      submit={async () => {
                        await api.allowAllPorts(id);
                        await refetch();
                        setDone("Every port may be scanned again.");
                        close();
                      }}
                    >
                      {data.scans.some(({ blocks }) => blocks?.mayAllow && blocks.whyNot !== "takes_everything") ? (
                        <p>It stopped answering before, and that can happen again. Some devices then have to be switched off and on by hand.</p>
                      ) : (
                        <p>Something took connections on nearly every port, so nothing could be learned. If that was a firewall and it still does, the next part of the scan ends the same way.</p>
                      )}
                    </Form>
                  ),
                },
              ]
            : []),
          {
            name: "Change how it's scanned",
            panel: (close) => (
              <Settings
                settings={data.settings}
                replaced={replaced}
                close={close}
                save={async (settings) => {
                  await api.updateScans(id, settings);
                  await refetch();
                  setDone("Saved.");
                }}
              />
            ),
          },
        ]
      : [],
  );
  if (error && !data) return <ErrorNotice error={error} onRetry={() => void refetch()} />;
  if (!data) return null;
  const { settings, scans } = data;
  return (
    <section className="scans" aria-label="Scans">
      <div className="scans__words" role="status">
        {scans.length === 0 ? (
          <p>It can't be scanned, because it has never had an address.</p>
        ) : (
          scans.map((scan) => (
            <Fragment key={scan.space.id}>
              <p>
                {scans.length > 1 && (
                  <>
                    In <Pivot filter="aspace" value={scan.space.name} />:{" "}
                  </>
                )}
                <Standing scan={scan} admin={admin} />
                {scan.last && scan.last.outcome !== "refused" && scan.notAsked && <NotAsked {...scan.notAsked} />}
              </p>
              {scan.elsewhere && (
                <p className="scans__aside">
                  {scan.elsewhere.map(({ ip, site }, i) => (
                    <Fragment key={ip}>
                      {i > 0 && (i === scan.elsewhere!.length - 1 ? " and " : ", ")}
                      <Pivot filter="ip" value={ip} />
                      {site && <> at <Pivot filter="site" value={site.name} /></>}
                    </Fragment>
                  ))}{" "}
                  {scan.elsewhere.length === 1 ? "isn't" : "aren't"} scanned, because the scans are only for {scan.elsewhere.every((e) => e.site) ? "what's at the other site" : "what's at one site"}. What's known of the ports there can be old.
                </p>
              )}
              {scan.blocks?.enabled && <AllPorts blocks={scan.blocks} admin={admin} />}
            </Fragment>
          ))
        )}
        {settings.allPorts && !settings.off && !replaced && <p className="scans__aside">Every TCP port is scanned, and not only the usual ones.</p>}
        {done && <p className="scans__aside">{done}</p>}
      </div>
      {admin && <div className="scans__buttons">{buttons}</div>}
      {panel}
      <Vnc id={id} vnc={data.vnc} pictured={picturedPorts(services, "vnc")} />
      <Cameras id={id} cameras={data.cameras} pictured={picturedPorts(services, "rtsp")} />
      <InPlace id={id} scans={data} />
    </section>
  );
}

/** Ports of a protocol that already show a picture under Services. */
const picturedPorts = (services: Service[], protocol: string) =>
  new Set(services.filter((s) => s.transport === "tcp" && s.protocol === protocol && s.screenshot).map((s) => s.port));

/** Whoever wonders why a device doesn't say what it is. */
function NotAsked({ why, ip }: NonNullable<Scan["notAsked"]>) {
  if (why === "ports") {
    return (
      <span className="scans__aside">
        {" "}
        It wasn't asked for its model and the like, because the last scan didn't try every port that a machine can have. The next full scan asks.
      </span>
    );
  }
  const because = {
    machine: "it may be a machine or a medical device",
    unclassified: "nobody knows yet what kind of device it is",
    address: ip ? <>its address <Pivot filter="ip" value={ip} /> isn't scanned, and a machine could be behind it</> : "one of its addresses isn't scanned",
    other: "it may be one that mustn't be asked",
  }[why];
  return <span className="scans__aside"> It isn't asked for its model and the like, because {because}.</span>;
}

/** There's a scan that hasn't ended or begun yet, and nobody has cancelled it, or there's another one after it. */
const cancellable = ({ state, due, again, cancelled }: Scan) => (state === "underway" && (!cancelled || again)) || (state === "planned" && due !== undefined && due.getTime() <= Date.now());

/** Trying every port is switched on, nothing speaks against it at this device, and nobody has started it already. */
const canScanAllPorts = ({ blocks }: Scan) => Boolean(blocks?.enabled && !blocks.whyNot && !blocks.manualRunning);

const weekdayFormat = new Intl.DateTimeFormat("en", { weekday: "long" });
const monthDayFormat = new Intl.DateTimeFormat("en", { month: "long", day: "numeric" });

/** About when all of them have been tried. Nobody can promise a day that's months away. */
function doneWords(date: Date): string {
  const days = (date.getTime() - Date.now()) / 86_400_000;
  if (days > 365) return ". At this pace, it won't get through all of them in the foreseeable future";
  if (days > 45) return `. At this pace, all of them take about ${Math.round(days / 30.4)} more months`;
  return `, all of them by about ${dayLabel(date)}`;
}

function dayLabel(date: Date): string {
  const diffDays = Math.abs(date.getTime() - Date.now()) / 86_400_000;
  return diffDays < 6.5 ? weekdayFormat.format(date) : monthDayFormat.format(date);
}

/** Why not every port of a device is tried, or not now. */
function WhyNot({ blocks: { whyNot, blocker, mayAllow }, admin }: { blocks: BlockCoverage; admin: boolean }): ReactNode {
  const usual = "Only the usual TCP ports are scanned here, because ";
  switch (whyNot) {
    case "old_worker":
      return "Every TCP port can be scanned once all workers here run the current version.";
    case "machine":
      return `${usual}this may be a machine or a medical device. Those can come to harm from more connections.`;
    case "printer":
      return `${usual}it's a printer. Some of those print whatever reaches them.`;
    case "range_controller":
      return (
        <>
          {usual}
          {blocker?.id ? (
            <Link to={`/device/${blocker.id}`}>
              <Untrusted text={called(blocker)} />
            </Link>
          ) : (
            "another device"
          )}{" "}
          in the same range may be a machine or a medical device.
        </>
      );
    case "stopped_answering":
    case "harm_suspected":
      return (
        <>
          {usual}
          {whyNot === "harm_suspected" ? "it stopped answering while all of them were scanned" : "it stopped answering in three scans in a row"}. Some small devices can't take that many connections.
          {mayAllow && !admin && " An administrator can allow it again."}
        </>
      );
    case "paused":
      return "Scanning every TCP port is paused here, because the device stopped answering. It goes on by itself, and more slowly if that may have been too much for it.";
    case "refusing":
      return "Scanning every TCP port is paused here, because the device refuses connections on every port that was open. Something may be shutting the worker out. It goes on once one of them is open again.";
    case "shut_out":
      return "Scanning every TCP port is paused here, because several devices refuse everything from the worker. A firewall or a security system may be shutting it out. It goes on once they answer again.";
    case "range_off":
      return `${usual}somebody left this range out of that.`;
    case "range_stopped":
      return "Scanning every TCP port is paused in this range, because several devices stopped answering. It goes on by itself.";
    case "takes_everything":
      return "Nobody can tell which ports are really open here. Something takes connections on so many of them, without a word, that it's most likely a firewall.";
    case "not_in_trial":
      return "Only the usual TCP ports are scanned here. Scanning all of them is on trial with a few devices for now, and this isn't one of them.";
    case "range_not_scanned":
      return "Every TCP port can be scanned once each device in this range has had a usual scan, or in three days at the latest. It might be next to a machine or a medical device that nobody has recognized yet.";
    case "no_address":
      return "Not every TCP port can be scanned right now, because it has no address of its own.";
    default:
      return "Only the usual TCP ports are scanned here right now.";
  }
}

/** How many of all the TCP ports have been scanned, or why not. */
function AllPorts({ blocks, admin }: { blocks: BlockCoverage; admin: boolean }) {
  const { triedPorts, complete, unchecked, lastRoundEnded, estimatedDone, targetIp, whyNot, manualRunning, udpAsked } = blocks;
  const totalPorts = blocks.totalPorts || 65535;
  const total = totalPorts.toLocaleString("en");
  const tried = triedPorts.toLocaleString("en");
  const some = triedPorts > 0 && !complete;

  let summary: ReactNode;
  if (whyNot && whyNot !== "off") {
    summary = (
      <>
        <WhyNot blocks={blocks} admin={admin} />
        {complete ? ` All ${total} had been scanned before that.` : some && ` ${tried} of ${total} had been scanned before that.`}
      </>
    );
  } else if (manualRunning) {
    summary = `Every TCP port is being scanned${some ? `, ${tried} of ${total} so far` : ""}.`;
  } else if (complete) {
    summary = `All ${total} TCP ports have been scanned${lastRoundEnded ? `, the last time by ${dayLabel(lastRoundEnded)}` : ""}.`;
  } else if (some) {
    summary = `${tried} of ${total} TCP ports have been scanned so far${estimatedDone ? doneWords(estimatedDone) : ""}.`;
  } else {
    summary = `Only the usual TCP ports have been scanned so far, and not all ${total}.`;
  }
  const doubt = unchecked && triedPorts > 0;

  return (
    <div className="scans__ports">
      <p>
        {summary}
        {targetIp && !whyNot && (triedPorts > 0 || manualRunning) && (
          <>
            {" "}
            That's at <Pivot filter="ip" value={targetIp} />.
          </>
        )}
      </p>
      {doubt && <p>No open port answered along the way. So it isn't certain that the device itself said which ones are closed: a firewall can do that in its place.</p>}
      {!whyNot && some && (
        <div className="scans__bar" role="progressbar" aria-label="TCP ports scanned" aria-valuenow={triedPorts} aria-valuemin={0} aria-valuemax={totalPorts} aria-valuetext={`${tried} of ${total}`}>
          <span className="scans__bar-fill" style={{ width: `${Math.min(100, (triedPorts / totalPorts) * 100)}%` }} />
        </div>
      )}
      {udpAsked > 0 && (
        <details className="more">
          <summary>What about UDP?</summary>
          <p>Over UDP, {udpAsked} services were asked. Whether there are others can't be told from here.</p>
        </details>
      )}
    </div>
  );
}

function Standing({ scan, admin }: { scan: Scan; admin: boolean }): ReactNode {
  const { state, due, again, last, space } = scan;
  const before = last ? <Last last={last} /> : "Not scanned yet.";
  switch (state) {
    case "underway":
      if (scan.cancelled) return <>The scan is cancelled. The worker stops within about a minute, and what it has found stays.{again && " There's another scan after that."}</>;
      return <>A worker is scanning it, or about to.{again && " There's another scan after that."}</>;
    case "planned": {
      const left = due ? (due.getTime() - Date.now()) / 1000 : 0;
      return (
        <>
          {before} {left > 0 ? `The next scan is in ${duration(left)}.` : scan.waitsFor ? null : "It's in the queue."}
          {scan.waitsFor && (
            <>
              {left > 0 ? " It's up to " : "It waits for "}
              <Untrusted text={scan.waitsFor.worker ? called(scan.waitsFor.worker, "worker") : "its worker"} />
              {scan.waitsFor.guard ? ", which waits for the firewall guard on its host." : scan.waitsFor.heard && <>, which was last heard <Ago date={scan.waitsFor.heard} />.</>}
            </>
          )}
        </>
      );
    }
    case "off":
      return <>{before} Scanning is switched off for this device.</>;
    case "no_address":
      return <>{before} It can't be scanned right now, because it has no address of its own.</>;
    case "excluded":
      return (
        <>
          {before} It isn't scanned, because {admin ? <Link to="/settings/exclusions">its addresses are excluded</Link> : "its addresses are excluded"}.
        </>
      );
    case "not_ours":
      return (
        <>
          {before} It isn't scanned, because it could be somebody else's: its addresses are on the internet, and in none of{" "}
          {admin ? <Link to="/settings/ranges">your networks</Link> : "your networks"}.
        </>
      );
    case "too_far":
      return (
        <>
          {before} It isn't scanned, because the worker is on another network, and its addresses are on the internet. If the network is yours, add it to{" "}
          {admin ? <Link to="/settings/ranges">your networks</Link> : "your networks"}.
        </>
      );
    case "range_off":
      return (
        <>
          {before} It isn't scanned, because that's switched off for {admin ? <Link to="/settings/ranges">the range it's in</Link> : "the range it's in"}.
        </>
      );
    case "visiting":
      return (
        <>
          {before} It isn't scanned, because it's in {admin ? <Link to="/settings/visitors">a network for visitors</Link> : "a network for visitors"}. Mark it as belonging here if it's no visitor.
        </>
      );
    case "unsettled":
      return <>{before} It isn't scanned right now, because its address keeps changing hands between hosts. That can take a day to settle.</>;
    case "no_worker_at_site":
      return (
        <>
          {before} It isn't scanned, because{" "}
          {scan.nobodyAt ? (
            <>
              no worker is for its site <Pivot filter="site" value={scan.nobodyAt.name} />: {admin ? <Link to="/settings/workers">every one</Link> : "every one"} is only for others.
            </>
          ) : (
            <>{admin ? <Link to="/settings/workers">every worker</Link> : "every worker"} is only for some sites, and it isn't known at which this device is.</>
          )}
        </>
      );
    case "no_worker":
      return (
        <>
          {before} It isn't scanned, because {admin ? <Link to="/settings/workers">no worker</Link> : "no worker"} is for the address space{" "}
          <Pivot filter="aspace" value={space.name} />.
        </>
      );
  }
}

/** Why a worker leaves an address alone, after "because". */
const reasons: Record<LeftAlone["why"], string> = {
  excluded: "it was excluded just then",
  forbidden: "its own settings keep it from there",
  unreachable: "its host has no route there",
  too_far: "it's on another network",
  guarded: "the firewall guard on its host doesn't let it there",
  other: "it had a reason that this page doesn't know",
};

/** Which addresses a worker left alone, those with the same reason together. */
function Left({ left }: { left: LeftAlone[] }) {
  return [...Map.groupBy(left, (l) => l.why)].map(([why, those]) => (
    <Fragment key={why}>
      {" "}
      It left {list(those.map((l) => l.ip))} alone, because {reasons[why]}.
    </Fragment>
  ));
}

function Last({ last: { finished, outcome, worker, left, silent, cancelled, stopped } }: { last: LastScan }) {
  if (outcome === "refused" && left.length > 0) {
    return (
      <>
        {worker ? <Untrusted text={called(worker, "worker")} /> : "A worker"} was to scan it <Ago date={finished} />, and connected to nothing.
        <Left left={left} /> What's known about its ports is from before that.
      </>
    );
  }
  if (outcome === "refused") {
    return (
      <>
        The last scan was called off <Ago date={finished} />, because its turn came too late.
      </>
    );
  }
  if (outcome === "cancelled") {
    return (
      <>
        The last scan was cancelled <Ago date={finished} />. What it had found by then stays.
      </>
    );
  }
  return (
    <>
      Scanned <Ago date={finished} />
      {worker && (
        <>
          {" "}
          by <Untrusted text={called(worker, "worker")} />
        </>
      )}
      {stopped > 0 ? ", until the device stopped answering." : outcome === "cut_short" ? ", which didn't get to every port." : "."}
      {stopped > 1 && ` That's ${stopped} scans in a row.`}
      {stopped > 0 && " Some small devices can't take that many connections, and a firewall may have shut the worker out."}
      {cancelled && " Somebody cancelled that scan, but it was done by then."}
      {silent && " Nothing answered, not even to say that a port is closed. It may be asleep or have a firewall, or something on the way there drops what the worker sends."}
      <Left left={left} />
    </>
  );
}

const choices = [6, 12, 24, 72, 168, 720, 2160];

function Settings({ settings, replaced, close, save }: { settings: ScanSettings; replaced: boolean; close: () => void; save(settings: ScanSettings): Promise<void> }) {
  const { off, everyHours, allPorts } = settings;
  const hours = everyHours && !choices.includes(everyHours) ? [...choices, everyHours].sort((a, b) => a - b) : choices;
  return (
    <Form
      action="Save"
      busyAction="Saving…"
      onCancel={close}
      submit={async (field) => {
        await save({ off: field("on") !== "on", everyHours: Number(field("every")), allPorts: field("all") === "on" });
        close();
      }}
    >
      <CheckField label="Scan this device" name="on" defaultChecked={!off} hint="Otherwise, no worker connects to it, and a scan that's running stops within two minutes." />
      <SelectField label="How often" name="every" defaultValue={everyHours}>
        <option value={0}>As often as other devices</option>
        {hours.map((n) => (
          <option key={n} value={n}>
            {capital(every(n * 60))}
          </option>
        ))}
      </SelectField>
      {!replaced && <CheckField label="Scan every port" name="all" defaultChecked={allPorts} hint="All 65,535 TCP ports, and not only the usual ones. That takes a lot longer." />}
    </Form>
  );
}
