import { useQuery } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { describeError } from "../../../api/errors";
import { DeviceName } from "../../../parts/DeviceName";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { counted } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "../../search/parts/Pivot";
import { everyPortQuery, useChange, useSettingsApi } from "../data/source";
import type { EveryPort as Everything, EveryPortEstimate, EveryPortRange, LeftOut, Named } from "../data/types";
import { Loaded } from "../parts";
import "./everyport.css";

/** How many ports there are, and how many of them a usual scan tries. */
export const allPorts = 65_535;
const parts = 7;

/** Whether this version tries every port at all. Until it does, nothing here says that there's such a thing. */
export function useHasEveryPort(): boolean | undefined {
  const { data, isError } = useQuery(everyPortQuery(useSettingsApi(), true));
  return isError ? false : data?.available;
}

/** Trying all ports of all devices, a seventh a day: what it takes, whether it's on, and who's left out. */
export function EveryPort() {
  return (
    <Section
      title="Every port"
      intro={`A usual scan covers about 1,300 of a device's ${allPorts.toLocaleString("en")} TCP ports each day. The others can be scanned too, a seventh of them a day, so what's open on an unusual port is found as well.`}
    >
      <Loaded query={everyPortQuery(useSettingsApi())} what="what it takes">
        {(all) =>
          all.available ? (
            <>
              {all.trial && <Trial of={all.trial} differs={all.settingDiffers} />}
              <Switch all={all} />
              <LeftOutByItself all={all} />
              <Ranges ranges={all.ranges} />
            </>
          ) : (
            <p>That isn't available yet. Each device gets its usual scan.</p>
          )
        }
      </Loaded>
    </Section>
  );
}

const differsId = "every-port-differs";

/** While it's only tried with a few devices, nobody should take what's below for all of them. */
function Trial({ of, differs }: { of: NonNullable<Everything["trial"]>; differs: boolean }) {
  const { total, unknown, missing } = of;
  return (
    <div className="rounds__trial">
      <p>
        <strong>This is a trial with {counted(total, "device")}.</strong> All others only get their usual scan, whatever is switched on here. What's below is about {total === 1 ? "that one" : "those"}.
      </p>
      {total > 0 && <Devices of={of} />}
      {differs && (
        <p id={differsId}>
          <strong>The trial's setting has changed, and what sends the scans still goes by the one from before.</strong> So these may not be the devices that it names now. Restart all of Panoptes, and both go by the new one. Until then, this can't be switched on.
        </p>
      )}
      {unknown > 0 && <p>{unknown === 1 ? "One ID in the trial's setting is" : `${unknown} IDs in the trial's setting are`} no device's.</p>}
      {missing.map(({ id, name }) => (
        <p key={id}>
          {name ? <DeviceName text={name} name /> : "A device without a name"} was merged from several, and doesn't take part until <code>{id}</code> is in the trial's setting, too.
        </p>
      ))}
      <p>
        While this is on, devices in the same range as one of these get about 100 more ports in their daily scan, until one such scan has got to its end and something has answered. After that, their scans are as before. The worker only listens on those ports. That's how it finds out whether
        there's a machine or a medical device next to these.
      </p>
      <p>A device that only has SSH open and drops everything else takes about three weeks for a round. If one stops answering, wake it before you call it harm: many only sleep.</p>
    </div>
  );
}

function Switch({ all: { enabled, estimates, settingDiffers } }: { all: Everything }) {
  const stuck = settingDiffers && !enabled; // a no always works
  const warning = useId();
  const decide = useChange((api, on: boolean) => api.setEveryPort(on));
  const done = useDone();
  const { busy, failed, run } = useAction();
  return (
    <div className="rounds">
      <div className="form__buttons">
        <button
          className={enabled ? "button button--quiet" : "button"}
          type="button"
          aria-describedby={stuck ? `${differsId} ${warning}` : warning}
          disabled={busy || stuck}
          onClick={() =>
            void run(async () => {
              await decide(!enabled);
              done(enabled ? "It's off. What's running ends within about a minute, and what was found stays." : "It's on. Each device's next daily scan looks whether it's one to leave out, and the first seventh comes with the scan after that.");
            })
          }
        >
          {enabled ? "Stop scanning every port" : "Scan every port"}
        </button>
        <span className="rounds__state">{enabled ? "It's on." : "It's off."}</span>
      </div>
      {failed}
      {estimates.length === 0 ? (
        <p className="rounds__what">
          <b>Nobody would take part</b> {enabled ? "It's on, but" : "At the moment,"} no device is left that isn't left out, or none has been scanned yet.
        </p>
      ) : (
        estimates.map((e) => <Estimate key={e.space.id} of={e} on={enabled} named={estimates.length > 1} />)
      )}
      <p id={warning} className="rounds__warning">
        {!enabled && 'Where "Scan every port" is chosen for a single device, this takes its place for good. '}
        <strong>A security system may take this for an attack.</strong> If you have one, tell it about the worker's address first.
      </p>
    </div>
  );
}

/** Runs something, and says why if it didn't work. */
function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();
  return {
    busy,
    run: async (action: () => Promise<void>) => {
      setBusy(true);
      setError(undefined);
      try {
        await action();
      } catch (e) {
        setError(e);
      } finally {
        setBusy(false);
      }
    },
    failed: error !== undefined && (
      <p className="form__error" role="alert">
        That wasn't saved. {describeError(error).title}. {visible(describeError(error).detail)}
      </p>
    ),
  };
}

/** What a round takes in one address space, before anybody presses anything. */
function Estimate({ of, on, named }: { of: EveryPortEstimate; on: boolean; named: boolean }) {
  const { space, devices, routed, silent, days, perHour, mostPerHour, measured } = of;
  const possible = days > 0;
  return (
    <section className="rounds__space" aria-label={named ? visible(space.name) : "What it takes"}>
      {named && (
        <h2>
          <Pivot filter="aspace" value={space.name} />
        </h2>
      )}
      <p className="rounds__what">
        <b>{possible ? counted(days, "day") : "No round yet"}</b> {possible ? `for a round over ${counted(devices, "device")}` : `${counted(devices, "device")} would take part`}
      </p>
      <Week days={days} solid={on && possible} />
      <Why of={of} />
      {possible && routed === 0 && <p>Nothing of this goes through a router, because a worker is in the same network as all of these devices.</p>}
      {possible && routed > 0 && (
        <details className="more">
          <summary>What it means for your router</summary>
          <p>
            About {perHour.toLocaleString("en")} connections an hour on average go through your router for this, and up to {Math.round(mostPerHour / 3600).toLocaleString("en")} a second while it runs, on top of the usual scans.{" "}
            {routed < devices ? `That's for the ${counted(routed, "device")} that may be behind one.` : "It's less if a worker is in the same network as the devices."}
          </p>
          <p>
            A router remembers each connection for some minutes, and a small one can run out of room. In that case, set <code>PANOPTES_ENRICH_ROUTED_RATE</code> to 10 or 15 a second first.
          </p>
        </details>
      )}
      {silent > 0 && (
        <p>
          {devices > 0 ? "That doesn't count" : "There's only"} {counted(silent, "device")} that {silent === 1 ? "answers" : "answer"} nothing but an eye in the same network. Without an answer, nobody can tell whether it's too much for {silent === 1 ? "it" : "them"}, so it's
          only 250 ports a day there, and a round takes about 9 months.
        </p>
      )}
      {possible && !measured && <p className="rounds__aside">No scan has ended here yet, so this goes by how long they usually take.</p>}
    </section>
  );
}

/** The seven parts of a round, and by which day each has been tried. They're solid while somebody is at it. */
function Week({ days, solid }: { days: number; solid: boolean }) {
  return (
    <ol className={solid ? "week week--on" : "week"} aria-label="The parts of a round">
      {Array.from({ length: parts }, (_, part) => (
        <li key={part}>
          <span className="week__plate" aria-hidden="true" />
          {days > 0 ? <b>Day {Math.ceil((days * (part + 1)) / parts)}</b> : <span className="visually-hidden">Part {part + 1}</span>}
        </li>
      ))}
    </ol>
  );
}

/** What keeps a round from ending within a week, and what would help. */
function Why({ of: { days, limit, workers, workersNeeded, problem } }: { of: EveryPortEstimate }): ReactNode {
  const toWorkers = <Link to="/settings/workers">Go to the workers</Link>;
  if (problem === "no_worker") return <p>No worker is there for these devices at the moment, so nobody could do it. {toWorkers}</p>;
  if (problem === "old_worker") return <p>It begins once every worker for these devices has this version. {toWorkers}</p>;
  if (limit === "workers") {
    const busy = workers === 1 ? "One worker is" : `${workers} workers are`;
    return (
      <p>
        {days > 0 ? "The usual scans come first, so on some days there's no place free for a device's part, and it's left out." : `${busy} busy with the usual scans here, so there's no time for this.`} It takes{" "}
        {counted(workersNeeded, "worker")} for a round in about 7 days. {toWorkers}
      </p>
    );
  }
  if (limit === "routers")
    return (
      <p>
        {days > 0 ? "It can't go faster, because everything that goes through routers shares one limit." : "The usual scans need all that may go through routers, so there's no room for this."} More workers don't help with that, but one in the same network as the devices does.
      </p>
    );
  return null;
}

/** Who's left out without anybody having said so, and why. */
function LeftOutByItself({ all: { machines, printers, troubled, unscanned, neighbors, ranges } }: { all: Everything }) {
  const because = ranges.filter((r) => r.because);
  const nobody = machines.total + printers.total + troubled.total + unscanned.total === 0;
  return (
    <Part title="Left out by themselves" intro="They still get their usual scan each day.">
      {nobody ? (
        <p>No device here is known to be a machine, a medical device or a printer. If one turns up, it's left out.</p>
      ) : (
        <Entries>
          {machines.total > 0 && (
            <Entry name={counted(machines.total, "machine or medical device", "machines and medical devices")}>
              <p>Some of them stop working when somebody connects to a port where they don't expect it.</p>
              <Devices of={machines} />
            </Entry>
          )}
          {because.length > 0 && (
            <Entry name={because.length === 1 ? "The network of one of them" : `${because.length} networks of theirs`}>
              <p>Where there's one, there may be another that nobody has recognized{neighbors > 0 && `. That leaves out ${counted(neighbors, "more device", "more devices")}`}.</p>
              <ul>
                {because.map((r) => (
                  <li key={r.id}>
                    <Pivot filter="net" value={r.cidr} />, because of <Device of={r.because!} />
                  </li>
                ))}
              </ul>
            </Entry>
          )}
          {printers.total > 0 && (
            <Entry name={counted(printers.total, "printer")}>
              <p>Some of them print whatever reaches certain ports.</p>
              <Devices of={printers} />
            </Entry>
          )}
          {troubled.total > 0 && (
            <Entry name={`${counted(troubled.total, "device")} with trouble`}>
              <p>{troubled.total === 1 ? "It" : "They"} stopped answering, which may have been too much, or accepted every connection, which says nothing. Once somebody has seen to it, scanning every port can be allowed again on the device's page.</p>
              <Devices of={troubled} />
            </Entry>
          )}
          {unscanned.total > 0 && (
            <Entry name={`${counted(unscanned.total, "device")} that no scan gets through`}>
              <p>
                {unscanned.total === 1 ? "Its usual scan never gets" : "Their usual scans never get"} to the end, so nobody knows whether {unscanned.total === 1 ? "it's a machine" : "they're machines"}. The others in the same network waited three days for that, and now they're scanned on every port. If one of these
                is a machine or a medical device, leave its network out below.
              </p>
              <Devices of={unscanned} />
            </Entry>
          )}
        </Entries>
      )}
    </Part>
  );
}

function Device({ of }: { of: Named }) {
  return <Link to={`/device/${encodeURIComponent(of.id)}`}>{of.name ? <DeviceName text={of.name} name /> : "a device without a name"}</Link>;
}

function Devices({ of: { total, first } }: { of: LeftOut }) {
  const rest = total - first.length;
  return (
    <p>
      {first.map((d, n) => (
        <span key={d.id}>
          {n > 0 && ", "}
          <Device of={d} />
        </span>
      ))}
      {rest > 0 && ` and ${rest.toLocaleString("en")} more`}
    </p>
  );
}

function Ranges({ ranges }: { ranges: EveryPortRange[] }) {
  const several = new Set(ranges.map((r) => r.space.id)).size > 1;
  return (
    <Part title="Your ranges" intro="Leave out a range if something there doesn't take it well.">
      {ranges.length === 0 ? (
        <p>
          There are none yet. <Link to="/settings/ranges">Add one</Link>
        </p>
      ) : (
        <Entries>
          {ranges.map((r) => (
            <RangeEntry key={r.id} range={r} named={several} />
          ))}
        </Entries>
      )}
    </Part>
  );
}

function RangeEntry({ range: { id, cidr, space, off, because }, named }: { range: EveryPortRange; named: boolean }) {
  const leave = useChange((api, id: string, off: boolean) => api.setRangeEveryPort(id, off));
  const done = useDone();
  return (
    <Entry
      name={cidr}
      title={<Pivot filter="net" value={cidr} />}
      actions={[
        {
          name: off ? "Include it" : "Leave it out",
          run: async () => {
            await leave(id, !off);
            done(off ? `${cidr} takes part again.` : `${cidr} is left out. What's running there ends within about a minute.`);
          },
        },
      ]}
    >
      <p className={off || because ? undefined : "entry__aside"}>
        {off ? "Somebody has left it out." : because ? <>Left out by itself, because of <Device of={because} />.</> : "Takes part."}
        {named && (
          <>
            {" "}
            It's in the address space <Untrusted text={space.name} />.
          </>
        )}
      </p>
    </Entry>
  );
}
