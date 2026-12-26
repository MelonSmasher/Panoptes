import { useMutation } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { describeError } from "../../../api/errors";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { counted } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import type { Device, DeviceReading } from "../data/types";
import { Ago } from "../parts/Ago";
import { useSaving } from "./Edits";
import { timeLeft } from "./wrong";

/** The same as in the alerts that somebody can make of it: volume:>=90 and toner:<15.
 * Compare the measured share before rounding it for the page. */
function warning(r: DeviceReading) {
  if (r.stale || r.percent === undefined) return "";
  if (r.kind === "storage" && r.percent >= 90) return "Nearly full";
  if (r.kind === "printer" && r.percent < 15) return r.percent === 0 ? "Empty" : "Low";
  return "";
}

// Put the main measurement before counters and identification within each poll.
function priority(r: DeviceReading) {
  switch (r.object) {
    case "upsOutputSource":
    case "prtMarkerSuppliesTable":
    case "hrStorageTable": return 0;
    case "upsEstimatedMinutesRemaining": return 1;
    case "hrSystemUptime":
    case "sysUpTime": return 3;
    case "prtGeneralTable": return 4;
    default: return 2;
  }
}

function readingTitle(rows: readonly DeviceReading[]) {
  const kind = rows[0]!.kind;
  if (kind === "ups") return "Battery backup";
  const measured = rows.filter((r) => r.value !== "Not reported" && r.value !== "Couldn’t read");
  if (kind === "storage") {
    return measured.some((r) => r.object === "hrStorageTable" && r.label !== "Memory") ? "Disks" : "Storage";
  }
  const supplies = measured.filter((r) => r.object === "prtMarkerSuppliesTable");
  if (supplies.some((r) => r.measure === "ink")) return "Ink and pages";
  return supplies.length || measured.some((r) => r.object === "prtMarkerTable") ? "Toner and pages" : "Printer";
}

/** What was read from it over SNMP, which of its disks count, and an alert for the main thing. */
export function Readings({ device, trouble }: { device: Device; /** What's wrong with reading it, or what was just done about that. */ trouble?: ReactNode }) {
  const { readings } = device;
  const { session } = useSession();
  const edit = mayEdit(session);
  const change = useMutation(useSaving(device));
  if (!readings?.length || (!edit && readings.every((r) => r.hidden))) return null;
  const power = readings.find((r) => r.onBattery && !r.stale);
  const left = timeLeft(readings, power);
  // A printer's serial number never changes, so it's shown once in the facts rather than as a reading.
  const rest = readings.filter((r) => !r.hidden && r !== power && r !== left && r.object !== "prtGeneralTable");
  const disks = readings.filter((r) => r.diskToken);
  if (!power && rest.length === 0 && (!edit || disks.length === 0)) return trouble ? <>{trouble}</> : null;
  const hidden = disks.filter((r) => r.hidden).length;
  const wake = power || rest.some((r) => r.object === "upsOutputSource") ? { of: "power", when: "it runs on battery" } : disks.length > hidden ? { of: "volume", when: "it's nearly full" } : undefined;
  return (
    <section aria-labelledby="readings">
      <h2 id="readings">{readingTitle(readings)}</h2>
      {trouble}
      {power && (
        <div className="reading-alert">
          <strong>On battery</strong>
          {left && <p><Untrusted text={left.value} /> left</p>}
          <p className="quiet">Read <Ago date={power.at} /></p>
        </div>
      )}
      <ReadingRows list={rest} shown={power?.sequence} />
      {wake && session.role === "admin" && (
        <p className="quiet">
          <Link to={`/monitor/rules/add?reading=${wake.of}`}>Alert me when {wake.when}</Link>
        </p>
      )}
      {edit && disks.length > 0 && (
        <details className="other-disks">
          <summary>{hidden > 0 ? `${counted(hidden, "disk")} ${hidden === 1 ? "is" : "are"} hidden` : "Choose disks"}</summary>
          {hidden > 0 && <p className="quiet">Hidden disks stay out of searches and alerts.</p>}
          <ul className="disk-choices">
            {disks.map((r) => (
              <li key={r.diskToken}>
                <Untrusted text={r.label} />
                <span className="num">
                  <Untrusted text={r.value} />
                </span>
                <button className="word" type="button" disabled={change.isPending} onClick={() => change.mutate({ disk: { token: r.diskToken!, hidden: !r.hidden } })}>
                  {r.hidden ? "Show" : "Hide"} <span className="visually-hidden">{visible(r.label)}</span>
                </button>
              </li>
            ))}
          </ul>
        </details>
      )}
      {change.error && (
        <p role="alert">
          {describeError(change.error).title}. <Untrusted text={describeError(change.error).detail} />
        </p>
      )}
    </section>
  );
}

/** The same rows for a test as for what's on its page, so that nobody is surprised. */
export function ReadingRows({ list, shown }: { list: DeviceReading[]; /** The reading whose age is said already. */ shown?: bigint }) {
  const other = list.filter((r) => r.other);
  return (
    <>
      <Rows list={list.filter((r) => !r.other)} shown={shown} />
      {other.length > 0 && <details className="other-disks"><summary>Other disks</summary><Rows list={other} shown={shown} /></details>}
    </>
  );
}

function Rows({ list, shown }: { list: DeviceReading[]; shown?: bigint }) {
  const polls = Map.groupBy(list.toSorted((a, b) => Number(a.stale) - Number(b.stale) || priority(a) - priority(b)), (r) => r.sequence);
  return Array.from(polls, ([sequence, group]) => {
    const at = new Date(Math.min(...group.map((r) => r.at.getTime())));
    const stale = group.some((r) => r.stale);
    return (
      <div key={sequence.toString()} className={stale ? "reading reading-old" : "reading"}>
        {sequence !== shown && <p className="quiet">{stale ? <strong>Last reading </strong> : "Read "}<Ago date={at} /></p>}
        {group.filter((r) => r.object === "poll").map((r, index) => (
          <p key={index}><Untrusted text={r.value} /></p>
        ))}
        <dl>
          {group.filter((r) => r.object !== "poll").map((r, index) => {
            const alert = warning(r);
            return (
              <div key={index} className={alert ? "reading-low" : undefined}>
                <dt>
                  <Untrusted text={r.label} />
                  {alert && <strong>{alert}</strong>}
                </dt>
                <dd>
                  {r.percent !== undefined && <span className="reading-bar" aria-hidden="true"><span style={{ width: `${r.percent}%` }} /></span>}
                  <Untrusted text={r.value} />
                </dd>
              </div>
            );
          })}
        </dl>
      </div>
    );
  });
}
