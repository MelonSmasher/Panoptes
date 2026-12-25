import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { DeviceName } from "../../../parts/DeviceName";
import { dayWords } from "../../../parts/dates";
import { Section } from "../../../parts/Section";
import { counted } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { partQuery, useSettingsApi } from "../data/source";
import type { DeletionForecast, OldDevices as Old } from "../data/types";
import "./old.css";

/** What would be deleted if devices didn't stay for good. Nothing can be turned on here: people see first what it would mean. */
export function OldDevices() {
  const api = useSettingsApi();
  const { data, error, isFetching, refetch } = useQuery({ ...partQuery(api, "oldDevices"), staleTime: 0, refetchOnMount: "always", retry: false });
  return (
    <Section title="Old devices" intro="See which devices would qualify for automatic deletion. This preview changes nothing.">
      {isFetching ? (
        <p role="status">Checking how old the devices are…</p>
      ) : error ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : data && (data.devices === 0 ? <Notice title="There are no devices yet" /> : <Outlook of={data} />)}
    </Section>
  );
}

const whens = ["Today", "In half a year", "In two years"];

function Outlook({ of }: { of: Old }) {
  const { byAge, byHand, keptDays, randomizedDays, devices, forecasts } = of;
  return (
    <>
      <div className="old__rule">
        <p>
          <strong>{byAge ? "Old devices are deleted by themselves." : "Nothing is deleted by itself."}</strong>{" "}
          {byHand ? "Administrators can delete a device on its page." : "Manual deletion is off."}
        </p>
        <p>
          {byAge ? "A device can go" : "If it were turned on, a device could go"} once nobody has seen it for {span(keptDays)}, or for {span(randomizedDays)} if its MAC address is randomized, as with phones. It must also have been hidden for at least seven days. <strong>Nobody can undo that.</strong>
        </p>
      </div>
      <ol className="old">
        {forecasts.map((f, n) => (
          <Then key={n} when={whens[n]!} of={f} all={devices} />
        ))}
      </ol>
      <p className="old__note">
        Today shows one run, which checks up to 500 devices, oldest first. Each is checked again before deletion. Later estimates cover multiple runs. This goes by the devices that aren't here now, as if none of them came back. Those that are here can leave too, and then it's more. Time in which an eye was broken doesn't count, so it can also take longer.
      </p>
    </>
  );
}

/** One point in time: how many would be gone by then, and all devices as one plate. What would go is hollow, as everywhere. */
function Then({ when, of, all }: { when: string; of: DeletionForecast; all: number }) {
  const { at, goes, first, kept, alerted } = of;
  const rest = goes - first.length;
  return (
    <li className="old__then">
      <h2>
        {when}
        {when !== whens[0] && <span className="old__date">{dayWords(at)}</span>}
      </h2>
      <p className="old__count">
        <b>{goes.toLocaleString("en")}</b> of {counted(all, "device")} would go
      </p>
      <div className="old__plate" aria-hidden="true">
        <span style={{ flexGrow: all - goes }} />
        {goes > 0 && <i style={{ flexGrow: goes }} />}
      </div>
      {first.length > 0 && (
        <p className="old__names">
          {first.map((d, n) => (
            <span key={d.id}>
              {n > 0 && ", "}
              <Link to={`/device/${encodeURIComponent(d.id)}`}>{d.name ? <DeviceName text={d.name} name /> : "a device without a name"}</Link>
            </span>
          ))}
          {rest > 0 && ` and ${rest.toLocaleString("en")} more`}
        </p>
      )}
      {kept + alerted > 0 && <p className="old__stays">{staying(kept, alerted)}</p>}
    </li>
  );
}

function staying(kept: number, alerted: number): string {
  const as = "as old and would stay";
  if (alerted === 0) return `${kept} ${kept > 1 ? "are" : "is"} ${as}, because of network settings, switch use or changes people made to ${kept > 1 ? "them" : "it"}.`;
  if (kept === 0) return `${alerted} ${alerted > 1 ? "are" : "is"} ${as}, because of an alert.`;
  return `${kept + alerted} are ${as}: ${kept} because of network settings, switch use or changes people made to ${kept > 1 ? "them" : "it"}, and ${alerted} because of an alert.`;
}

/** Such as "2 years", "half a year" or "200 days". */
function span(days: number): string {
  if (days === 180) return "half a year";
  if (days % 365 === 0) return counted(days / 365, "year");
  return counted(days, "day");
}
